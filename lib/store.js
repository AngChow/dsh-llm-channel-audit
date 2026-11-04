/**
 * Evidence store: runs on disk, a run index, and the compare lookup.
 *
 * Raw request/response bodies never enter the session log — they are large, and
 * the model only needs them when a verdict is being challenged. The run index
 * keeps the compact verdicts so "did this channel drift since last month" is a
 * lookup instead of a file walk.
 *
 * @module llm-channel-audit/store
 */

import { createHash } from 'node:crypto'
import { mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { displayUrl } from './config.js'
import { renderReport } from './analyze.js'

const RUN_ID_PATTERN = /^run_[0-9]{8}_[0-9]{6}_[0-9a-f]{4}$/
const INDEX_VERSION = 1

export function newRunId() {
  const now = new Date()
  const pad = value => String(value).padStart(2, '0')
  const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}`
    + `_${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`
  return `run_${stamp}_${Math.floor(Math.random() * 0xffff).toString(16).padStart(4, '0')}`
}

export function assertRunId(runId) {
  if (typeof runId !== 'string' || !RUN_ID_PATTERN.test(runId)) {
    throw new Error(`[llm-channel-audit] invalid runId "${runId}"`)
  }
  return runId
}

export function runsRoot(evidenceDir) {
  return path.join(evidenceDir, 'runs')
}

export function runDir(evidenceDir, runId) {
  return path.join(runsRoot(evidenceDir), assertRunId(runId))
}

function modelHash(model) {
  return createHash('sha256').update(String(model)).digest('hex').slice(0, 10)
}

export function recordFileName(tag, model, probeId) {
  return `${tag}__${modelHash(model)}__${probeId}.json`
}

async function readJson(filePath, fallback = null) {
  try {
    return JSON.parse(await readFile(filePath, 'utf8'))
  } catch {
    return fallback
  }
}

async function writeJson(filePath, value) {
  await mkdir(path.dirname(filePath), { recursive: true })
  await writeFile(filePath, `${JSON.stringify(value, null, 2)}\n`, 'utf8')
}

/** Persist one finished run plus its raw request/response records. */
export async function saveRun(evidenceDir, { runId, createdAt, probeSet, baseline, channelIds, analysis, records, modelPairs = null, channels = null }) {
  const dir = runDir(evidenceDir, runId)
  const responsesDir = path.join(dir, 'responses')
  await mkdir(responsesDir, { recursive: true })

  for (const record of records) {
    await writeJson(path.join(responsesDir, recordFileName(record.tag, record.model, record.probeId)), {
      tag: record.tag,
      model: record.model,
      probeId: record.probeId,
      group: record.group,
      request: record.request,
      status: record.status,
      headers: record.headers,
      bodyText: record.bodyText,
      bodyTruncated: record.bodyTruncated,
      durationMs: record.durationMs,
      attempts: record.attempts ?? 1,
      error: record.error ?? null,
    })
  }

  const summary = {
    runId,
    createdAt,
    probeSet,
    baseline,
    channelIds,
    modelPairs,
    channels: channels?.map(channel => ({
      id: channel.id,
      label: channel.label,
      url: channel.url ?? displayUrl(channel.baseUrl),
      baseUrl: channel.baseUrl ?? null,
      models: [...channel.models],
      transport: channel.transport ?? null,
      gateway: channel.gateway ?? [],
      redirect: channel.redirect ?? null,
      catalog: channel.catalog ?? null,
    })) ?? null,
    recordIndex: records.map(record => ({
      tag: record.tag,
      model: record.model,
      probeId: record.probeId,
      file: recordFileName(record.tag, record.model, record.probeId),
    })),
    analysis,
  }
  await writeJson(path.join(dir, 'run.json'), summary)
  await writeFile(path.join(dir, 'report.md'), renderReport(summary), 'utf8')

  const indexEntry = {
    runId,
    createdAt,
    probeSet,
    baseline,
    channels: analysis.channels.map(channel => ({
      id: channel.id,
      label: channel.label,
      url: channel.url,
      transport: analysis.channels.find(entry => entry.id === channel.id)?.transport?.scheme ?? null,
      models: channel.models.map(model => ({
        model: model.model,
        injection: model.verdict.injection,
        modelSwap: model.verdict.modelSwap,
        billing: model.verdict.billing,
        confidence: model.confidence,
        pairing: model.pairing ?? model.token.pairing ?? null,
        tokenClassification: model.token.classification,
        estimatedHiddenTokens: model.token.estimatedHiddenTokens,
      })),
    })),
  }

  const indexPath = path.join(runsRoot(evidenceDir), 'index.json')
  const existing = await readJson(indexPath, { version: INDEX_VERSION, runs: [] })
  const runs = Array.isArray(existing?.runs) ? existing.runs : []
  runs.unshift(indexEntry)
  await writeJson(indexPath, { version: INDEX_VERSION, runs: runs.slice(0, 1_000) })

  return { dir, summary, indexEntry }
}

/** Read one run summary, or throw a model-facing error. */
export async function loadRun(evidenceDir, runId) {
  const summary = await readJson(path.join(runDir(evidenceDir, runId), 'run.json'))
  if (!summary) {
    throw new Error(`[llm-channel-audit] run "${runId}" not found under ${runsRoot(evidenceDir)}`)
  }
  return summary
}

/** Read one raw request/response record. */
export async function loadRecord(evidenceDir, runId, tag, model, probeId) {
  const filePath = path.join(runDir(evidenceDir, runId), 'responses', recordFileName(tag, model, probeId))
  const record = await readJson(filePath)
  if (!record) {
    throw new Error(`[llm-channel-audit] no record "${probeId}" for ${tag}/${model} in run ${runId}`)
  }
  return { record, filePath }
}

/** Every run summary in the index, newest first. */
export async function listRuns(evidenceDir) {
  const index = await readJson(path.join(runsRoot(evidenceDir), 'index.json'), { runs: [] })
  return Array.isArray(index?.runs) ? index.runs : []
}

/** Most recent runs for one channel, newest first. */
export async function latestRunsForChannel(evidenceDir, channelId, limit = 2) {
  const runs = await listRuns(evidenceDir)
  return runs.filter(entry => (entry.channels ?? []).some(channel => channel.id === channelId)).slice(0, limit)
}

/** Drop the oldest run directories beyond `keepRuns`. */
export async function pruneRuns(evidenceDir, keepRuns) {
  const root = runsRoot(evidenceDir)
  let entries
  try {
    entries = await readdir(root, { withFileTypes: true })
  } catch {
    return { removed: [] }
  }
  const dirs = entries
    .filter(entry => entry.isDirectory() && RUN_ID_PATTERN.test(entry.name))
    .map(entry => entry.name)
    .sort()
    .reverse()
  const doomed = dirs.slice(keepRuns)
  for (const name of doomed) {
    await rm(path.join(root, name), { recursive: true, force: true })
  }
  if (doomed.length > 0) {
    const indexPath = path.join(root, 'index.json')
    const index = await readJson(indexPath, { version: INDEX_VERSION, runs: [] })
    const kept = (index?.runs ?? []).filter(entry => !doomed.includes(entry.runId))
    await writeJson(indexPath, { version: INDEX_VERSION, runs: kept })
  }
  return { removed: doomed }
}

/** Channel record of one run, or undefined. */
export function channelOfRun(run, channelId) {
  return (run.analysis?.channels ?? []).find(channel => channel.id === channelId)
}