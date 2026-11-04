#!/usr/bin/env node
/**
 * Re-run the analyzer over a stored run — no network, no requests, no cost.
 *
 * Evidence is stored as raw response bodies, so a change in the judgment rules
 * can be replayed against what actually came back. That is how a verdict change
 * gets audited: same bytes in, new verdicts out.
 *
 * Usage:
 *   node scripts/reanalyze.mjs ~/.dsh/llm-channel-audit/runs/run_20261104_154408_9600
 *   node scripts/reanalyze.mjs <runDir> --report     # Markdown instead of JSON
 *   node scripts/reanalyze.mjs <runDir> --pairs '{"a":"b"}'
 */

import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { analyzeRun, renderReport } from '../lib/analyze.js'
import { extractAssistant, parseJsonBody, usageOf } from '../lib/http.js'

const [runDirArg, ...flags] = process.argv.slice(2)
if (!runDirArg) {
  console.error('usage: node scripts/reanalyze.mjs <runDir> [--report] [--pairs <json>]')
  process.exit(2)
}
const runDir = path.resolve(runDirArg)
const wantReport = flags.includes('--report')
const pairsIndex = flags.indexOf('--pairs')
const modelPairs = pairsIndex >= 0 ? JSON.parse(flags[pairsIndex + 1] ?? 'null') : null

const run = JSON.parse(await readFile(path.join(runDir, 'run.json'), 'utf8'))

// Rebuild the record table the analyzer consumes, straight from the evidence.
const results = {}
for (const entry of run.recordIndex) {
  const stored = JSON.parse(await readFile(path.join(runDir, 'responses', entry.file), 'utf8'))
  const { json } = parseJsonBody(stored.bodyText ?? '')
  const assistant = extractAssistant(json)
  results[`${entry.tag}|${entry.model}|${entry.probeId}`] = {
    tag: entry.tag,
    model: entry.model,
    probeId: entry.probeId,
    group: stored.group,
    status: stored.status,
    usage: usageOf(json),
    content: assistant.content ?? '',
    reasoning: assistant.reasoning ?? '',
    modelField: assistant.modelField ?? null,
    finishReason: assistant.finishReason ?? null,
  }
}

// run.json stores the probed channels (newer runs) or only the analyzed targets
// (older runs) — the analyzer wants bare model ids back either way. For older
// runs the baseline channel is rebuilt from the record index, so even a run made
// before this field existed can be replayed instead of re-paid.
function channelsOf(run) {
  if (Array.isArray(run.channels) && run.channels.length > 0) {
    return run.channels.map(channel => ({ ...channel, models: [...channel.models] }))
  }
  const byTag = new Map()
  for (const entry of run.recordIndex) {
    const channel = byTag.get(entry.tag) ?? { id: entry.tag, label: entry.tag, url: null, models: [] }
    if (!channel.models.includes(entry.model)) channel.models.push(entry.model)
    byTag.set(entry.tag, channel)
  }
  for (const analyzed of run.analysis.channels) {
    const channel = byTag.get(analyzed.id)
    if (!channel) continue
    Object.assign(channel, {
      label: analyzed.label,
      url: analyzed.url,
      transport: analyzed.transport,
      gateway: analyzed.gateway,
      redirect: analyzed.redirect,
      catalog: analyzed.catalog,
    })
  }
  return [...byTag.values()]
}

const channels = channelsOf(run)

const analysis = analyzeRun({
  channels,
  results,
  targetIds: (run.channelIds ?? []).filter(id => id !== run.baseline),
  baselineId: run.baseline ?? null,
  policy: { tokenDeltaTolerance: 0 },
  modelPairs: modelPairs ?? run.modelPairs ?? null,
})

const next = {
  runId: run.runId,
  createdAt: run.createdAt,
  probeSet: run.probeSet,
  baseline: run.baseline,
  channels,
  analysis,
}

if (wantReport) {
  process.stdout.write(`${renderReport(next)}\n`)
} else {
  // A compact old → new diff makes the effect of a rule change visible at a glance.
  const before = new Map()
  for (const channel of run.analysis.channels) {
    for (const model of channel.models) before.set(`${channel.id}/${model.model}`, model)
  }
  const rows = []
  for (const channel of analysis.channels) {
    for (const model of channel.models) {
      const was = before.get(`${channel.id}/${model.model}`)
      rows.push({
        channel: channel.id,
        model: model.model,
        pairing: model.pairing,
        before: was ? { ...was.verdict, confidence: was.confidence, token: was.token.classification } : null,
        after: { ...model.verdict, confidence: model.confidence, token: model.token.classification },
        notes: model.notes,
      })
    }
  }
  process.stdout.write(`${JSON.stringify({ runId: run.runId, baseline: run.baseline, rows, warnings: analysis.warnings }, null, 2)}\n`)
}