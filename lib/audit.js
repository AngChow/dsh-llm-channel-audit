/**
 * Audit engine: free endpoint doctor, paid probe collection, job orchestration.
 *
 * The doctor is deliberately free (TLS + `/models`, no completions) so a user
 * can reject an obviously broken or plaintext endpoint before spending anything.
 * The paid matrix only runs after the approval gate.
 *
 * @module llm-channel-audit/audit
 */

import { analyzeRun } from './analyze.js'
import { displayUrl } from './config.js'
import {
  authHeaders,
  evidenceHeaders,
  extractAssistant,
  headerFingerprint,
  joinUrl,
  parseJsonBody,
  requestWithRetry,
  tlsProbe,
  usageOf,
} from './http.js'
import { PROBE_SET_VERSION, buildProbes, probeSetHash } from './probes.js'
import { newRunId, saveRun } from './store.js'

const REDACTED = '[redacted]'

/** Exact-substring redaction; never build a regex from secret content. */
export function redactSecret(text, secret) {
  if (!secret || typeof text !== 'string') return text
  if (secret.length < 4) return text
  return text.split(secret).join(REDACTED)
}

/** Probe an endpoint for free: transport, redirect, gateway headers, model catalog. */
export async function doctorChannel(ctx, config, channel, { signal, probeEndpoint = true, inlineKey = null } = {}) {
  const transport = await tlsProbe(channel.baseUrl, Math.min(10_000, config.probe.timeoutMs))
  // An inline key belongs to a throwaway endpoint: there is no ref to describe,
  // and a missing ref must not be reported as a credential problem.
  const credential = inlineKey
    ? { configured: true, source: 'inline', writable: false }
    : channel.credentialRef
      ? await ctx.credentials.describe(channel.credentialRef)
      : { configured: false, source: 'none', writable: false }
  const result = {
    id: channel.id,
    label: channel.label,
    url: displayUrl(channel.baseUrl),
    baseUrl: channel.baseUrl,
    transport,
    credential: {
      credentialRef: inlineKey ? 'INLINE' : (channel.credentialRef ?? null),
      configured: credential.configured,
      source: credential.source ?? null,
      writable: credential.writable,
    },
    catalog: null,
    redirect: null,
    gateway: [],
    latencyMs: null,
    issues: [],
    warnings: [],
  }

  if (transport.scheme === 'http') {
    result.warnings.push('端点使用明文 HTTP：API Key 与全部对话内容未加密传输')
  }
  if (transport.certOk === false) {
    result.warnings.push(`TLS 证书校验失败：${transport.authorizationError ?? transport.error ?? transport.note ?? 'unknown'}`)
  }
  if (transport.expired === true) {
    result.warnings.push(`证书已于 ${transport.validTo} 过期`)
  }
  if (!credential.configured && !channel.credentialRef) {
    result.issues.push('临时端点没给 apiKey：这一步只验了 TLS 与 /models；要跑探测必须提供 apiKey')
  } else if (!credential.configured) {
    result.issues.push(`凭据 ref "${channel.credentialRef}" 未配置；无法探测端点，也无法运行审计`)
  }

  if (!probeEndpoint) return result

  // Resolve per operation, never cache: a rotated key must reach the next probe.
  const resolved = inlineKey
    ? { value: inlineKey }
    : channel.credentialRef
      ? await ctx.credentials.resolve(channel.credentialRef)
      : undefined
  if (!resolved?.value && channel.credentialRef) {
    result.issues.push(`凭据 ref "${channel.credentialRef}" 解析为空`)
    return result
  }
  const key = resolved?.value ?? null

  const response = await requestWithRetry({
    url: joinUrl(channel.baseUrl, '/models'),
    method: 'GET',
    headers: authHeaders(key, channel.headers),
    timeoutMs: Math.min(20_000, config.probe.timeoutMs),
    maxBytes: config.probe.maxBodyBytes,
    signal,
  }, { retries: 0, signal })

  result.latencyMs = response.durationMs
  result.gateway = headerFingerprint(response.headers)

  if (response.status >= 300 && response.status < 400) {
    result.redirect = {
      status: response.status,
      location: redactSecret(response.location ?? '', key) || null,
    }
    result.warnings.push(
      `端点返回 ${response.status} 重定向；审计拒绝跟随（跟随会把 Authorization 转发到新域名，并把 POST 降级为 GET）`,
    )
  }

  const { json, error } = parseJsonBody(response.text)
  if (response.error) {
    result.issues.push(`GET /models 失败：${redactSecret(response.error, key)}`)
  } else if (error) {
    result.warnings.push(`GET /models 返回非 JSON（http=${response.status}）`)
  } else {
    const ids = Array.isArray(json?.data)
      ? json.data.map(entry => (typeof entry?.id === 'string' ? entry.id : null)).filter(Boolean)
      : []
    const missingExpected = (channel.expectModels ?? []).filter(model => !ids.includes(model))
    result.catalog = {
      httpStatus: response.status,
      count: ids.length,
      sample: ids.slice(0, 30),
      missingExpected,
      matchesExpectation: channel.expectModels ? missingExpected.length === 0 : null,
    }
    if (channel.expectModels && missingExpected.length > 0) {
      result.warnings.push(`/models 目录缺少配置声明的模型：${missingExpected.join(', ')}（目录不代表可调用，仅作线索）`)
    }
    if (response.status === 401 || response.status === 403) {
      result.issues.push(`GET /models 返回 ${response.status}：${key ? '凭据被端点拒绝' : '端点要求先给 apiKey'}`)
    }
  }

  return result
}

/** One paid chat completion, retried, redacted, and shaped as a result record. */
async function runProbe({ channel, key, model, probe, config, signal }) {
  const body = {
    model,
    messages: probe.messages,
    stream: false,
  }
  if (probe.temperature !== null) body.temperature = probe.temperature
  else if (config.probe.temperature !== null) body.temperature = config.probe.temperature

  const response = await requestWithRetry({
    url: joinUrl(channel.baseUrl, '/chat/completions'),
    method: 'POST',
    headers: authHeaders(key, channel.headers),
    body: JSON.stringify(body),
    timeoutMs: config.probe.timeoutMs,
    maxBytes: config.probe.maxBodyBytes,
    signal,
  }, { retries: config.probe.retries, signal })

  const { json, error: parseError } = parseJsonBody(redactSecret(response.text, key))
  const assistant = extractAssistant(json)
  const usage = usageOf(json)
  const errorField = assistant.errorField
  const errorMessage = errorField
    ? (typeof errorField === 'string' ? errorField : (errorField.message ?? JSON.stringify(errorField)))
    : null

  return {
    tag: channel.id,
    model,
    probeId: probe.id,
    group: probe.group,
    request: {
      model,
      messages: probe.messages,
      temperature: body.temperature ?? null,
      stream: false,
    },
    status: response.status,
    headers: evidenceHeaders(response.headers),
    bodyText: redactSecret(response.text, key),
    bodyTruncated: response.truncated,
    durationMs: response.durationMs,
    attempts: response.attempts,
    error: response.error
      ? redactSecret(response.error, key)
      : parseError ? `non-json response: ${parseError}` : (errorMessage ? redactSecret(String(errorMessage), key) : null),
    content: assistant.content ?? '',
    reasoning: assistant.reasoning ?? '',
    modelField: assistant.modelField ?? null,
    finishReason: assistant.finishReason ?? null,
    systemFingerprint: assistant.systemFingerprint ?? null,
    usage,
  }
}

/** Run every probe of one channel with a bounded worker pool. */
async function collectChannel({ channel, key, probes, config, signal, onProgress }) {
  const tasks = []
  for (const model of channel.models) {
    for (const probe of probes) tasks.push({ model, probe })
  }

  const records = []
  let completed = 0
  let cursor = 0

  const worker = async () => {
    for (;;) {
      if (signal?.aborted) return
      const index = cursor
      cursor += 1
      if (index >= tasks.length) return
      const task = tasks[index]
      let record
      try {
        record = await runProbe({ channel, key, model: task.model, probe: task.probe, config, signal })
      } catch (error) {
        record = {
          tag: channel.id,
          model: task.model,
          probeId: task.probe.id,
          group: task.probe.group,
          request: { model: task.model, messages: task.probe.messages, temperature: task.probe.temperature, stream: false },
          status: 0,
          headers: {},
          bodyText: '',
          bodyTruncated: false,
          durationMs: 0,
          attempts: 0,
          error: String(error?.message ?? error),
          content: '',
          reasoning: '',
          usage: usageOf(null),
        }
      }
      records.push(record)
      completed += 1
      onProgress?.({
        completed,
        total: tasks.length,
        channel: channel.id,
        model: task.model,
        probe: task.probe.id,
        status: record.status,
        error: record.error,
        promptTokens: record.usage?.promptTokens ?? null,
      })
    }
  }

  const width = Math.max(1, Math.min(config.probe.maxConcurrency, tasks.length))
  await Promise.all(Array.from({ length: width }, () => worker()))
  return records
}

/** Deterministic plan for one run: what will be sent, and how much of it. */
export function buildPlan({ config, probes, targetIds, baselineId }) {
  const channelPlans = []
  for (const id of targetIds) {
    const channel = config.channels[id]
    channelPlans.push({
      id,
      label: channel.label,
      url: displayUrl(channel.baseUrl),
      role: baselineId === id ? 'baseline' : 'target',
      models: [...channel.models],
      requests: channel.models.length * probes.length,
    })
  }
  const totalRequests = channelPlans.reduce((sum, channel) => sum + channel.requests, 0)
  return {
    targetIds: [...targetIds],
    baselineId: baselineId ?? null,
    channels: channelPlans,
    probes: probes.map(probe => ({ id: probe.id, group: probe.group, purpose: probe.purpose })),
    probeSetHash: probeSetHash(probes),
    probeSetVersion: PROBE_SET_VERSION,
    repeats: probes.filter(probe => probe.group === 'repeat').length,
    totalRequests,
  }
}

/** Markdown shown in the approval card. */
export function renderPlan(plan) {
  const lines = [
    `将向 ${plan.channels.length} 个端点发送约 **${plan.totalRequests}** 次付费 chat/completions 请求：`,
    '',
  ]
  for (const channel of plan.channels) {
    lines.push(`- ${channel.label}（${channel.url}）· ${channel.role === 'baseline' ? '基准' : '待测'} · ${channel.models.join(', ')} · ${channel.requests} 次`)
  }
  lines.push('')
  lines.push(`探测集 ${plan.probeSetHash} · ${plan.probes.length} 个探测（含 ${plan.probes.filter(probe => probe.group === 'repeat').length} 次重复稳定性）`)
  lines.push('')
  lines.push('API Key 只用于 Authorization 头，不会写入证据、任务输出或对话。')
  lines.push('全程只发送固定的探测文本，不上传你的任何本地数据。')
  return lines.join('\n')
}

/**
 * Run the paid matrix and analyze it. Exported so it can be exercised without a
 * job registry (tests, and any future UI that wants a synchronous path).
 */
export async function executeRun({ config, plan, keys, signal, onProgress, modelPairs = null }) {
  const planIds = new Set(plan.probes.map(entry => entry.id))
  const probeList = buildProbes({ repeats: config.probe.repeats })
    .filter(probe => planIds.has(probe.id))

  const channelSnapshots = []
  for (const channelPlan of plan.channels) {
    if (signal?.aborted) throw new Error('cancelled')
    const channel = config.channels[channelPlan.id]
    const channelRecords = await collectChannel({
      channel,
      key: keys[channel.id],
      probes: probeList,
      config,
      signal,
      onProgress,
    })
    channelSnapshots.push({ channel, records: channelRecords })
  }

  const table = {}
  for (const snapshot of channelSnapshots) {
    for (const record of snapshot.records) {
      table[`${record.tag}|${record.model}|${record.probeId}`] = record
    }
  }

  const probedChannels = channelSnapshots.map(snapshot => ({
    ...snapshot.channel,
    transport: plan.doctors?.[snapshot.channel.id]?.transport ?? null,
    gateway: plan.doctors?.[snapshot.channel.id]?.gateway ?? [],
    redirect: plan.doctors?.[snapshot.channel.id]?.redirect ?? null,
    catalog: plan.doctors?.[snapshot.channel.id]?.catalog ?? null,
  }))

  const analysis = analyzeRun({
    channels: probedChannels,
    results: table,
    targetIds: plan.targetIds.filter(id => plan.baselineId === null || id !== plan.baselineId),
    baselineId: plan.baselineId,
    policy: config.verdict,
    modelPairs,
  })

  return {
    analysis,
    records: channelSnapshots.flatMap(snapshot => snapshot.records),
    probeList,
    // Every probed channel including the baseline: run.json keeps it so the
    // judgment can be replayed offline against the same bytes.
    channels: probedChannels,
  }
}

/**
 * Start the paid matrix as a plugin-owned job.
 * The job outlives the tool call that started it, so it owns its own abort
 * controller rather than borrowing the tool's signal.
 */
export function startAuditJob({ ctx, config, plan, keys, owner, onSettled, modelPairs = null }) {
  const runId = newRunId()
  const createdAt = new Date().toISOString()

  return ctx.jobs.start({
    kind: 'channel-audit',
    label: `渠道审计：${plan.channels.map(channel => channel.id).join(', ')}`,
    owner,
    outputLimitBytes: 262_144,
    run(job) {
      const controller = new AbortController()
      const execute = async () => {
        const jobProgress = progress => {
          if (progress.completed % 2 === 0 || progress.completed === progress.total) {
            job.updateProgress(`${progress.channel} ${progress.completed}/${progress.total} · ${progress.model} · ${progress.probe}`)
          }
          job.append(
            `[${progress.channel}] ${progress.completed}/${progress.total} ${progress.model} ${progress.probe}`
            + ` http=${progress.status}`
            + (progress.promptTokens === null ? '' : ` prompt_tokens=${progress.promptTokens}`)
            + (progress.error ? ` error=${progress.error}` : '')
            + '\n',
          )
        }

        for (const channelPlan of plan.channels) {
          job.updateProgress(`${channelPlan.id}: starting ${channelPlan.requests} requests`)
        }

        const { analysis, records: allRecords, channels: probedChannels } = await executeRun({
          config,
          plan,
          keys,
          signal: controller.signal,
          onProgress: jobProgress,
          modelPairs,
        })

        if (controller.signal.aborted) {
          return { status: 'killed', detail: 'cancelled before analysis' }
        }

        await saveRun(config.evidenceDir, {
          runId,
          createdAt,
          probeSet: { version: plan.probeSetVersion, hash: plan.probeSetHash, ids: plan.probes.map(probe => probe.id) },
          baseline: plan.baselineId,
          channelIds: plan.targetIds,
          channels: probedChannels,
          modelPairs,
          analysis,
          records: allRecords,
        })

        for (const channel of analysis.channels) {
          for (const model of channel.models) {
            job.append(
              `${channel.id}/${model.model}: injection=${model.verdict.injection}`
              + ` modelSwap=${model.verdict.modelSwap} billing=${model.verdict.billing}`
              + ` transport=${model.verdict.transport} confidence=${model.confidence}\n`,
            )
          }
        }

        const compact = {
          ok: true,
          runId,
          createdAt,
          evidenceDir: config.evidenceDir,
          baseline: plan.baselineId,
          probeSet: { version: plan.probeSetVersion, hash: plan.probeSetHash, ids: plan.probes.map(probe => probe.id) },
          requestBudget: { total: plan.totalRequests },
          analysis,
        }
        onSettled?.({ runId, analysis })
        return { status: 'completed', detail: `runId=${runId}`, result: JSON.stringify(compact) }
      }

      const done = execute().catch(error => ({
        status: 'failed',
        detail: String(error?.message ?? error).slice(0, 500),
      }))

      return {
        cancel(reason) {
          controller.abort()
          job.append(`\n[cancel requested] ${reason ?? ''}\n`)
        },
        done,
      }
    },
  })
}