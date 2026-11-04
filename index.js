/**
 * llm-channel-audit: audit OpenAI-compatible channels from inside DSH.
 *
 * Design contract, in one paragraph: the model never sets a threshold and never
 * sees a stored key. A configured channel is named by id and its key resolves
 * from the credential store per operation. For a throwaway endpoint the caller
 * may pass an inline `{baseUrl, apiKey}` instead; that key stays in memory, is
 * stripped from every persisted artefact, and is the caller's explicit choice
 * (it does live in the session transcript). The paid matrix runs behind an
 * approval card, raw evidence lands on disk, and the tool result carries only
 * typed verdicts plus the notes that justify them.
 *
 * @module llm-channel-audit
 */

import { readFileSync } from 'node:fs'
import { channelFromEndpoint, getChannel, resolveConfig } from './lib/config.js'
import {
  buildPlan,
  doctorChannel,
  redactSecret,
  renderPlan,
  startAuditJob,
} from './lib/audit.js'
import { buildProbes } from './lib/probes.js'
import {
  latestRunsForChannel,
  listRuns,
  loadRecord,
  loadRun,
  pruneRuns,
} from './lib/store.js'

/** Cordis plugin name used by Loader diagnostics. */
export const name = 'llm-channel-audit'

/** Capability services required by this plugin. */
export const inject = ['credentials', 'jobs', 'systemPrompt', 'tools', 'userQuestions']

const TOOL_NAMES = [
  'channel_audit_doctor',
  'channel_audit_run',
  'channel_audit_status',
  'channel_audit_evidence',
  'channel_audit_compare',
]

const SKILL_NAME = 'llm-channel-audit'
const SKILL_DESCRIPTION =
  '判读 OpenAI 兼容渠道（中转站/打折站/new-api 网关）的审计结论：何时该判注入、换模型、token 虚增，'
  + '以及为什么"模型自己承认有隐藏提示词"不能作为证据。当 channel_audit_* 工具返回结果需要解释时使用。'

function toolError(message) {
  throw new Error(`[llm-channel-audit] ${message}`)
}

function textOutput(value) {
  return [{ type: 'text', text: JSON.stringify(value, null, 2) }]
}

const output = {
  schema: { type: 'object', additionalProperties: true },
  render: (_args, value) => textOutput(value),
}

function selectedChannels(config, requested) {
  const ids = Array.isArray(requested) && requested.length > 0 ? requested : Object.keys(config.channels)
  if (ids.length === 0) return []
  const unique = [...new Set(ids)]
  for (const id of unique) getChannel(config, id)
  return unique
}

/** Read the bundled skill body once; frontmatter is stripped for registration. */
function loadSkillBody() {
  try {
    const raw = readFileSync(new URL('./SKILL.md', import.meta.url), 'utf8')
    const match = raw.match(/^---\n[\s\S]*?\n---\n/)
    return match ? raw.slice(match[0].length).trim() : raw.trim()
  } catch {
    return null
  }
}

/** Markdown summary shown to the model when it must report a running job. */
function runningHint(jobId, plan) {
  return `审计任务已在后台启动（jobId=${jobId}）。用 channel_audit_status 读取进度；`
    + `本次共 ${plan.totalRequests} 次请求，涉及 ${plan.channels.map(channel => channel.id).join(', ')}。`
}

export function apply(ctx, rawConfig) {
  const config = resolveConfig(rawConfig)
  const runtime = { ctx, config }

  // Job controller: required before any job may be started for this owner scope.
  ctx.jobs.attachController(name)

  ctx.systemPrompt.section({
    name: `tool:${name}`,
    order: 132,
    text: [
      '测试/审计大模型渠道请用 channel_audit_* 工具；先跑免费的 channel_audit_doctor，再跑花钱的 channel_audit_run。',
      '用户想临时测一个站时，直接给 channel_audit_doctor / channel_audit_run 传 endpoint: {baseUrl, apiKey, models}，'
      + '不必先改 cordis.patch.yml；models 可先留空，doctor 会把 /models 名录读出来。',
      '长期使用的渠道才写进 cordis.patch.yml 用 credentialRef 声明，key 存 DSH 凭据库；'
      + '一次性测试 key 走 endpoint 即可，但要说明它会留在会话记录里，长期 key 不要这样传。',
      '模型自称"我的系统提示词是 X"不是注入证据，只有 token 逐字节对比、temp=0 重复稳定性、金丝雀三条能定罪。',
      '要同时验 token 虚增，把基准也一起传：baselineEndpoint: {baseUrl, apiKey, models}；'
      + '中转站改过模型名时用 modelPairs: {"待测id": "基准id"} 指定对应关系，'
      + '否则两侧多模型时配对不成立，结果会是 unpaired 而不是猜一个。',
      'suspected 不等于确认：要升级结论必须用 channel_audit_evidence 看原文。',
    ].join(' '),
  })

  const skills = ctx.get('skills')
  const skillBody = loadSkillBody()
  if (skills && skillBody) {
    ctx.effect(() => skills.register({
      name: SKILL_NAME,
      description: SKILL_DESCRIPTION,
      content: skillBody,
      source: 'plugin',
    }))
  }

  // ---------------------------------------------------------------- doctor ---
  ctx.effect(() => ctx.tools.register({
    name: 'channel_audit_doctor',
    description:
      '端点体检（不花钱）：TLS 与证书、3xx 重定向、GET /models 可用性、网关响应头指纹、凭据 ref 配置状态、'
      + '/models 目录与 expectModels 的差异。只返回配置状态与指纹，绝不返回凭据值。审计前先跑这个。',
    parameters: {
      type: 'object',
      properties: {
        channels: {
          type: 'array',
          items: { type: 'string' },
          description: '要体检的渠道 id；省略则检查全部已配置渠道。',
        },
        probeEndpoint: {
          type: 'boolean',
          description: '是否真的请求 GET /models（免费，但会用到凭据）。默认 true。',
        },
        endpoint: {
          type: 'object',
          description: '临时端点：不写配置文件也能测。baseUrl 必填（OpenAI 兼容根，通常以 /v1 结尾）；'
            + 'apiKey 可选，给了就直接用（只存在内存与本次会话里），不给则读 credentialRef；models 可先留空。',
          properties: {
            baseUrl: { type: 'string', description: '如 https://relay.example.com/v1' },
            apiKey: { type: 'string', description: '一次性测试 key；会出现在会话记录里，别用长期 key' },
            models: { type: 'array', items: { type: 'string' }, description: '留空则只做体检，用 doctor 读出的名单再填' },
            label: { type: 'string', description: '显示名，默认用 URL' },
          },
          required: ['baseUrl'],
        },
      },
      required: [],
    },
    output,
    presentCall: args => ({
      card: 'generic',
      title: `渠道体检${Array.isArray(args?.channels) && args.channels.length ? ` (${args.channels.join(', ')})` : ''}`,
      kind: 'read',
    }),
    async execute(args, exec) {
      // Inline endpoint: no config, no credential ref, nothing written down.
      if (args?.endpoint) {
        const { channel, apiKey } = channelFromEndpoint(args.endpoint)
        const result = await doctorChannel(ctx, config, channel, {
          signal: exec.signal,
          probeEndpoint: args?.probeEndpoint !== false,
          inlineKey: apiKey,
        })
        return {
          ok: result.issues.length === 0,
          configured: true,
          ephemeral: true,
          evidenceDir: config.evidenceDir,
          baseline: config.defaultBaseline,
          channels: [result],
          issues: result.issues.map(issue => `${result.id}: ${issue}`),
          warnings: result.warnings.map(warning => `${result.id}: ${warning}`),
          hint: result.catalog?.sample?.length
            ? `把要测的模型 id 填进 endpoint.models 再调 channel_audit_run（例如 ${result.catalog.sample.slice(0, 3).join(', ')}）`
            : '端点没有返回 /models 名录；请直接指定已知的模型 id',
        }
      }

      const ids = selectedChannels(config, args?.channels)
      if (ids.length === 0) {
        return {
          ok: false,
          configured: false,
          channels: [],
          issues: ['还没有配置任何渠道。在 cordis.patch.yml 的 llm-channel-audit 行里加 channels（baseUrl + credentialRef + models）。'],
          warnings: [],
        }
      }
      const probeEndpoint = args?.probeEndpoint !== false
      const channels = []
      for (const id of ids) {
        const channel = getChannel(config, id)
        channels.push(await doctorChannel(ctx, config, channel, { signal: exec.signal, probeEndpoint }))
      }
      const issues = channels.flatMap(channel => channel.issues.map(issue => `${channel.id}: ${issue}`))
      const warnings = channels.flatMap(channel => channel.warnings.map(warning => `${channel.id}: ${warning}`))
      return {
        ok: issues.length === 0,
        configured: true,
        evidenceDir: config.evidenceDir,
        baseline: config.defaultBaseline,
        channels,
        issues,
        warnings,
      }
    },
  }))

  // ------------------------------------------------------------------- run ---
  ctx.effect(() => ctx.tools.register({
    name: 'channel_audit_run',
    description:
      '跑探测矩阵并给出带类型的审计结论（会花钱，走审批卡）。用渠道 id，或直接用 endpoint 传 baseUrl+apiKey 临时测一个站。'
      + '返回 verdict.injection / modelSwap / billing / transport + confidence + notes，'
      + '证据写入 evidenceDir，用 channel_audit_evidence 取原文。',
    parameters: {
      type: 'object',
      properties: {
        channels: {
          type: 'array',
          items: { type: 'string' },
          description: '要审计的渠道 id；省略则审计全部（基准渠道会一并探测）。',
        },
        baseline: {
          type: 'string',
          description: '基准渠道 id；省略用 defaultBaseline，传 "none" 表示不做 token 对比。',
        },
        waitMs: {
          type: 'number',
          description: '同步等待窗口（毫秒）。超时后返回 jobId，改用 channel_audit_status 收结果。',
        },
        endpoint: {
          type: 'object',
          description: '临时端点：不写配置文件也能测。baseUrl 必填（OpenAI 兼容根，通常以 /v1 结尾）；'
            + 'apiKey 可选，给了就直接用（只存在内存与本次会话里），不给则读 credentialRef；models 可先留空。',
          properties: {
            baseUrl: { type: 'string', description: '如 https://relay.example.com/v1' },
            apiKey: { type: 'string', description: '一次性测试 key；会出现在会话记录里，别用长期 key' },
            models: { type: 'array', items: { type: 'string' }, description: '留空则只做体检，用 doctor 读出的名单再填' },
            label: { type: 'string', description: '显示名，默认用 URL' },
          },
          required: ['baseUrl'],
        },
        modelPairs: {
          type: 'object',
          description: '模型名映射：待测模型 id → 基准模型 id（例如 {"deepseek-flash-1017": "deepseek-flash"}）。'
            + '中转站常把模型改名，两侧各只有一个模型时会自动按位置配对；多模型或想精确指定时用这个。',
          additionalProperties: { type: 'string' },
        },
        baselineEndpoint: {
          type: 'object',
          description: '基准端点（可选）：想做 token 逐字节对比时，把官方端点也以 {baseUrl, apiKey, models} 传进来，'
            + '不需要写配置文件。给出的基准端点优先于 baseline 参数与 defaultBaseline。',
          properties: {
            baseUrl: { type: 'string' },
            apiKey: { type: 'string', description: '一次性测试 key；同样会留在会话记录里' },
            models: { type: 'array', items: { type: 'string' } },
            label: { type: 'string' },
          },
          required: ['baseUrl'],
        },
      },
      required: [],
    },
    output,
    presentCall: args => ({
      card: 'generic',
      title: `渠道审计${Array.isArray(args?.channels) && args.channels.length ? ` (${args.channels.join(', ')})` : ' (全部渠道)'}`,
      kind: 'execute',
    }),
    async execute(args, exec) {
      // An inline endpoint becomes one throwaway channel in an effective config;
      // nothing about it is written back to the profile.
      let effective = config
      const inlineKeys = {}
      if (args?.endpoint) {
        const { channel, apiKey } = channelFromEndpoint(args.endpoint)
        effective = { ...effective, channels: { ...effective.channels, [channel.id]: channel } }
        if (apiKey) inlineKeys[channel.id] = apiKey
      }
      // A second inline endpoint as the baseline: token comparison then works
      // with no configuration at all, which is the whole point of this flow.
      if (args?.baselineEndpoint) {
        const { channel, apiKey } = channelFromEndpoint(args.baselineEndpoint, {
          id: 'adhoc-baseline',
          label: args.baselineEndpoint.label || undefined,
        })
        effective = { ...effective, channels: { ...effective.channels, [channel.id]: channel } }
        if (apiKey) inlineKeys[channel.id] = apiKey
      }
      const hasInline = Boolean(args?.endpoint)
      const hasInlineBaseline = Boolean(args?.baselineEndpoint)

      let modelPairs = null
      if (args?.modelPairs !== undefined && args.modelPairs !== null) {
        if (typeof args.modelPairs !== 'object' || Array.isArray(args.modelPairs)) {
          toolError('modelPairs 必须是对象：{ "待测模型id": "基准模型id" }')
        }
        const entries = Object.entries(args.modelPairs)
        for (const [from, to] of entries) {
          if (typeof to !== 'string' || to.trim() === '') {
            toolError(`modelPairs["${from}"] 必须是非空字符串（基准模型 id）`)
          }
        }
        modelPairs = Object.fromEntries(entries.map(([from, to]) => [from, to.trim()]))
      }

      const requested = hasInline || hasInlineBaseline
        ? [...(hasInline ? ['adhoc'] : []), ...(hasInlineBaseline ? ['adhoc-baseline'] : [])]
        : selectedChannels(config, args?.channels)
      if (requested.length === 0) {
        toolError('没有配置任何渠道；先在 cordis.patch.yml 里声明 channels，或用 endpoint 传 baseUrl+apiKey 临时测')
      }

      let baselineId = args?.baseline === undefined ? config.defaultBaseline : args.baseline
      if (hasInlineBaseline) baselineId = 'adhoc-baseline'
      if (baselineId === 'none' || baselineId === null || baselineId === '') baselineId = null
      if (baselineId !== null) getChannel(effective, baselineId)
      if (baselineId !== null && requested.length === 1 && requested[0] === baselineId) {
        toolError(`"${baselineId}" 是基准渠道；请把基准与待测渠道分开指定`)
      }

      const targetIds = requested.filter(id => id !== baselineId)
      if (targetIds.length === 0) toolError('没有待测渠道（指定的都是基准渠道）')

      const probedIds = [...new Set([...requested, ...(baselineId ? [baselineId] : [])])]

      const modelLess = probedIds.filter(id => getChannel(effective, id).models.length === 0)
      if (modelLess.length > 0) {
        toolError(`渠道 ${modelLess.map(id => `"${id}"`).join('、')} 还没填 models：`
          + '先跑 channel_audit_doctor 读出它的 /models 名单，再把模型 id 写进 channels.<id>.models')
      }

      // Resolve every key before spending anything, so a missing ref fails fast.
      const keys = {}
      for (const id of probedIds) {
        const channel = getChannel(effective, id)
        if (inlineKeys[id]) {
          keys[id] = inlineKeys[id]
          continue
        }
        const resolved = await ctx.credentials.resolve(channel.credentialRef)
        if (!resolved?.value) {
          toolError(`渠道 "${id}" 的凭据 ref "${channel.credentialRef}" 未配置或为空；`
            + '先在 DSH 凭据库写入该 ref，或改用 endpoint 传 apiKey 临时测')
        }
        keys[id] = resolved.value
      }

      // Free doctor first: the plan carries transport findings, and an endpoint
      // that is plaintext or redirecting is worth knowing before approval.
      const doctors = {}
      for (const id of probedIds) {
        doctors[id] = await doctorChannel(ctx, effective, getChannel(effective, id), {
          signal: exec.signal,
          probeEndpoint: true,
          inlineKey: inlineKeys[id] ?? null,
        })
      }
      const blocking = Object.entries(doctors)
        .filter(([, doctor]) => doctor.issues.length > 0)
        .map(([id, doctor]) => `${id}: ${doctor.issues.join('; ')}`)
      if (blocking.length > 0) {
        toolError(`端点体检不通过，未启动付费探测：${blocking.join(' | ')}`)
      }

      const probes = buildProbes({ repeats: config.probe.repeats })
      const plan = buildPlan({ config: effective, probes, targetIds: probedIds, baselineId })
      plan.doctors = doctors

      // Approval gate. `off` exists for local mock endpoints; it is never the default.
      const mode = config.approval.mode
      const needsApproval = mode === 'always'
        || (mode === 'above' && plan.totalRequests > config.approval.aboveRequests)
      if (needsApproval) {
        if (!exec.agent) toolError('没有可用的 agent 会话，无法弹出审批卡')
        const approveLabel = '确认开始审计'
        const answer = await ctx.userQuestions.ask({
          agent: exec.agent,
          signal: exec.signal,
          questions: [{
            id: 'channel-audit-run',
            header: '渠道审计确认',
            question: `将向 ${plan.channels.length} 个端点发送约 ${plan.totalRequests} 次付费 chat/completions 请求，确认开始？`,
            detail: renderPlan(plan),
            options: [{ label: approveLabel }, { label: '取消' }],
            intent: { kind: 'plan-review', approve: approveLabel },
          }],
        })
        const approved = answer?.answers?.[0]?.selected?.includes(approveLabel) === true
        if (!approved) {
          return {
            ok: true,
            approved: false,
            jobId: null,
            reason: 'user_rejected',
            plan: {
              totalRequests: plan.totalRequests,
              channels: plan.channels.map(channel => ({ id: channel.id, requests: channel.requests })),
            },
          }
        }
      }

      const owner = exec.agent?.id
      const jobId = startAuditJob({ ctx, config: effective, plan, keys, owner, modelPairs })
      const waitMs = Math.max(0, Math.min(
        typeof args?.waitMs === 'number' ? args.waitMs : config.waiting.waitMs,
        900_000,
      ))

      let settled = false
      if (waitMs > 0) {
        try {
          const view = await ctx.jobs.wait(jobId, waitMs, owner)
          settled = view.status !== 'running' && view.status !== 'stopping'
        } catch {
          settled = false
        }
      }

      if (!settled) {
        return {
          ok: true,
          approved: true,
          jobId,
          status: 'running',
          plan: {
            totalRequests: plan.totalRequests,
            probeSetHash: plan.probeSetHash,
            channels: plan.channels.map(channel => ({ id: channel.id, requests: channel.requests })),
          },
          hint: runningHint(jobId, plan),
        }
      }

      const read = ctx.jobs.read(jobId, owner)
      let parsed = null
      if (read?.result) {
        try {
          parsed = JSON.parse(read.result)
        } catch {
          parsed = null
        }
      }
      void pruneRuns(config.evidenceDir, config.storage.keepRuns).catch(() => {})
      if (!parsed) {
        return {
          ok: false,
          approved: true,
          jobId,
          status: read?.job?.status ?? 'unknown',
          detail: read?.job?.detail ?? null,
          hint: '任务已结束但没有结构化结果，用 channel_audit_status 读取输出尾部。',
        }
      }
      return { ...parsed, jobId, status: read?.job?.status ?? 'completed' }
    },
  }))

  // ---------------------------------------------------------------- status ---
  ctx.effect(() => ctx.tools.register({
    name: 'channel_audit_status',
    description: '读取渠道审计后台任务的状态与脱敏输出。非消费式读取，可反复调用；cancel=true 可请求取消。',
    parameters: {
      type: 'object',
      properties: {
        jobId: { type: 'string', description: 'channel_audit_run 返回的任务 id。' },
        fromByte: { type: 'number', description: '输出流读取偏移量；默认 0。' },
        maxBytes: { type: 'number', description: '本次最多返回的字节数；默认 16384。' },
        cancel: { type: 'boolean', description: '请求取消该任务。' },
      },
      required: ['jobId'],
    },
    output,
    presentCall: args => ({
      card: 'generic',
      title: `查询渠道审计任务 (${String(args?.jobId ?? '')})`,
      kind: 'read',
    }),
    async execute(args, exec) {
      const sessionId = exec.agent?.id
      const jobId = String(args?.jobId ?? '')
      if (!jobId) toolError('jobId is required')

      let cancelled = null
      if (args?.cancel === true) {
        try {
          cancelled = ctx.jobs.kill(jobId, sessionId, 'cancelled by channel_audit_status')
        } catch (error) {
          cancelled = `failed: ${String(error?.message ?? error)}`
        }
      }

      const view = ctx.jobs.get(jobId, sessionId)
      const from = Math.max(0, Number(args?.fromByte ?? 0))
      const budget = Math.max(1_024, Math.min(Number(args?.maxBytes ?? 16_384), 65_536))
      const read = ctx.jobs.readAt(jobId, from, sessionId)
      let text = read.chunks.map(chunk => chunk.text).join('')
      if (text.length > budget) text = text.slice(-budget)

      let result = null
      if (view.status !== 'running' && view.status !== 'stopping') {
        try {
          const consumed = ctx.jobs.read(jobId, sessionId)
          if (consumed?.result) result = JSON.parse(consumed.result)
        } catch {
          result = null
        }
      }

      return {
        jobId: view.id,
        kind: view.kind,
        label: view.label,
        status: view.status,
        progress: view.progress ?? null,
        detail: view.detail ?? null,
        startedAt: view.startedAt,
        finishedAt: view.finishedAt ?? null,
        cancelled,
        nextByte: read.next,
        lossy: read.lossy,
        output: text,
        result,
      }
    },
  }))

  // -------------------------------------------------------------- evidence ---
  ctx.effect(() => ctx.tools.register({
    name: 'channel_audit_evidence',
    description:
      '读取某次审计的原始证据：省略 probe 时列出该 run 的全部记录；指定 probe 时返回该请求的消息、'
      + 'HTTP 状态、响应头与响应原文（已脱敏，默认截断）。仅在结论需要人工复核时使用。',
    parameters: {
      type: 'object',
      properties: {
        runId: { type: 'string', description: 'audit run id（形如 run_20261104_142233_ab12）。' },
        channel: { type: 'string', description: '渠道 id。' },
        model: { type: 'string', description: '模型 id。' },
        probe: { type: 'string', description: '探测 id（如 hidden_msg_rep1）；省略则列出该 run 的记录清单。' },
        maxChars: { type: 'number', description: '响应原文最多返回的字符数；默认 4000。' },
      },
      required: ['runId'],
    },
    output,
    presentCall: args => ({
      card: 'generic',
      title: `读取审计证据 (${String(args?.runId ?? '')})`,
      kind: 'read',
    }),
    async execute(args, exec) {
      const runId = String(args?.runId ?? '')
      const run = await loadRun(config.evidenceDir, runId)

      if (!args?.probe) {
        const byChannel = {}
        for (const entry of run.recordIndex ?? []) {
          byChannel[entry.tag] ??= {}
          byChannel[entry.tag][entry.model] ??= []
          byChannel[entry.tag][entry.model].push(entry.probeId)
        }
        return {
          runId,
          createdAt: run.createdAt,
          baseline: run.baseline,
          probeSet: run.probeSet,
          evidenceDir: `${config.evidenceDir}/runs/${runId}`,
          available: byChannel,
          hint: '带 channel + model + probe 再调一次即可看原文。',
        }
      }

      const channelId = String(args?.channel ?? '')
      const model = String(args?.model ?? '')
      if (!channelId || !model) toolError('channel 与 model 是读取单条证据的必填项')

      const { record, filePath } = await loadRecord(config.evidenceDir, runId, channelId, model, String(args.probe))
      let key = null
      try {
        const channel = getChannel(config, channelId)
        const resolved = await ctx.credentials.resolve(channel.credentialRef)
        key = resolved?.value ?? null
      } catch {
        key = null
      }
      const maxChars = Math.max(200, Math.min(Number(args?.maxChars ?? 4000), 40_000))
      const body = redactSecret(String(record.bodyText ?? ''), key)
      return {
        runId,
        channel: channelId,
        model,
        probe: record.probeId,
        group: record.group,
        status: record.status,
        attempts: record.attempts,
        durationMs: record.durationMs,
        error: redactSecret(String(record.error ?? ''), key) || null,
        bodyTruncated: record.bodyTruncated,
        request: record.request,
        responseHeaders: record.headers,
        responseBody: body.length <= maxChars ? body : `${body.slice(0, maxChars)}…[truncated ${body.length - maxChars} chars]`,
        file: filePath,
        credentialLeaked: Boolean(key && body.includes(key)),
      }
    },
  }))

  // --------------------------------------------------------------- compare ---
  ctx.effect(() => ctx.tools.register({
    name: 'channel_audit_compare',
    description:
      '对比同一渠道两次审计：逐探测 prompt_tokens 漂移与 verdict 变化。探测集不同（probeSet.hash 不一致）'
      + '时拒绝对比，避免拿不同的尺子量两次。不给 runIds 时自动取该渠道最近两次。',
    parameters: {
      type: 'object',
      properties: {
        channel: { type: 'string', description: '渠道 id。' },
        models: { type: 'array', items: { type: 'string' }, description: '只对比这些模型；省略对比全部。' },
        runIds: {
          type: 'array',
          items: { type: 'string' },
          description: '可选，两个 runId（旧, 新）；省略取最近两次。',
        },
      },
      required: ['channel'],
    },
    output,
    presentCall: args => ({
      card: 'generic',
      title: `对比渠道审计 (${String(args?.channel ?? '')})`,
      kind: 'read',
    }),
    async execute(args) {
      const channelId = String(args?.channel ?? '')
      getChannel(config, channelId)

      let entries
      if (Array.isArray(args?.runIds) && args.runIds.length === 2) {
        entries = [{ runId: String(args.runIds[0]) }, { runId: String(args.runIds[1]) }]
      } else {
        const latest = await latestRunsForChannel(config.evidenceDir, channelId, 2)
        // Oldest first: the index is newest-first, and a drift table that reads
        // "before > after" is a lie about time.
        entries = latest.slice().sort((left, right) =>
          String(left.createdAt ?? '').localeCompare(String(right.createdAt ?? '')))
      }
      if (entries.length < 2) {
        return {
          comparable: false,
          channel: channelId,
          reason: `该渠道只有 ${entries.length} 次可用审计记录；至少需要两次（且探测集一致）才能对比`,
          runs: entries.map(entry => entry.runId),
        }
      }

      const [olderEntry, newerEntry] = entries
      const older = await loadRun(config.evidenceDir, olderEntry.runId)
      const newer = await loadRun(config.evidenceDir, newerEntry.runId)

      if (older.probeSet?.hash !== newer.probeSet?.hash) {
        return {
          comparable: false,
          channel: channelId,
          reason: '两次审计的探测集不同（probeSet.hash 不一致），差值不可比',
          probes: { older: older.probeSet?.hash ?? null, newer: newer.probeSet?.hash ?? null },
          runs: [older.runId, newer.runId],
        }
      }

      const channelOf = run => (run.analysis?.channels ?? []).find(channel => channel.id === channelId)
      const olderChannel = channelOf(older)
      const newerChannel = channelOf(newer)
      if (!olderChannel || !newerChannel) {
        return {
          comparable: false,
          channel: channelId,
          reason: '两次 run 里有一侧没有该渠道的记录',
          runs: [older.runId, newer.runId],
        }
      }

      const wanted = Array.isArray(args?.models) && args.models.length > 0
        ? new Set(args.models.map(String))
        : null
      const drift = []
      const changedVerdicts = []

      for (const newerModel of newerChannel.models) {
        if (wanted && !wanted.has(newerModel.model)) continue
        const olderModel = olderChannel.models.find(model => model.model === newerModel.model)
        if (!olderModel) continue

        const olderTokens = olderModel.tokenTable ?? {}
        const newerTokens = newerModel.tokenTable ?? {}
        for (const probe of Object.keys(newerTokens)) {
          if (!(probe in olderTokens)) continue
          const delta = newerTokens[probe] - olderTokens[probe]
          if (delta !== 0) {
            drift.push({ model: newerModel.model, probe, before: olderTokens[probe], after: newerTokens[probe], delta })
          }
        }

        for (const field of ['injection', 'modelSwap', 'billing', 'transport']) {
          const before = olderModel.verdict?.[field]
          const after = newerModel.verdict?.[field]
          if (before !== after) changedVerdicts.push({ model: newerModel.model, field, before, after })
        }
      }

      return {
        comparable: true,
        channel: channelId,
        runs: [
          { runId: older.runId, createdAt: older.createdAt },
          { runId: newer.runId, createdAt: newer.createdAt },
        ],
        probeSet: older.probeSet,
        tokenDrift: drift,
        changedVerdicts,
        summary: drift.length === 0 && changedVerdicts.length === 0
          ? '两次审计在这些维度上没有变化'
          : `${drift.length} 处 token 漂移、${changedVerdicts.length} 处 verdict 变化`,
      }
    },
  }))

  // Listing runs is cheap and useful enough to expose without another tool.
  runtime.toolNames = TOOL_NAMES
  return undefined
}

/** Exposed for tests and for future UI: the run index, newest first. */
export async function listAuditRuns(evidenceDir) {
  return listRuns(evidenceDir)
}