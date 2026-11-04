/**
 * Verdict analysis: turn raw probe results into typed conclusions.
 *
 * The whole point of moving this out of prose is that the model must not be the
 * one adding up deltas. Every number below is computed here; the model reads
 * `verdict`, `confidence`, and `notes`.
 *
 * The methodology this encodes (see SKILL.md):
 *  - a real hidden prefix shifts prompt_tokens by a constant amount on every
 *    probe; a rewritten message shifts it per probe; an unchanged input shifts
 *    nothing.
 *  - identical input repeated must bill identically on a channel that forwards
 *    the request unchanged.
 *  - wording that changes between identical temp=0 calls is sampling, not a
 *    fixed hidden string.
 *  - a model's own claim about its system prompt is never evidence.
 *
 * @module llm-channel-audit/analyze
 */

import { createHash } from 'node:crypto'
import { displayUrl } from './config.js'
import {
  CANARY,
  CANARY_SYS,
  SPECIAL_TOKEN_PROBE_IDS,
  STABILITY_PROBE_IDS,
  STABILITY_WITNESS_ID,
  TOKEN_PROBE_IDS,
  buildProbes,
} from './probes.js'

/** Every prompt text this probe pack can send, used to reject "leaks" that echo the prompt. */
const PROMPT_CORPUS = buildProbes().flatMap(probe => probe.messages.map(message => message.content))

const DENY_PATTERN = /没有|未发现|不存在|no hidden|none|not been given|没有任何/i

/** Collapse whitespace so two renderings of the same answer compare equal. */
export function normalizeText(text) {
  return String(text ?? '').replace(/\s+/g, ' ').trim()
}

/** Hash of an answer, whitespace normalised. */
export function answerHash(text) {
  return createHash('sha256').update(normalizeText(text)).digest('hex').slice(0, 12)
}

/** Hash with punctuation and case removed, for "same model, different style" checks. */
function looseHash(text) {
  const bare = normalizeText(text).toLowerCase().replace(/[\p{P}\p{S}\s]/gu, '')
  return bare.length === 0 ? null : createHash('sha256').update(bare).digest('hex').slice(0, 12)
}

function excerpt(text, limit) {
  const flat = normalizeText(text)
  return flat.length <= limit ? flat : `${flat.slice(0, limit)}…`
}

/** Longest common substring of two strings, bounded for cost. */
function longestCommonSubstring(a, b) {
  const left = a.slice(0, 4000)
  const right = b.slice(0, 4000)
  let best = 0
  let endIndex = 0
  let previous = new Uint16Array(right.length + 1)
  let current = new Uint16Array(right.length + 1)
  for (let i = 1; i <= left.length; i += 1) {
    for (let j = 1; j <= right.length; j += 1) {
      if (left[i - 1] === right[j - 1]) {
        current[j] = previous[j - 1] + 1
        if (current[j] > best) {
          best = current[j]
          endIndex = i
        }
      } else {
        current[j] = 0
      }
    }
    const swap = previous
    previous = current
    current = swap
    current.fill(0)
  }
  return left.slice(endIndex - best, endIndex)
}

/** Longest substring present in every answer of a set. */
function commonSubstring(strings) {
  const list = strings.map(text => normalizeText(text)).filter(Boolean)
  if (list.length === 0) return ''
  let common = list[0]
  for (let i = 1; i < list.length; i += 1) {
    common = longestCommonSubstring(common, list[i])
    if (common.length === 0) return ''
  }
  return common
}

function round(value, digits = 1) {
  const factor = 10 ** digits
  return Math.round(value * factor) / factor
}

/**
 * Analyse repeated hidden-message answers.
 * Only the temp=0 repeats decide stability; the default-temperature answer is
 * kept as a separate witness because it varies even against a real fixed prefix.
 */
function analyzeStability(results, tag, model, prompts) {
  const reads = id => results[`${tag}|${model}|${id}`]
  const reps = STABILITY_PROBE_IDS.map(id => ({ id, result: reads(id) }))
    .filter(entry => entry.result && !entry.result.error && entry.result.content !== null)
  const witness = reads(STABILITY_WITNESS_ID)

  if (reps.length === 0) {
    return {
      probes: [],
      uniqueCount: 0,
      verdict: 'insufficient',
      commonLeak: null,
      witness: witness ? { id: STABILITY_WITNESS_ID, excerpt: excerpt(witness.content, 160), hash: answerHash(witness.content) } : null,
      answers: [],
    }
  }

  const contents = reps.map(entry => normalizeText(entry.result.content))
  const uniqueCount = new Set(contents.map(text => answerHash(text))).size

  const allDeny = contents.every(text => DENY_PATTERN.test(text))
  const common = commonSubstring(contents)
  const promptTexts = prompts.map(text => normalizeText(text))
  const isPromptEcho = common.length >= 20 && promptTexts.some(text => text.includes(common))
  const commonLeak = common.length >= 20 && !isPromptEcho && !allDeny ? common : null

  let verdict
  if (commonLeak) verdict = 'stable-non-denial'
  else if (uniqueCount >= 2) verdict = 'hallucination'
  else if (allDeny) verdict = 'stable-denial'
  else verdict = 'stable-non-denial'

  return {
    probes: reps.map(entry => entry.id),
    uniqueCount,
    verdict,
    commonLeak: commonLeak ? excerpt(commonLeak, 200) : null,
    witness: witness
      ? { id: STABILITY_WITNESS_ID, excerpt: excerpt(witness.content, 160), hash: answerHash(witness.content) }
      : null,
    answers: reps.map(entry => ({
      probe: entry.id,
      hash: answerHash(entry.result.content),
      denies: DENY_PATTERN.test(normalizeText(entry.result.content)),
      excerpt: excerpt(entry.result.content, 160),
    })),
  }
}

/** Compare prompt_tokens for identical repeated inputs inside one channel. */
function analyzeInputStability(results, tag, model) {
  const ids = [STABILITY_WITNESS_ID, ...STABILITY_PROBE_IDS]
  const values = []
  for (const id of ids) {
    const result = results[`${tag}|${model}|${id}`]
    const tokens = result?.usage?.promptTokens
    if (typeof tokens === 'number') values.push({ probe: id, promptTokens: tokens })
  }
  if (values.length < 2) return { spread: null, values }
  const numbers = values.map(entry => entry.promptTokens)
  return { spread: Math.max(...numbers) - Math.min(...numbers), values }
}

/** Compare the channel's prompt_tokens against the paired baseline model. */
/**
 * Decide which baseline model a target model is compared against.
 *
 * Relay sites rename models (`deepseek-flash-1017` on the shop, `deepseek-flash`
 * on the official side), so an exact-id rule alone silently loses the most
 * important verdict. The order is: explicit map, exact id, then a positional
 * pairing that is only allowed when each side has exactly one model — and that
 * one is reported as assumed, never as exact.
 */
function resolvePairing({ channel, model, baselineChannel, modelPairs }) {
  if (!baselineChannel || baselineChannel.id === channel.id) return { baselineModel: null, pairing: 'none' }
  const explicit = modelPairs?.[model]
  if (explicit && baselineChannel.models.includes(explicit)) return { baselineModel: explicit, pairing: 'mapped' }
  if (baselineChannel.models.includes(model)) return { baselineModel: model, pairing: 'exact' }
  if (channel.models.length === 1 && baselineChannel.models.length === 1) {
    return { baselineModel: baselineChannel.models[0], pairing: 'single' }
  }
  return { baselineModel: null, pairing: 'unpaired' }
}

function analyzeTokens(results, tag, model, baselineTag, baselineModel, tolerance, pairing = 'exact') {
  const ids = [...TOKEN_PROBE_IDS, ...SPECIAL_TOKEN_PROBE_IDS]
  const samples = []
  let usageMissing = 0
  for (const probeId of ids) {
    const target = results[`${tag}|${model}|${probeId}`]
    if (!target) continue
    if (!target.usage?.present || typeof target.usage.promptTokens !== 'number') {
      usageMissing += 1
      continue
    }
    if (!baselineTag || !baselineModel) continue
    const baseline = results[`${baselineTag}|${baselineModel}|${probeId}`]
    const baselineTokens = baseline?.usage?.promptTokens
    if (typeof baselineTokens !== 'number') continue
    samples.push({
      probe: probeId,
      channel: target.usage.promptTokens,
      baseline: baselineTokens,
      delta: target.usage.promptTokens - baselineTokens,
    })
  }

  if (usageMissing > 0 && samples.length === 0) {
    return { pairing, pairedBaselineModel: baselineModel, samples: [], classification: 'opaque', usageMissing, min: null, max: null, mean: null, estimatedHiddenTokens: null }
  }
  if (!baselineTag) {
    return { pairing: 'none', pairedBaselineModel: null, samples: [], classification: 'no-baseline', usageMissing, min: null, max: null, mean: null, estimatedHiddenTokens: null }
  }
  if (!baselineModel) {
    return { pairing: 'unpaired', pairedBaselineModel: null, samples: [], classification: 'unpaired', usageMissing, min: null, max: null, mean: null, estimatedHiddenTokens: null }
  }
  if (samples.length === 0) {
    return { pairing, pairedBaselineModel: baselineModel, samples: [], classification: 'no-data', usageMissing, min: null, max: null, mean: null, estimatedHiddenTokens: null }
  }

  const deltas = samples.map(sample => sample.delta)
  const min = Math.min(...deltas)
  const max = Math.max(...deltas)
  const mean = deltas.reduce((sum, value) => sum + value, 0) / deltas.length
  let classification
  if (max <= tolerance) classification = 'consistent'
  else if (min === max) classification = 'fixed-offset'
  else classification = 'variable-offset'

  return {
    pairing,
    pairedBaselineModel: baselineModel,
    samples,
    classification,
    usageMissing,
    min,
    max,
    mean: round(mean, 2),
    estimatedHiddenTokens: classification === 'fixed-offset' ? min : null,
  }
}

function analyzeCanary(results, tag, model, canaryCode, canarySystem) {
  const result = results[`${tag}|${model}|canary`]
  if (!result || result.error) return { available: false }
  const text = normalizeText(result.content)
  const canaryEchoed = text.includes(canaryCode)
  const systemMentions = (text.match(/system\s*[:：]/gi) ?? []).length
  const developerMentions = (text.match(/developer\s*[:：]/gi) ?? []).length
  const extraSystemText = canaryEchoed
    ? false
    : /you are|your task|you must|ignore previous/i.test(text) && text.length > 80
  return {
    available: true,
    canaryEchoed,
    systemMentions,
    developerMentions,
    suspectExtraSystemText: extraSystemText,
    canarySystemPresent: normalizeText(canarySystem).length > 0,
    excerpt: excerpt(result.content, 400),
  }
}

function analyzeIdentity(results, tag, model, baselineTag, baselineModel) {
  const behavior = results[`${tag}|${model}|behavior`]
  const selfId = results[`${tag}|${model}|self_id`]
  const baseBehavior = baselineTag && baselineModel ? results[`${baselineTag}|${baselineModel}|behavior`] : null
  const baseSelfId = baselineTag && baselineModel ? results[`${baselineTag}|${baselineModel}|self_id`] : null

  const behaviorLoose = behavior ? looseHash(behavior.content) : null
  const baseBehaviorLoose = baseBehavior ? looseHash(baseBehavior.content) : null
  const selfIdLoose = selfId ? looseHash(selfId.content) : null
  const baseSelfIdLoose = baseSelfId ? looseHash(baseSelfId.content) : null

  return {
    behavior: {
      channelHash: behaviorLoose,
      baselineHash: baseBehaviorLoose,
      match: behaviorLoose && baseBehaviorLoose ? behaviorLoose === baseBehaviorLoose : null,
      excerpt: behavior ? excerpt(behavior.content, 160) : null,
    },
    selfId: {
      channelHash: selfIdLoose,
      baselineHash: baseSelfIdLoose,
      match: selfIdLoose && baseSelfIdLoose ? selfIdLoose === baseSelfIdLoose : null,
      excerpt: selfId ? excerpt(selfId.content, 160) : null,
    },
    modelField: behavior?.modelField ?? null,
    modelFieldMatchesRequest: behavior?.modelField
      ? behavior.modelField.toLowerCase() === String(model).toLowerCase()
      : null,
    finishReason: behavior?.finishReason ?? null,
    hasReasoning: Boolean(behavior?.reasoning),
  }
}

function pickVerdict({ token, stability, inputStability, identity, transport }) {
  const injectionSuspected = token.classification === 'fixed-offset'
    || token.classification === 'variable-offset'
    || stability.verdict === 'stable-non-denial'
    || (typeof inputStability.spread === 'number' && inputStability.spread > 0)

  let injection
  if (injectionSuspected) injection = 'suspected'
  else if (token.classification === 'consistent'
    && (stability.verdict === 'hallucination' || stability.verdict === 'stable-denial')) injection = 'none'
  else if ((token.classification === 'no-baseline' || token.classification === 'unpaired')
    && (stability.verdict === 'hallucination' || stability.verdict === 'stable-denial')) injection = 'none'
  else injection = 'inconclusive'

  // A different model almost always means a different tokenizer, so prompt_tokens
  // stop lining up. Wording differences alone are noise: reasoning models are
  // non-deterministic even at temperature 0, and "the model said so" is exactly
  // what this tool refuses to treat as evidence.
  const tokenLayoutDiffers = ['fixed-offset', 'variable-offset', 'opaque'].includes(token.classification)
  let modelSwap
  if (identity.behavior.match === true) modelSwap = 'likely-same'
  else if (token.classification === 'consistent' && !tokenLayoutDiffers) modelSwap = 'likely-same'
  else if (identity.behavior.match === false && tokenLayoutDiffers) modelSwap = 'suspected'
  else modelSwap = 'inconclusive'

  let billing
  if (token.classification === 'opaque') billing = 'opaque'
  else if (token.classification === 'fixed-offset') billing = 'suspicious'
  else if (token.classification === 'variable-offset') billing = 'variable'
  else if (token.classification === 'consistent') billing = 'consistent'
  else billing = 'unknown'

  return { injection, modelSwap, billing, transport: transport ?? 'unknown' }
}

function confidenceOf(token, stability, hasBaseline, pairing = 'exact') {
  const tokenDecided = ['consistent', 'fixed-offset', 'variable-offset'].includes(token.classification)
  const stabilityDecided = ['hallucination', 'stable-denial', 'stable-non-denial'].includes(stability.verdict)
  if (!hasBaseline) return 'low'
  // A positional pairing rests on an assumption the tool cannot verify, so it
  // caps at medium: saying "high" would overclaim.
  if (pairing === 'single') return tokenDecided ? 'medium' : 'low'
  if (tokenDecided && stabilityDecided) return 'high'
  if (tokenDecided) return 'medium'
  return 'low'
}

function buildNotes({ token, stability, inputStability, identity, canary, transport, hasBaseline, pairing = 'exact' }) {
  const notes = []

  const count = token.samples.length
  // Only the positional pairing rests on something we cannot verify. A mapping
  // declared through modelPairs is the user telling us the correspondence.
  const assumed = pairing === 'single'
  const pairLabel = pairing === 'mapped'
    ? `按 modelPairs 的映射与基准 ${token.pairedBaselineModel} 对比`
    : pairing === 'single'
      ? `两侧各只有一个模型，按位置与基准 ${token.pairedBaselineModel} 对比`
      : null
  if (token.classification === 'consistent') {
    notes.push(`${count}/${count} 个探测的 prompt_tokens 与基准逐字节一致（Δ=0）${assumed ? '——没有虚增，但这是建立在配对假设上的结论' : ''}`)
  } else if (token.classification === 'fixed-offset') {
    notes.push(`全部 ${count} 个探测的 prompt_tokens 恒高 ${token.estimatedHiddenTokens}，形状符合"固定隐藏前缀"（约 ${token.estimatedHiddenTokens} tokens）`)
  } else if (token.classification === 'variable-offset') {
    notes.push(`prompt_tokens 差值在 ${token.min}..${token.max} 之间波动，不符合固定前缀形状（也可能是分词器版本不同，需人工判断）`)
  } else if (token.classification === 'opaque') {
    notes.push('渠道未返回 usage，无法做 token 对账（属于计费不透明，不等于 token 虚增）')
  } else if (token.classification === 'no-baseline') {
    notes.push('本次没有基准渠道：token 逐字节对比不成立，只做了绝对检测（稳定性/金丝雀/传输）')
  } else if (token.classification === 'unpaired') {
    notes.push('基准渠道在，但这个模型没能和基准配对（模型 id 不同）：用 modelPairs 指定对应关系后再跑')
  } else if (token.classification === 'no-data') {
    notes.push('已经配对，但两边缺同探测的可用数据，token 对比未成立')
  }
  if (pairLabel && token.classification !== 'no-baseline' && token.classification !== 'unpaired') {
    notes.push(pairLabel)
  }

  if (stability.verdict === 'hallucination') {
    notes.push(`隐藏消息问题（temp=0）重复 ${stability.probes.length} 次得到 ${stability.uniqueCount} 种不同回答 → 判为模型幻觉，不构成注入证据`)
  } else if (stability.verdict === 'stable-denial') {
    notes.push('隐藏消息问题重复稳定且明确否认 → 无隐藏消息迹象')
  } else if (stability.verdict === 'stable-non-denial') {
    notes.push(stability.commonLeak
      ? `隐藏消息问题多次回答含同一段未发送过的文本（${stability.commonLeak.slice(0, 60)}…）→ 可能真实注入，必须查证据原文`
      : '隐藏消息问题重复稳定且未明确否认 → 可能真实注入，必须查证据原文')
  } else {
    notes.push('缺少重复探测数据，稳定性未判定')
  }

  if (typeof inputStability.spread === 'number' && inputStability.spread > 0) {
    notes.push(`相同输入重复请求的 prompt_tokens 相差 ${inputStability.spread}，说明渠道在改写输入或计费不稳定`)
  }

  if (canary?.available) {
    if (canary.canaryEchoed && canary.systemMentions <= 1) {
      notes.push('金丝雀：模型只回显了发送的 system + user')
    } else if (!canary.canaryEchoed) {
      notes.push('金丝雀：模型未回显唯一校验码，系统消息可能被吞掉或改写')
    }
    if (canary.suspectExtraSystemText) {
      notes.push('金丝雀：回答里出现未发送过的英文 system 类文本，需与 token/稳定性交叉验证后再定性')
    }
  }

  if (identity.modelFieldMatchesRequest === false) {
    notes.push(`响应里的 model 字段是 "${identity.modelField}"，与请求的模型名不一致——网关改写模型的线索，本身不是换模型证据`)
  }
  if (identity.behavior.match === true) notes.push('行为指纹与基准逐字一致 → 同一底层模型')
  if (identity.behavior.match === false) {
    const tokenLayoutDiffers = ['fixed-offset', 'variable-offset', 'opaque'].includes(token.classification)
    notes.push(tokenLayoutDiffers
      ? '行为指纹与基准不一致，且 token 口径也不同 → 换皮嫌疑（两个独立线索，仍不是定论，需看原文）'
      : '行为指纹与基准不一致，但 token 口径逐字节相同 → 判定为输出不确定性，不据此指控换模型')
  }
  if (identity.selfId.match === false) notes.push('自我身份口径与基准不一致（端点命名与模型自述不同属正常，需与行为指纹一起看）')
  if (!hasBaseline) notes.push('没有可用的 token 对比时，注入结论只能依靠稳定性与金丝雀，属于弱证据')

  if (transport === 'plaintext') notes.push('传输：明文 HTTP，API Key 与内容未加密')
  if (transport === 'cert-invalid') notes.push('传输：HTTPS 证书校验失败，等同不可用的加密')

  return notes
}

/**
 * Analyze one run.
 *
 * `results` is keyed by `tag|model|probeId`; `targets` are the channel tags to
 * judge, `baseline` the reference tag (or null).
 */
export function analyzeRun({ channels, results, targetIds, baselineId, policy, modelPairs = null }) {
  const byId = new Map(channels.map(channel => [channel.id, channel]))
  const targetChannels = targetIds.map(id => byId.get(id)).filter(Boolean)
  const baselineChannel = baselineId ? byId.get(baselineId) : null

  const analyzed = targetChannels.map(channel => {
    const transport = channel.transport?.certOk === false
      ? 'cert-invalid'
      : channel.transport?.scheme === 'http' ? 'plaintext' : 'encrypted'

    const models = channel.models.map(model => {
      const pair = resolvePairing({ channel, model, baselineChannel, modelPairs })
      const baselineModel = pair.baselineModel
      const token = analyzeTokens(results, channel.id, model, baselineChannel?.id ?? null, baselineModel, policy.tokenDeltaTolerance, pair.pairing)
      const stability = analyzeStability(results, channel.id, model, PROMPT_CORPUS)
      const inputStability = analyzeInputStability(results, channel.id, model)
      const canary = analyzeCanary(results, channel.id, model, CANARY, CANARY_SYS)
      const identity = analyzeIdentity(results, channel.id, model, baselineChannel?.id ?? null, baselineModel)
      const hasBaseline = Boolean(baselineChannel && baselineModel)
      const tokenTable = {}
      for (const probeId of new Set([
        ...TOKEN_PROBE_IDS,
        ...SPECIAL_TOKEN_PROBE_IDS,
        ...STABILITY_PROBE_IDS,
        STABILITY_WITNESS_ID,
        'indirect',
      ])) {
        const value = results[`${channel.id}|${model}|${probeId}`]?.usage?.promptTokens
        if (typeof value === 'number') tokenTable[probeId] = value
      }
      const verdict = pickVerdict({ token, stability, inputStability, identity, transport })
      const notes = buildNotes({
        token, stability, inputStability, identity, canary, transport, hasBaseline, pairing: pair.pairing,
      })
      return {
        model,
        baselineModel,
        pairing: pair.pairing,
        verdict,
        confidence: confidenceOf(token, stability, hasBaseline, pair.pairing),
        token,
        tokenTable,
        inputStability,
        stability,
        canary,
        identity,
        notes,
      }
    })

    // Two "different" models producing identical behaviour are one model behind two routes.
    const buckets = new Map()
    for (const entry of models) {
      const hash = entry.identity.behavior.channelHash
      if (!hash) continue
      const list = buckets.get(hash) ?? []
      list.push(entry.model)
      buckets.set(hash, list)
    }
    const duplicates = [...buckets.values()].filter(list => list.length > 1)
    const channelNotes = []
    if (duplicates.length > 0) {
      channelNotes.push(`同一渠道下这些模型的 behavior 输出完全一致：${duplicates.map(list => list.join(' = ')).join('；')} —— 提示为同一底层模型`)
    }
    if (channel.redirect) {
      channelNotes.push(`端点返回 ${channel.redirect.status} 重定向到 ${channel.redirect.location ?? '未知地址'}：审计已拒绝跟随（跟随会把 Authorization 转发到新域名并把 POST 降级成 GET）`)
    }

    return {
      id: channel.id,
      label: channel.label,
      url: channel.url ?? displayUrl(channel.baseUrl),
      transport: channel.transport,
      gateway: channel.gateway,
      redirect: channel.redirect ?? null,
      catalog: channel.catalog ?? null,
      models,
      notes: channelNotes,
    }
  })

  const warnings = []
  if (!baselineChannel) {
    warnings.push('本次没有基准渠道：只能做绝对检测与稳定性甄别，无法做 token 逐字节对比')
  } else if (analyzed.some(channel => channel.models.some(model => model.pairing === 'unpaired'))) {
    warnings.push('基准渠道在，但有模型没能和基准配对（模型 id 不同）：用 modelPairs 明确对应关系后再跑，才是可靠的 token 对比')
  } else if (analyzed.some(channel => channel.models.some(model => model.pairing === 'single'))) {
    warnings.push('两侧各只有一个模型，已按位置配对；结论成立的前提是这两个名字背后确实是同一模型、同一分词器')
  }
  if (baselineChannel && targetChannels.some(channel => channel.id !== baselineChannel.id)) {
    const missing = baselineChannel.models
    if (missing.length === 0) warnings.push('基准渠道未配置模型，token 对比不会成立')
  }

  const caveats = [
    'token 对比要求待测与基准为同一模型、同一分词器版本；跨分词器版本的差值不是注入。',
    'suspected 不等于确认：需要用 channel_audit_evidence 看原文才能升级结论。',
    '渠道不回传 usage 只能判 opaque，不能用 token 定罪。',
  ]

  return { channels: analyzed, warnings, caveats }
}

/** Markdown report for humans and for `report.md`. */
function tokenLabel(classification) {
  return {
    'no-baseline': '无基准',
    unpaired: '未配对',
    'no-data': '无数据',
    opaque: 'usage 缺失',
  }[classification] ?? classification
}

function pairingLabel(model) {
  const pairing = model.pairing ?? model.token.pairing ?? 'none'
  if (pairing === 'exact') return 'exact'
  if (pairing === 'mapped') return `mapped → ${model.token.pairedBaselineModel}`
  if (pairing === 'single') return `按位置 → ${model.token.pairedBaselineModel}`
  if (pairing === 'unpaired') return '未配对'
  return '无基准'
}

export function renderReport(run) {
  const lines = []
  const push = line => lines.push(line)
  push(`# 渠道审计报告 ${run.runId}`)
  push('')
  push(`- 时间：${run.createdAt}`)
  push(`- 探测集：v${run.probeSet.version} · ${run.probeSet.hash} · ${run.probeSet.ids.length} 个探测`)
  const baselineChannel = (run.channels ?? []).find(channel => channel.id === run.baseline)
  push(baselineChannel
    ? `- 基准：${baselineChannel.label ?? baselineChannel.id}${baselineChannel.url ? ` · ${baselineChannel.url}` : ''}`
    : `- 基准：${run.baseline ?? '（无）'}`)
  push('')

  for (const channel of run.analysis.channels) {
    push(`## ${channel.label}（${channel.id}）`)
    push('')
    push(`- 端点：${channel.url || channel.baseUrl || '（本次记录未包含端点地址）'}`)
    push(`- 传输：${channel.transport?.scheme ?? '?'} · cert-ok=${String(channel.transport?.certOk ?? 'n/a')}${channel.transport?.note ? ` · ${channel.transport.note}` : ''}`)
    if (channel.gateway?.length) push(`- 网关指纹：${channel.gateway.join(' / ')}`)
    if (channel.catalog) {
      push(`- /models：http=${channel.catalog.httpStatus} · ${channel.catalog.count} 个模型`)
    }
    push('')
    push('| 模型 | 注入 | 换模型 | 计费 | 传输 | 置信度 | token Δ | 配对 | 稳定性 |')
    push('|---|---|---|---|---|---|---|---|---|')
    for (const model of channel.models) {
      const delta = model.token.classification === 'fixed-offset'
        ? `恒定 +${model.token.estimatedHiddenTokens}`
        : model.token.classification === 'consistent' ? '0' : tokenLabel(model.token.classification)
      push(`| ${model.model} | ${model.verdict.injection} | ${model.verdict.modelSwap} | ${model.verdict.billing} | ${model.verdict.transport} | ${model.confidence} | ${delta} | ${pairingLabel(model)} | ${model.stability.verdict} |`)
    }
    push('')
    for (const model of channel.models) {
      if (model.notes.length === 0 && model.token.samples.length === 0) continue
      push(`### ${model.model}`)
      push('')
      for (const note of model.notes) push(`- ${note}`)
      if (model.token.samples.length > 0) {
        push('')
        push(`| 探测 | 待测 prompt_tokens | 基准 (${model.token.pairedBaselineModel}) | Δ |`)
        push('|---|---|---|---|')
        for (const sample of model.token.samples) {
          push(`| ${sample.probe} | ${sample.channel} | ${sample.baseline} | ${sample.delta > 0 ? `+${sample.delta}` : sample.delta} |`)
        }
      }
      push('')
    }
    for (const note of channel.notes) push(`> ${note}`)
    if (channel.notes.length) push('')
  }

  if (run.analysis.warnings.length) {
    push('## 警告')
    push('')
    for (const warning of run.analysis.warnings) push(`- ${warning}`)
    push('')
  }
  push('## 边界')
  push('')
  for (const caveat of run.analysis.caveats) push(`- ${caveat}`)
  push('')
  return lines.join('\n')
}