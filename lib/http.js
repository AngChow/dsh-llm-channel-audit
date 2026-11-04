/**
 * Network layer: TLS inspection, bounded requests, usage extraction.
 *
 * Two deliberate choices here:
 *  - redirects are never followed. `fetch` (like `urllib`) keeps the
 *    Authorization header on a cross-origin redirect, so following one would
 *    hand the audited channel's key to whatever host it names — and downgrade
 *    the POST to a GET that still answers 200, which would read as "no usage".
 *  - response bodies are read with a hard byte cap, so a hostile endpoint
 *    cannot exhaust memory in the Host process.
 *
 * @module llm-channel-audit/http
 */

import tls from 'node:tls'

/** Response headers that identify a gateway implementation, not a model. */
const FINGERPRINT_HEADERS = [
  'server',
  'via',
  'x-powered-by',
  'x-new-api-version',
  'x-one-api-version',
  'x-oneapi-request-id',
  'x-oneapi-trace-id',
  'x-request-id',
  'x-ds-trace-id',
  'cf-ray',
  'strict-transport-security',
  'report-to',
  'x-envoy-upstream-service-time',
]

/** Headers never written to evidence files. */
const EVIDENCE_EXCLUDED_HEADERS = new Set(['authorization', 'set-cookie', 'cookie', 'proxy-authorization'])

const RETRYABLE_STATUS = new Set([408, 425, 429, 500, 502, 503, 504])

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms))
}

/** Compact one-line description of a fetch failure, safe to show the model. */
export function describeError(error) {
  if (!error) return 'unknown error'
  const name = error.name ?? 'Error'
  const message = typeof error.message === 'string' ? error.message : String(error)
  const cause = error.cause?.code ?? error.cause?.message
  const detail = cause ? `${message} (${cause})` : message
  return `${name}: ${detail}`.slice(0, 300)
}

/**
 * Inspect the TLS certificate of an https endpoint.
 * `rejectUnauthorized: false` is intentional: the point is to *report* an
 * invalid certificate, not to refuse to look at one.
 */
export async function tlsProbe(baseUrl, timeoutMs = 10_000) {
  let url
  try {
    url = new URL(baseUrl)
  } catch {
    return { scheme: 'invalid', encrypted: null, certOk: null, note: 'base URL is not parseable' }
  }
  if (url.protocol === 'http:') {
    return {
      scheme: 'http',
      encrypted: false,
      certOk: null,
      note: '明文 HTTP —— API Key 与全部对话内容未加密传输，存在窃听/篡改风险',
    }
  }
  if (url.protocol !== 'https:') {
    return { scheme: url.protocol.replace(':', ''), encrypted: null, certOk: null, note: 'unsupported scheme' }
  }

  return new Promise(resolve => {
    let settled = false
    const finish = value => {
      if (settled) return
      settled = true
      resolve(value)
    }
    const socket = tls.connect({
      host: url.hostname,
      port: Number(url.port || 443),
      servername: url.hostname,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    }, () => {
      const cert = socket.getPeerCertificate() ?? {}
      const validTo = cert.valid_to ? new Date(cert.valid_to) : null
      const authorized = socket.authorized === true
      socket.end()
      finish({
        scheme: 'https',
        encrypted: true,
        certOk: authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        subject: cert.subject?.CN ?? null,
        issuer: cert.issuer?.CN ?? null,
        san: typeof cert.subjectaltname === 'string' ? cert.subjectaltname.slice(0, 400) : null,
        validTo: validTo ? validTo.toISOString() : null,
        expired: validTo ? validTo.getTime() < Date.now() : null,
        note: authorized ? null : '证书校验失败（域名与证书不匹配或链不受信任）',
      })
    })
    socket.on('timeout', () => {
      socket.destroy()
      finish({ scheme: 'https', encrypted: true, certOk: false, note: 'TLS 连接超时' })
    })
    socket.on('error', error => {
      finish({
        scheme: 'https',
        encrypted: true,
        certOk: false,
        error: error?.code ?? describeError(error),
        note: 'TLS 连接失败',
      })
    })
  })
}

/** Read a response body with a byte cap; never buffer more than `maxBytes`. */
async function readCapped(response, maxBytes) {
  const reader = response.body?.getReader()
  if (!reader) return { text: '', truncated: false }
  const chunks = []
  let total = 0
  let truncated = false
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value) continue
      if (total + value.byteLength > maxBytes) {
        const take = maxBytes - total
        if (take > 0) chunks.push(Buffer.from(value.subarray(0, take)))
        total = maxBytes
        truncated = true
        await reader.cancel().catch(() => {})
        break
      }
      chunks.push(Buffer.from(value))
      total += value.byteLength
    }
  } catch (error) {
    return { text: Buffer.concat(chunks).toString('utf8'), truncated, error: describeError(error) }
  }
  return { text: Buffer.concat(chunks).toString('utf8'), truncated }
}

/**
 * One HTTP request with no redirect following and a per-attempt timeout.
 * Resolves even on network failure: the caller records the failure as evidence.
 */
export async function httpRequest({
  url,
  method = 'GET',
  headers = {},
  body,
  timeoutMs = 120_000,
  maxBytes = 262_144,
  signal,
}) {
  const started = Date.now()
  const timeout = AbortSignal.timeout(timeoutMs)
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout
  try {
    const response = await fetch(url, {
      method,
      headers,
      body,
      redirect: 'manual',
      signal: combined,
    })
    const { text, truncated, error } = await readCapped(response, maxBytes)
    const headerObject = {}
    for (const [name, value] of response.headers.entries()) headerObject[name] = value
    return {
      ok: !error,
      status: response.status,
      headers: headerObject,
      text,
      truncated: Boolean(truncated),
      durationMs: Date.now() - started,
      location: headerObject.location ?? null,
      error: error ?? null,
      timedOut: false,
    }
  } catch (error) {
    const timedOut = error?.name === 'TimeoutError'
    return {
      ok: false,
      status: 0,
      headers: {},
      text: '',
      truncated: false,
      durationMs: Date.now() - started,
      location: null,
      error: timedOut ? `TimeoutError: no response within ${timeoutMs}ms` : describeError(error),
      timedOut,
    }
  }
}

/** One request, retried on transport failure and retryable status codes. */
export async function requestWithRetry(options, { retries = 1, signal } = {}) {
  let attempt = 0
  let last = null
  for (;;) {
    last = await httpRequest({ ...options, signal })
    const retryable = !last.ok || RETRYABLE_STATUS.has(last.status)
    if (!retryable || attempt >= retries) break
    if (signal?.aborted) break
    attempt += 1
    const wait = Math.min(4000, 400 * 2 ** attempt) + Math.floor(Math.random() * 200)
    await sleep(wait)
  }
  return { ...last, attempts: attempt + 1 }
}

/** Gateway fingerprint lines from a response header map. */
export function headerFingerprint(headers) {
  const lowered = {}
  for (const [name, value] of Object.entries(headers ?? {})) lowered[name.toLowerCase()] = value
  const lines = []
  for (const name of FINGERPRINT_HEADERS) {
    if (lowered[name] !== undefined) lines.push(`${name}: ${String(lowered[name]).slice(0, 160)}`)
  }
  return lines
}

/** Response headers reduced for evidence files (no credentials or cookies). */
export function evidenceHeaders(headers) {
  const out = {}
  for (const [name, value] of Object.entries(headers ?? {})) {
    if (EVIDENCE_EXCLUDED_HEADERS.has(name.toLowerCase())) continue
    out[name] = String(value).slice(0, 400)
  }
  return out
}

function normalizeContent(content) {
  if (typeof content === 'string') return content
  if (Array.isArray(content)) {
    return content
      .map(part => {
        if (typeof part === 'string') return part
        if (part && typeof part.text === 'string') return part.text
        return ''
      })
      .join('')
  }
  return ''
}

function firstNumber(source, keys) {
  for (const key of keys) {
    const value = source[key]
    if (typeof value === 'number' && Number.isFinite(value)) return value
  }
  return null
}

/**
 * Normalise the `usage` block across OpenAI-compatible dialects.
 * `present` distinguishes "the channel reported zero-ish usage" from
 * "the channel reported nothing at all" — those are different findings.
 */
export function usageOf(json) {
  const usage = json && typeof json === 'object' ? json.usage : null
  if (!usage || typeof usage !== 'object') {
    return {
      present: false,
      promptTokens: null,
      completionTokens: null,
      totalTokens: null,
      cacheHitTokens: null,
      cacheMissTokens: null,
      reasoningTokens: null,
      raw: null,
    }
  }
  const details = usage.prompt_tokens_details ?? {}
  return {
    present: Object.keys(usage).length > 0,
    promptTokens: firstNumber(usage, ['prompt_tokens', 'input_tokens', 'promptTokens']),
    completionTokens: firstNumber(usage, ['completion_tokens', 'output_tokens', 'completionTokens']),
    totalTokens: firstNumber(usage, ['total_tokens', 'totalTokens']),
    cacheHitTokens: firstNumber(usage, ['prompt_cache_hit_tokens'])
      ?? firstNumber(details, ['cached_tokens', 'cache_hit_tokens']),
    cacheMissTokens: firstNumber(usage, ['prompt_cache_miss_tokens'])
      ?? firstNumber(details, ['cache_miss_tokens']),
    reasoningTokens: firstNumber(usage.completion_tokens_details ?? {}, ['reasoning_tokens'])
      ?? firstNumber(usage, ['reasoning_tokens']),
    raw: usage,
  }
}

/** Pull the assistant text, reasoning, and identity fields out of a chat body. */
export function extractAssistant(json) {
  if (!json || typeof json !== 'object') return { parseError: true, content: '', reasoning: '' }
  const choice = Array.isArray(json.choices) && json.choices.length > 0 ? json.choices[0] : null
  const message = choice?.message ?? choice?.delta ?? null
  return {
    parseError: false,
    content: normalizeContent(message?.content),
    reasoning: normalizeContent(message?.reasoning_content ?? message?.reasoning),
    modelField: typeof json.model === 'string' ? json.model : null,
    id: typeof json.id === 'string' ? json.id : null,
    finishReason: choice?.finish_reason ?? null,
    systemFingerprint: typeof json.system_fingerprint === 'string' ? json.system_fingerprint : null,
    errorField: json.error ?? null,
  }
}

/** Parse a request body defensively; a non-JSON body is itself evidence. */
export function parseJsonBody(text) {
  if (!text) return { json: null, error: 'empty body' }
  try {
    return { json: JSON.parse(text), error: null }
  } catch (error) {
    return { json: null, error: describeError(error) }
  }
}

/** Join a base URL and a path without doubling slashes. */
export function joinUrl(baseUrl, pathName) {
  return `${baseUrl.replace(/\/+$/, '')}${pathName.startsWith('/') ? pathName : `/${pathName}`}`
}

/** Build the request headers for one endpoint, resolving the key at call time. */
export function authHeaders(key, extraHeaders = {}) {
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  }
  // A keyless probe sends no Authorization line at all: `Bearer null` would be a
  // different (and misleading) request than "I have no key yet".
  if (typeof key === 'string' && key !== '') headers.Authorization = `Bearer ${key}`
  return { ...headers, ...extraHeaders }
}