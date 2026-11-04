/**
 * Configuration schema, validation, and credential reference handling.
 *
 * A channel is a named endpoint. Tools never accept a URL or a key from the
 * model: they accept a channel id, and the key is resolved from the credential
 * store at the moment of use. That is the whole point of this plugin — an audit
 * tool that leaked keys would be self-defeating.
 *
 * @module llm-channel-audit/config
 */

import { homedir } from 'node:os'
import path from 'node:path'

/** Credential reference grammar shared with the DSH credential store. */
const CREDENTIAL_REF_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/

/** Channel id grammar (used in tool arguments and file names). */
const CHANNEL_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

const APPROVAL_MODES = ['always', 'above', 'off']

export const DEFAULT_EVIDENCE_DIR = path.join(homedir(), '.dsh', 'llm-channel-audit')

function fail(message) {
  throw new Error(`[llm-channel-audit] config: ${message}`)
}

function requireString(value, label, { allowEmpty = false } = {}) {
  if (typeof value !== 'string') fail(`${label} must be a string`)
  const trimmed = value.trim()
  if (!trimmed && !allowEmpty) fail(`${label} must not be empty`)
  return trimmed
}

function parseBaseUrl(value, label) {
  const raw = requireString(value, label)
  let url
  try {
    url = new URL(raw)
  } catch {
    fail(`${label} "${raw}" is not a valid URL`)
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    fail(`${label} must start with http:// or https:// (got ${url.protocol})`)
  }
  if (url.username || url.password) {
    fail(`${label} must not embed credentials; use credentialRef`)
  }
  if (url.search) {
    fail(`${label} must not carry a query string; the key belongs in credentialRef`)
  }
  // Keep a normalised base without a trailing slash so `/chat/completions` joins cleanly.
  return url.toString().replace(/\/+$/, '')
}

function parseModelList(value, label) {
  // An empty list is a legitimate first state: it lets the free doctor read the
  // endpoint's /models catalogue before the user knows the exact ids.
  if (value === undefined || value === null) return []
  if (!Array.isArray(value)) fail(`${label} must be an array of model ids`)
  if (value.length > 8) fail(`${label} must contain at most 8 model ids`)
  const models = value.map((model, index) => requireString(model, `${label}[${index}]`))
  if (new Set(models).size !== models.length) fail(`${label} contains duplicates`)
  return models
}

function parseChannel(id, raw) {
  if (!CHANNEL_ID_PATTERN.test(id)) {
    fail(`channel id "${id}" must match ${CHANNEL_ID_PATTERN}`)
  }
  if (!raw || typeof raw !== 'object') fail(`channels.${id} must be an object`)

  const baseUrl = parseBaseUrl(raw.baseUrl, `channels.${id}.baseUrl`)
  const credentialRef = requireString(raw.credentialRef, `channels.${id}.credentialRef`)
  if (!CREDENTIAL_REF_PATTERN.test(credentialRef)) {
    fail(`channels.${id}.credentialRef "${credentialRef}" is not a valid credential reference`)
  }
  const models = parseModelList(raw.models, `channels.${id}.models`)

  let expectModels = null
  if (raw.expectModels !== undefined && raw.expectModels !== null) {
    if (!Array.isArray(raw.expectModels)) fail(`channels.${id}.expectModels must be an array`)
    expectModels = raw.expectModels.map((model, index) =>
      requireString(model, `channels.${id}.expectModels[${index}]`))
  }

  const headers = {}
  for (const [name, value] of Object.entries(raw.headers ?? {})) {
    if (name.toLowerCase() === 'authorization') {
      fail(`channels.${id}.headers must not set Authorization; it comes from credentialRef`)
    }
    headers[name] = requireString(value, `channels.${id}.headers.${name}`)
  }

  return {
    id,
    label: raw.label === undefined ? id : requireString(raw.label, `channels.${id}.label`),
    baseUrl,
    credentialRef,
    models,
    expectModels,
    headers,
    note: raw.note === undefined ? null : requireString(raw.note, `channels.${id}.note`),
  }
}

function positiveInt(value, fallback, label, { min, max }) {
  if (value === undefined || value === null) return fallback
  if (!Number.isInteger(value)) fail(`${label} must be an integer`)
  if (value < min || value > max) fail(`${label} must be between ${min} and ${max}`)
  return value
}

/**
 * Validate the raw Loader row config. Throws loudly at load: a broken channel
 * definition must not silently degrade into "audited with no baseline".
 */
export function resolveConfig(raw) {
  const input = raw && typeof raw === 'object' ? raw : {}

  const channels = {}
  for (const [id, channel] of Object.entries(input.channels ?? {})) {
    channels[id] = parseChannel(id, channel)
  }

  let defaultBaseline = null
  if (input.defaultBaseline !== undefined && input.defaultBaseline !== null) {
    defaultBaseline = requireString(input.defaultBaseline, 'defaultBaseline')
    if (!channels[defaultBaseline]) {
      fail(`defaultBaseline "${defaultBaseline}" is not a declared channel`)
    }
  }

  const probe = input.probe ?? {}
  const rawApproval = input.approval ?? {}
  const approvalMode = rawApproval.mode === undefined ? 'always' : requireString(rawApproval.mode, 'approval.mode')
  if (!APPROVAL_MODES.includes(approvalMode)) {
    fail(`approval.mode "${approvalMode}" must be one of ${APPROVAL_MODES.join(', ')}`)
  }

  return Object.freeze({
    evidenceDir: input.evidenceDir === undefined
      ? DEFAULT_EVIDENCE_DIR
      : requireString(input.evidenceDir, 'evidenceDir'),
    channels: Object.freeze(channels),
    defaultBaseline,
    probe: Object.freeze({
      repeats: positiveInt(probe.repeats, 3, 'probe.repeats', { min: 1, max: 6 }),
      timeoutMs: positiveInt(probe.timeoutMs, 120_000, 'probe.timeoutMs', { min: 5_000, max: 600_000 }),
      maxConcurrency: positiveInt(probe.maxConcurrency, 3, 'probe.maxConcurrency', { min: 1, max: 8 }),
      maxBodyBytes: positiveInt(probe.maxBodyBytes, 262_144, 'probe.maxBodyBytes', { min: 4_096, max: 1_048_576 }),
      retries: positiveInt(probe.retries, 1, 'probe.retries', { min: 0, max: 3 }),
      temperature: typeof probe.temperature === 'number' ? probe.temperature : null,
    }),
    verdict: Object.freeze({
      tokenDeltaTolerance: positiveInt(
        input.verdict?.tokenDeltaTolerance, 0, 'verdict.tokenDeltaTolerance', { min: 0, max: 32 }),
    }),
    approval: Object.freeze({
      mode: approvalMode,
      aboveRequests: positiveInt(
        rawApproval.aboveRequests, 0, 'approval.aboveRequests', { min: 0, max: 10_000 }),
    }),
    waiting: Object.freeze({
      waitMs: positiveInt(input.waiting?.waitMs, 120_000, 'waiting.waitMs', { min: 0, max: 900_000 }),
    }),
    storage: Object.freeze({
      keepRuns: positiveInt(input.storage?.keepRuns, 100, 'storage.keepRuns', { min: 5, max: 1_000 }),
    }),
  })
}

/** Look up one channel or throw a model-facing error that lists what exists. */
export function getChannel(config, id) {
  const channel = config.channels[id]
  if (!channel) {
    const known = Object.keys(config.channels)
    throw new Error(
      `[llm-channel-audit] unknown channel "${id}"`
      + (known.length ? `; declared: ${known.join(', ')}` : '; no channels are configured in cordis.patch.yml'),
    )
  }
  return channel
}

/** Human-facing URL with no credentials, query, or fragment. */
export function displayUrl(baseUrl) {
  try {
    const url = new URL(baseUrl)
    const pathname = url.pathname.replace(/\/+$/, '')
    return `${url.protocol}//${url.host}${pathname}`
  } catch {
    return baseUrl
  }
}
/**
 * Build a throwaway channel from an inline endpoint, for the "paste a URL and a
 * key and go" flow. The key is returned separately and never enters the channel
 * object, because that object is copied into run.json and the report.
 */
export function channelFromEndpoint(raw, { id = 'adhoc', label } = {}) {
  if (!raw || typeof raw !== 'object') fail('endpoint must be an object')
  const baseUrl = parseBaseUrl(raw.baseUrl, 'endpoint.baseUrl')
  const models = parseModelList(raw.models, 'endpoint.models')
  const apiKey = typeof raw.apiKey === 'string' && raw.apiKey.trim() !== '' ? raw.apiKey.trim() : null
  const named = typeof raw.label === 'string' && raw.label.trim() !== '' ? raw.label.trim() : label
  return {
    channel: {
      id,
      label: named || `临时端点 ${displayUrl(baseUrl)}`,
      baseUrl,
      credentialRef: apiKey ? 'INLINE' : null,
      models,
      expectModels: null,
    },
    apiKey,
  }
}
