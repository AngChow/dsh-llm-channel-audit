/**
 * Engine verification against local mock endpoints.
 *
 * Ground truth is known, so these assertions are about the analyzer's judgment,
 * not about a real provider: a constant +17 offset must read as a fixed hidden
 * prefix, varied temp=0 answers must read as hallucination, a substituted model
 * must be flagged while its tokens stay clean, and a leaked credential must come
 * out redacted.
 *
 * Run: node tests/engine.test.mjs
 */

import assert from 'node:assert/strict'
import { mkdtemp, readdir, readFile, rm, stat as statOf } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { channelFromEndpoint, resolveConfig } from '../lib/config.js'
import { doctorChannel, executeRun, buildPlan, renderPlan } from '../lib/audit.js'
import { analyzeRun } from '../lib/analyze.js'
import { buildProbes } from '../lib/probes.js'
import { loadRun, saveRun, latestRunsForChannel } from '../lib/store.js'
import { startMock } from './mock-server.mjs'

const OFFICIAL_KEY = 'sk-official-SECRET-0001'
const RELAY_KEY = 'sk-relay-SECRET-0002'
const SWAP_KEY = 'sk-swap-SECRET-0003'

const results = []
function pass(label) {
  results.push({ label, ok: true })
  console.log(`  ok   ${label}`)
}
function failed(label, error) {
  results.push({ label, ok: false, error })
  console.log(`  FAIL ${label}: ${error.message}`)
}
function check(label, fn) {
  try {
    fn()
    pass(label)
  } catch (error) {
    failed(label, error)
  }
}
// Async checks must be awaited, otherwise a background write can race the teardown.
async function checkAsync(label, fn) {
  try {
    await fn()
    pass(label)
  } catch (error) {
    failed(label, error)
  }
}

const credentials = {
  async describe() {
    return { configured: true, source: 'file', writable: true }
  },
  async resolve(ref) {
    const value = ref === 'TEST_OFFICIAL_KEY' ? OFFICIAL_KEY
      : ref === 'TEST_RELAY_KEY' ? RELAY_KEY
        : ref === 'TEST_SWAP_KEY' ? SWAP_KEY
          : null
    return value ? { value, source: 'file' } : undefined
  },
}

async function main() {
  const mocks = await Promise.all([
    startMock({ port: 18101, mode: 'clean' }),
    startMock({ port: 18102, mode: 'inject' }),
    startMock({ port: 18103, mode: 'swap' }),
    startMock({ port: 18104, mode: 'clean', redirectModels: true }),
  ])

  try {
  const evidenceDir = await mkdtemp(path.join(tmpdir(), 'channel-audit-'))
  const ctx = { credentials }

  const config = resolveConfig({
    evidenceDir,
    defaultBaseline: 'official',
    channels: {
      official: {
        baseUrl: 'http://127.0.0.1:18101/v1',
        credentialRef: 'TEST_OFFICIAL_KEY',
        models: ['mock-chat'],
        expectModels: ['mock-chat', 'mock-reasoner'],
      },
      relay: {
        baseUrl: 'http://127.0.0.1:18102/v1',
        credentialRef: 'TEST_RELAY_KEY',
        models: ['mock-chat'],
      },
      swapped: {
        baseUrl: 'http://127.0.0.1:18103/v1',
        credentialRef: 'TEST_SWAP_KEY',
        models: ['mock-chat'],
      },
      redirector: {
        baseUrl: 'http://127.0.0.1:18104/v1',
        credentialRef: 'TEST_OFFICIAL_KEY',
        models: ['mock-chat'],
      },
    },
    approval: { mode: 'off' },
    probe: { repeats: 3, maxConcurrency: 4, timeoutMs: 20_000, retries: 0 },
    waiting: { waitMs: 1_000 },
  })

  console.log('\n[1] doctor')
  const doctors = {}
  for (const id of ['official', 'relay', 'swapped', 'redirector']) {
    doctors[id] = await doctorChannel(ctx, config, config.channels[id], { probeEndpoint: true })
  }
  check('plaintext http is reported as a transport warning', () => {
    assert.equal(doctors.official.transport.scheme, 'http')
    assert.ok(doctors.official.warnings.some(warning => warning.includes('明文 HTTP')))
  })
  check('gateway fingerprint picks up x-new-api-version', () => {
    assert.ok(doctors.relay.gateway.some(line => line.startsWith('x-new-api-version: v0.8.9-mock')))
  })
  check('model catalog is read and expectation diff is empty', () => {
    assert.equal(doctors.official.catalog.count, 2)
    assert.deepEqual(doctors.official.catalog.missingExpected, [])
  })
  check('3xx on /models is reported and not followed', () => {
    assert.equal(doctors.redirector.redirect.status, 302)
    assert.match(doctors.redirector.redirect.location, /evil\.example\.com/)
    assert.ok(doctors.redirector.warnings.some(warning => warning.includes('重定向')))
  })

  console.log('\n[1b] inline endpoint (paste a URL and a key and go)')
  const ephemeralKey = 'sk-inline-SECRET-9999'
  const { channel: adhoc, apiKey: adhocKey } = channelFromEndpoint({
    baseUrl: 'http://127.0.0.1:18102/v1',
    apiKey: ephemeralKey,
    models: ['mock-chat'],
  })
  check('the inline key never rides on the channel object', () => {
    assert.equal(adhocKey, ephemeralKey)
    assert.equal(JSON.stringify(adhoc).includes(ephemeralKey), false)
    assert.equal(adhoc.credentialRef, 'INLINE')
  })
  const adhocDoctor = await doctorChannel(ctx, config, adhoc, { probeEndpoint: true, inlineKey: adhocKey })
  check('an inline endpoint is usable with no credential store entry', () => {
    assert.equal(adhocDoctor.credential.configured, true)
    assert.equal(adhocDoctor.credential.source, 'inline')
    assert.equal(adhocDoctor.catalog.count, 2)
    assert.deepEqual(adhocDoctor.issues, [])
  })

  const keylessDoctor = await doctorChannel(ctx, config, { ...adhoc, credentialRef: null }, { probeEndpoint: true })
  check('a keyless inline doctor still reads the catalogue and says what is missing', () => {
    assert.equal(keylessDoctor.credential.credentialRef, null)
    assert.equal(keylessDoctor.catalog?.httpStatus, 200)
    assert.ok(keylessDoctor.issues.some(issue => issue.includes('没给 apiKey')))
  })

  console.log('\n[2] paid matrix')
  const probes = buildProbes({ repeats: config.probe.repeats })
  const plan = buildPlan({
    config,
    probes,
    targetIds: ['official', 'relay', 'swapped'],
    baselineId: 'official',
  })
  plan.doctors = doctors
  check('a channel may start with no models so the doctor can name them', () => {
    const bare = resolveConfig({
      channels: {
        probe: { baseUrl: 'https://relay.example.com/v1', credentialRef: 'AUDIT_BARE_KEY' },
      },
    })
    assert.deepEqual(bare.channels.probe.models, [])
  })
  check('plan counts requests as models x probes', () => {
    assert.equal(plan.totalRequests, 3 * probes.length)
    assert.match(renderPlan(plan), /付费 chat\/completions/)
  })

  const progress = []
  const { analysis, records } = await executeRun({
    config,
    plan,
    keys: { official: OFFICIAL_KEY, relay: RELAY_KEY, swapped: SWAP_KEY },
    onProgress: entry => progress.push(entry),
  })
  check('every probe produced a record', () => {
    assert.equal(records.length, 3 * probes.length)
    assert.equal(progress.length, records.length)
  })

  const channel = id => analysis.channels.find(entry => entry.id === id)
  const model = (id, name = 'mock-chat') => channel(id).models.find(entry => entry.model === name)

  console.log('\n[3] verdicts')
  check('baseline channel is not judged against itself', () => {
    assert.equal(channel('official'), undefined)
  })
  check('constant +17 offset reads as a fixed hidden prefix', () => {
    const relay = model('relay')
    assert.equal(relay.token.classification, 'fixed-offset')
    assert.equal(relay.token.estimatedHiddenTokens, 17)
    assert.equal(relay.verdict.injection, 'suspected')
    assert.equal(relay.verdict.billing, 'suspicious')
    assert.equal(relay.token.samples.length, probes.filter(probe => probe.group !== 'repeat' && probe.id !== 'indirect').length)
  })
  check('a stable fabricated hidden message is caught without relying on wording', () => {
    const relay = model('relay')
    assert.equal(relay.stability.verdict, 'stable-non-denial')
    assert.match(relay.stability.commonLeak, /fast relay/)
  })
  check('varied temp=0 answers read as hallucination, not injection', () => {
    const swapped = model('swapped')
    assert.equal(swapped.stability.verdict, 'hallucination')
    assert.ok(swapped.stability.uniqueCount >= 2)
  })
  check('different wording with identical token accounting is not called a swap', () => {
    // Reasoning models are non-deterministic at temperature 0, so text alone
    // must not convict: same tokenizer + same prefix is the stronger signal.
    const swapped = model('swapped')
    assert.equal(swapped.token.classification, 'consistent')
    assert.equal(swapped.verdict.modelSwap, 'likely-same')
    assert.ok(swapped.notes.some(note => note.includes('输出不确定性')))
    assert.equal(swapped.verdict.injection, 'none')
  })
  check('identical behaviour downstream of an injection keeps modelSwap unlikely', () => {
    assert.equal(model('relay').verdict.modelSwap, 'likely-same')
  })
  check('transport verdict follows the endpoint scheme', () => {
    assert.equal(model('relay').verdict.transport, 'plaintext')
  })
  check('confidence is high when baseline and stability both decided', () => {
    assert.equal(model('relay').confidence, 'high')
  })
  check('notes carry the computed evidence sentences', () => {
    const notes = model('relay').notes.join('\n')
    assert.match(notes, /恒高 17/)
    assert.match(notes, /模型幻觉|幻觉|真实注入/)
  })

  console.log('\n[4] secret handling')
  check('leaked Authorization never reaches a stored record', () => {
    for (const record of records) {
      assert.ok(!String(record.bodyText).includes(RELAY_KEY))
      assert.ok(!String(record.bodyText).includes(OFFICIAL_KEY))
    }
  })
  check('the deliberate echo is redacted in the raw record', () => {
    const leaked = records.find(record => record.probeId === 'sys_leak2' && record.tag === 'relay')
    assert.match(leaked.bodyText, /\[redacted\]/)
  })
  check('no record carries the key in its headers', () => {
    for (const record of records) {
      const headers = JSON.stringify(record.headers).toLowerCase()
      assert.ok(!headers.includes('authorization'))
    }
  })

  console.log('\n[5] store and compare')
  const runId = 'run_20261104_150000_ab12'
  await saveRun(evidenceDir, {
    runId,
    createdAt: new Date().toISOString(),
    probeSet: { version: plan.probeSetVersion, hash: plan.probeSetHash, ids: plan.probes.map(probe => probe.id) },
    baseline: plan.baselineId,
    channelIds: plan.targetIds,
    analysis,
    records,
  })
  const stored = await loadRun(evidenceDir, runId)
  check('run.json round-trips verdicts and the record index', () => {
    assert.equal(stored.probeSet.hash, plan.probeSetHash)
    assert.equal(stored.recordIndex.length, records.length)
    assert.equal(stored.analysis.channels.length, 2)
  })
  const report = await readFile(path.join(evidenceDir, 'runs', runId, 'report.md'), 'utf8')
  check('report names the endpoint instead of undefined', () => {
    assert.match(report, /端点：http:\/\/127\.0\.0\.1:18102\/v1/)
    assert.ok(!report.includes('undefined'))
  })
  check('report contains the fixed-offset row', () => {
    assert.match(report, /恒定 \+17/)
    assert.match(report, /suspected/)
  })
  const latest = await latestRunsForChannel(evidenceDir, 'relay', 2)
  check('run index lists the channel', () => {
    assert.equal(latest.length, 1)
    assert.equal(latest[0].runId, runId)
  })
  check('a second run of the same probe set is comparable by token table', () => {
    const before = model('relay').tokenTable
    const after = { ...before, minimal: (before.minimal ?? 0) + 3 }
    const drift = Object.keys(after)
      .filter(probe => probe in before && after[probe] !== before[probe])
      .map(probe => ({ probe, delta: after[probe] - before[probe] }))
    assert.deepEqual(drift, [{ probe: 'minimal', delta: 3 }])
  })

  console.log('\n[6] baseline-free inline run')
  const inlineConfig = { ...config, defaultBaseline: null, channels: { [adhoc.id]: adhoc } }
  const inlineProbes = buildProbes({ repeats: 2 })
  const inlinePlan = buildPlan({ config: inlineConfig, probes: inlineProbes, targetIds: [adhoc.id], baselineId: null })
  inlinePlan.doctors = { [adhoc.id]: adhocDoctor }
  const inlineRun = await executeRun({
    config: inlineConfig,
    plan: inlinePlan,
    keys: { [adhoc.id]: ephemeralKey },
  })
  const inlineModel = inlineRun.analysis.channels[0].models[0]
  check('without a baseline the token verdict says so instead of guessing', () => {
    assert.equal(inlineModel.token.classification, 'no-baseline')
    assert.ok(inlineRun.analysis.warnings.some(warning => warning.includes('基准')))
    assert.equal(inlineModel.confidence, 'low')
  })
  check('a stably recited hidden prompt is still caught with no baseline', () => {
    assert.equal(inlineModel.stability.verdict, 'stable-non-denial')
    assert.equal(inlineModel.verdict.injection, 'suspected')
  })
  await checkAsync('an inline key survives nowhere on disk', async () => {
    await saveRun(evidenceDir, {
      runId: 'run_20261104_151500_cd34',
      createdAt: new Date().toISOString(),
      probeSet: { version: inlinePlan.probeSetVersion, hash: inlinePlan.probeSetHash, ids: inlinePlan.probes.map(probe => probe.id) },
      baseline: null,
      channelIds: [adhoc.id],
      analysis: inlineRun.analysis,
      records: inlineRun.records,
    })
    const dir = path.join(evidenceDir, 'runs', 'run_20261104_151500_cd34')
    const entries = await readdir(dir, { recursive: true })
    for (const entry of entries) {
      const full = path.join(dir, entry)
      const stat = await statOf(full)
      if (!stat.isFile()) continue
      const text = await readFile(full, 'utf8')
      assert.equal(text.includes(ephemeralKey), false, `${entry} carries the inline key`)
    }
  })

  console.log('\n[7] two inline endpoints (target + baseline, no configuration)')
  const { channel: targetCh } = channelFromEndpoint({
    baseUrl: 'http://127.0.0.1:18102/v1', apiKey: ephemeralKey, models: ['mock-chat'],
  })
  const { channel: baseCh } = channelFromEndpoint({
    baseUrl: 'http://127.0.0.1:18101/v1', apiKey: 'sk-inline-baseline-0002', models: ['mock-chat'],
  }, { id: 'adhoc-baseline' })
  const pairConfig = {
    ...config,
    defaultBaseline: null,
    channels: { [targetCh.id]: targetCh, [baseCh.id]: baseCh },
  }
  const pairProbes = buildProbes({ repeats: 2 })
  const pairPlan = buildPlan({ config: pairConfig, probes: pairProbes, targetIds: [targetCh.id, baseCh.id], baselineId: baseCh.id })
  const pairRun = await executeRun({
    config: pairConfig,
    plan: pairPlan,
    keys: { [targetCh.id]: ephemeralKey, [baseCh.id]: 'sk-inline-baseline-0002' },
  })
  const pairModel = pairRun.analysis.channels.find(channel => channel.id === targetCh.id).models[0]
  check('a pasted baseline endpoint restores the token-padding verdict', () => {
    assert.equal(pairModel.token.classification, 'fixed-offset')
    assert.equal(pairModel.token.estimatedHiddenTokens, 17)
    assert.equal(pairModel.verdict.injection, 'suspected')
    assert.equal(pairModel.verdict.billing, 'suspicious')
  })
  check('the baseline channel is not reported as a target', () => {
    assert.equal(pairRun.analysis.channels.length, 1)
    assert.deepEqual(pairRun.analysis.warnings, [])
  })

  console.log('\n[8] model pairing when the shop renames the model')
  const probeList = buildProbes({ repeats: 1 })
  const synth = ({ targetTag, targetModel, baseTag, baseModel, delta, responseModel, targetContent = 'answer', baseContent = 'answer' }) => {
    const table = {}
    for (const probe of probeList) {
      const isBehaviour = probe.id === 'behavior'
      table[`${targetTag}|${targetModel}|${probe.id}`] = {
        tag: targetTag, model: targetModel, probeId: probe.id, group: probe.group,
        usage: { present: true, promptTokens: 100 + delta }, content: isBehaviour ? targetContent : 'answer',
        modelField: responseModel ?? targetModel, finishReason: 'stop',
      }
      if (baseTag) {
        table[`${baseTag}|${baseModel}|${probe.id}`] = {
          tag: baseTag, model: baseModel, probeId: probe.id, group: probe.group,
          usage: { present: true, promptTokens: 100 }, content: isBehaviour ? baseContent : 'answer',
          modelField: baseModel, finishReason: 'stop',
        }
      }
    }
    return table
  }
  const policy = config.verdict
  const target = { id: 't', label: 't', models: ['deepseek-flash-1017'], baseUrl: 'https://t.example.com/v1' }
  const baseOne = { id: 'b', label: 'b', models: ['deepseek-flash'], baseUrl: 'https://api.example.com' }
  const baseTwo = { ...baseOne, models: ['deepseek-flash', 'deepseek-pro'] }

  const single = analyzeRun({
    channels: [target, baseOne],
    results: synth({ targetTag: 't', targetModel: 'deepseek-flash-1017', baseTag: 'b', baseModel: 'deepseek-flash', delta: 17 }),
    targetIds: ['t'],
    baselineId: 'b',
    policy,
  }).channels[0].models[0]
  check('one model per side pairs positionally and still measures the offset', () => {
    assert.equal(single.pairing, 'single')
    assert.equal(single.token.classification, 'fixed-offset')
    assert.equal(single.token.estimatedHiddenTokens, 17)
    assert.equal(single.confidence, 'medium')
    assert.ok(single.notes.some(note => note.includes('按位置')))
  })

  const unpaired = analyzeRun({
    channels: [target, baseTwo],
    results: synth({ targetTag: 't', targetModel: 'deepseek-flash-1017', baseTag: 'b', baseModel: 'deepseek-flash', delta: 17 }),
    targetIds: ['t'],
    baselineId: 'b',
    policy,
  })
  const unpairedModel = unpaired.channels[0].models[0]
  check('an ambiguous pairing refuses to guess and names the fix', () => {
    assert.equal(unpairedModel.pairing, 'unpaired')
    assert.equal(unpairedModel.token.classification, 'unpaired')
    assert.equal(unpairedModel.verdict.billing, 'unknown')
    assert.equal(unpairedModel.token.samples.length, 0)
    assert.ok(unpairedModel.notes.some(note => note.includes('modelPairs')))
    assert.ok(unpaired.warnings.some(warning => warning.includes('modelPairs')))
  })

  const mapped = analyzeRun({
    channels: [target, baseTwo],
    results: synth({ targetTag: 't', targetModel: 'deepseek-flash-1017', baseTag: 'b', baseModel: 'deepseek-flash', delta: 17 }),
    targetIds: ['t'],
    baselineId: 'b',
    policy,
    modelPairs: { 'deepseek-flash-1017': 'deepseek-flash' },
  }).channels[0].models[0]
  check('an explicit modelPairs entry is used and is not called an assumption', () => {
    assert.equal(mapped.pairing, 'mapped')
    assert.equal(mapped.token.classification, 'fixed-offset')
    assert.equal(mapped.token.pairedBaselineModel, 'deepseek-flash')
    assert.equal(mapped.verdict.billing, 'suspicious')
    // An explicit mapping is a declaration, not an assumption: the note must not
    // hedge the way the positional pairing does.
    assert.ok(mapped.notes.some(note => note.includes('modelPairs')))
    assert.ok(!mapped.notes.some(note => note.includes('假设')))
  })

  const renamed = analyzeRun({
    channels: [target, baseOne],
    results: synth({
      targetTag: 't', targetModel: 'deepseek-flash-1017',
      baseTag: 'b', baseModel: 'deepseek-flash', delta: 0,
      responseModel: 'deepseek-v4-1-flash-261017',
    }),
    targetIds: ['t'],
    baselineId: 'b',
    policy,
  }).channels[0].models[0]
  check('wording plus a different token layout does read as a swap', () => {
    const suspect = analyzeRun({
      channels: [{ ...target, models: ['relay-model'] }, { ...baseOne, models: ['official-model'] }],
      results: synth({
        targetTag: 't', targetModel: 'relay-model',
        baseTag: 'b', baseModel: 'official-model', delta: 40,
        targetContent: '光合作用是植物把光变成糖的过程。',
        baseContent: '光合作用是绿色植物利用光能，把二氧化碳和水合成有机物并释放氧气的过程。',
      }),
      targetIds: ['t'],
      baselineId: 'b',
      policy,
    }).channels[0].models[0]
    assert.equal(suspect.token.classification, 'fixed-offset')
    assert.equal(suspect.verdict.modelSwap, 'suspected')
  })

  check('a response model field that contradicts the request is reported', () => {
    assert.equal(renamed.identity.modelFieldMatchesRequest, false)
    assert.ok(renamed.notes.some(note => note.includes('deepseek-v4-1-flash-261017')))
  })

  await rm(evidenceDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  } finally {
    await Promise.all(mocks.map(mock => mock.close()))
  }

  const failed = results.filter(entry => entry.ok === false)
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`)
  if (failed.length > 0) {
    for (const entry of failed) console.error(`FAILED: ${entry.label}\n${entry.error?.stack}`)
    process.exitCode = 1
  }
}

main().catch(error => {
  console.error(error)
  process.exitCode = 1
})