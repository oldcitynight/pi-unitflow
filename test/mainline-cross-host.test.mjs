// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { terminalEnvironment } from '../platform/terminal.mjs'
import { workspacePrivacy } from '../adapter/privacy.mjs'
import { createWorkspace } from '../adapter/workspace.mjs'
import { createTools } from '../adapter/tools-adapter.mjs'
import {
  extractProviderRetryAfterMs,
  isRetryableDirectTransportError,
  parseRetryAfterMs,
  readCompletion,
} from '../adapter/sse.mjs'
import { createLlm } from '../adapter/llm-adapter.mjs'
import { piSessionServices } from '../adapter/session-adapter.mjs'
import { compatibility, peerPackageForLine } from '../compat/pi-shims.mjs'
import {
  SWE_UNITFLOW_PROFILE,
  attachSweWorkspaceAuditSnapshot,
  registerSweUnitFlowTools,
} from '../adapter/swe-unitflow.mjs'
import { createTempWorkspace, startMockSseServer } from './fixtures.mjs'

function initTempGitRepo(ws) {
  const git = args => execFileSync('git', ['-C', ws.projectRoot, ...args], { encoding: 'utf8' })
  git(['init', '-q'])
  git(['config', 'user.email', 'test@unitflow.local'])
  git(['config', 'user.name', 'UnitFlow Test'])
  fs.mkdirSync(path.join(ws.projectRoot, 'src'), { recursive: true })
  fs.writeFileSync(path.join(ws.projectRoot, 'src', 'app.js'), 'export const value = 1\n', 'utf8')
  git(['add', '.'])
  git(['commit', '-q', '-m', 'init'])
}

test('Tier 2: terminalEnvironment preserves developer toolchain vars while scrubbing credentials', () => {
  const env = terminalEnvironment({
    PATH: '/usr/bin',
    HOME: '/home/dev',
    GOPATH: '/opt/go',
    GOMODCACHE: '/opt/go/pkg/mod',
    GOCACHE: '/opt/go-cache',
    PYTHONPATH: '/opt/py',
    CARGO_HOME: '/opt/cargo',
    NODE_PATH: '/opt/node_modules',
    XDG_CACHE_HOME: '/opt/xdg-cache',
    OPENAI_API_KEY: 'sk-secret-1',
    API_TOKEN: 'tok-secret-2',
    AWS_SECRET_ACCESS_KEY: 'aws-secret-3',
  }, [], 'linux')
  assert.equal(env.GOPATH, '/opt/go')
  assert.equal(env.GOMODCACHE, '/opt/go/pkg/mod')
  assert.equal(env.GOCACHE, '/opt/go-cache')
  assert.equal(env.PYTHONPATH, '/opt/py')
  assert.equal(env.CARGO_HOME, '/opt/cargo')
  assert.equal(env.NODE_PATH, '/opt/node_modules')
  assert.equal(env.XDG_CACHE_HOME, '/opt/xdg-cache')
  assert.equal(env.OPENAI_API_KEY, undefined)
  assert.equal(env.API_TOKEN, undefined)
  assert.equal(env.AWS_SECRET_ACCESS_KEY, undefined)
})

test('Tier 2: privacyMode repository allows source files named credentials/cert.pem while protecting .env, .git, and credentials.json', t => {
  const ws = createTempWorkspace('pi-mainline-privacy-')
  t.after(ws.cleanup)
  fs.mkdirSync(path.join(ws.projectRoot, 'src', 'credentials'), { recursive: true })
  fs.mkdirSync(path.join(ws.projectRoot, 'fixtures'), { recursive: true })
  fs.mkdirSync(path.join(ws.projectRoot, '.git'), { recursive: true })
  const credSrc = path.join(ws.projectRoot, 'src', 'credentials', 'provider.js')
  const certFixture = path.join(ws.projectRoot, 'fixtures', 'sample.pem')
  const envFile = path.join(ws.projectRoot, '.env')
  const credJson = path.join(ws.projectRoot, 'credentials.json')
  const gitConfig = path.join(ws.projectRoot, '.git', 'config')
  for (const f of [credSrc, certFixture, envFile, credJson, gitConfig]) fs.writeFileSync(f, 'data\n', 'utf8')

  const strict = workspacePrivacy({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot })
  assert.equal(strict.isPrivate(credSrc), true)
  assert.equal(strict.isPrivate(certFixture), true)
  assert.equal(strict.isPrivate(envFile), true)
  assert.equal(strict.isPrivate(credJson), true)
  assert.equal(strict.isPrivate(gitConfig), true)

  const repo = workspacePrivacy({
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    direct: { runtime: { privacyMode: 'repository' } },
  })
  assert.equal(repo.isPrivate(credSrc), false)
  assert.equal(repo.isPrivate(certFixture), false)
  assert.equal(repo.isPrivate(envFile), true)
  assert.equal(repo.isPrivate(credJson), true)
  assert.equal(repo.isPrivate(gitConfig), true)
})

test('Tier 2: maxToolOutputBytes applies head+tail truncation on Pi read tool output', async t => {
  const ws = createTempWorkspace('pi-mainline-trunc-')
  t.after(ws.cleanup)
  const bigLines = ['HEAD_SENTINEL_PI']
  for (let i = 0; i < 400; i++) bigLines.push(`middle_payload_${i}_${'x'.repeat(40)}`)
  bigLines.push('TAIL_SENTINEL_PI')
  fs.writeFileSync(path.join(ws.projectRoot, 'big.txt'), bigLines.join('\n') + '\n', 'utf8')

  const cfg = {
    projectRoot: ws.projectRoot,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    direct: { runtime: { maxToolOutputBytes: 4096 } },
  }
  const tools = createTools(cfg, createWorkspace(cfg), {
    authority: () => ({ allowed: true, tools: ['read'], revision: 1 }),
  })
  const scope = await tools.createExecutionScope({
    unitId: 'u-pi-1',
    role: 'executor',
    allowedTools: ['read', 'bash'],
    runtime: { cwd: ws.projectRoot, maxToolOutputBytes: 4096 },
  })
  t.after(() => scope.dispose())
  const readRes = await scope.executeTool({ name: 'read', args: { path: 'big.txt', limit: 2000 } })
  assert.equal(readRes.isError, false)
  assert.ok(readRes.content.includes('HEAD_SENTINEL_PI'), 'read must preserve head marker')
  assert.match(readRes.content, /truncated/i)

  const psBigPath = path.join(ws.projectRoot, 'big.txt').replaceAll("'", "''")
  const bashCommand = process.platform === 'win32'
    ? `[Console]::Out.Write([IO.File]::ReadAllText('${psBigPath}'))`
    : 'cat big.txt'
  const bashRes = await scope.executeTool({ name: 'bash', args: { command: bashCommand } })
  assert.equal(bashRes.isError, false, bashRes.content)
  assert.ok(bashRes.content.includes('HEAD_SENTINEL_PI'), 'bash head+tail must preserve head marker')
  assert.ok(bashRes.content.includes('TAIL_SENTINEL_PI'), 'bash head+tail must preserve tail marker')
  assert.match(bashRes.content, /truncated/i)
})

test('Tier 2: opt-in SWE UnitFlow equips digest/diff/read/search/blackbox-probe with credential scrub & repo immutability', async t => {
  const ws = createTempWorkspace('pi-mainline-swe-')
  t.after(ws.cleanup)
  initTempGitRepo(ws)
  const appPath = path.join(ws.projectRoot, 'src', 'app.js')
  fs.writeFileSync(appPath, 'export const value = 99\n// PI_SWE_MARKER\n', 'utf8')
  const expectedSha = createHash('sha256').update(fs.readFileSync(appPath)).digest('hex')

  const config = { projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, sweUnitFlow: true }
  const workspace = createWorkspace(config)
  attachSweWorkspaceAuditSnapshot(workspace, config)
  const snap = await workspace.auditDiffSnapshot()
  assert.equal(snap.profile, SWE_UNITFLOW_PROFILE)
  assert.equal(snap.available, true)
  assert.equal(snap.changedFiles[0].sha256, expectedSha)

  const registered = new Map()
  const fakeEngine = {
    roleTools: {
      registerTool(spec) {
        for (const role of spec.roles) {
          if (!registered.has(role)) registered.set(role, new Map())
          registered.get(role).set(spec.toolId, spec)
        }
        return () => {}
      },
    },
  }
  registerSweUnitFlowTools(fakeEngine, { workspace, config })
  const ctx = { unitId: 'u-pi-swe', runtime: { cwd: ws.projectRoot } }

  const digRes = await registered.get('executor').get('swe_changed_files_digest').execute({}, ctx)
  assert.equal(digRes.changedFiles[0].sha256, expectedSha)
  const diffRes = await registered.get('result_check').get('swe_workspace_diff').execute({ path: 'src/app.js' }, ctx)
  assert.ok(JSON.stringify(diffRes).includes('value = 99'))
  const readRes = await registered.get('result_check').get('swe_workspace_read').execute({ filePath: 'src/app.js' }, ctx)
  assert.ok(JSON.stringify(readRes).includes('PI_SWE_MARKER'))
  const searchRes = await registered.get('result_check').get('swe_workspace_search').execute({ pattern: 'PI_SWE_MARKER' }, ctx)
  assert.ok(JSON.stringify(searchRes).includes('src/app.js'))

  const origKey = process.env.OPENAI_API_KEY
  process.env.OPENAI_API_KEY = 'sk-pi-must-not-leak'
  try {
    const probeOk = await registered.get('result_check').get('swe_blackbox_probe').execute({
      command: 'echo "KEY=${OPENAI_API_KEY:-SCRUBBED}"',
    }, ctx)
    assert.equal(probeOk.exitCode, 0)
    assert.equal(probeOk.treeUnchanged, true)
    assert.ok(probeOk.stdout.includes('KEY=SCRUBBED'))
  } finally {
    if (origKey === undefined) delete process.env.OPENAI_API_KEY
    else process.env.OPENAI_API_KEY = origKey
  }

  const probeDirty = await registered.get('result_check').get('swe_blackbox_probe').execute({
    command: 'echo dirty > src/dirty-probe.txt',
  }, ctx)
  assert.equal(probeDirty.treeUnchanged, false)
  assert.equal(probeDirty.warning, 'WORKSPACE_MUTATED_DURING_PROBE')
})

test('Tier 3: SSE backend error parsing & LLM transport retry cover 429/5xx/SSE overload while never retrying quota/413/context-length', async t => {
  assert.equal(parseRetryAfterMs('3'), 3000)
  assert.equal(extractProviderRetryAfterMs({ retry_after_ms: 800 }), 800)

  const sseBody = new ReadableStream({
    start(ctrl) {
      ctrl.enqueue(new TextEncoder().encode(
        'data: ' + JSON.stringify({ error: { type: 'rate_limit_error', code: 'rate_limit_exceeded', message: 'slow down', retry_after_ms: 25 } }) + '\n\n',
      ))
      ctrl.close()
    },
  })
  const resp = new Response(sseBody, { status: 200, headers: { 'content-type': 'text/event-stream' } })
  let sseErr = null
  try {
    await readCompletion(resp, { signal: new AbortController().signal, model: 'demo', direct: {} })
  } catch (err) {
    sseErr = err
  }
  assert.ok(sseErr)
  assert.equal(sseErr.code, 'DIRECT_BACKEND_ERROR')
  assert.equal(sseErr.retryAfterMs, 25)
  assert.equal(isRetryableDirectTransportError(sseErr), true)

  assert.equal(isRetryableDirectTransportError(Object.assign(new Error('quota'), { httpStatus: 429, providerError: { code: 'insufficient_quota' } })), false)
  assert.equal(isRetryableDirectTransportError(Object.assign(new Error('limit'), { httpStatus: 429, providerError: { type: 'usage_limit' } })), false)
  assert.equal(isRetryableDirectTransportError(Object.assign(new Error('too big'), { httpStatus: 413 })), false)
  assert.equal(isRetryableDirectTransportError(Object.assign(new Error('ctx'), { code: 'DIRECT_CONTEXT_LENGTH_EXCEEDED' })), false)

  const server = await startMockSseServer(() => ({ text: 'ok' }))
  t.after(() => server.close())
  const llm = createLlm({
    model: 'demo',
    provider: 'demo',
    direct: {
      endpoint: server.endpoint,
      transportRetry: { maxRetries: 2, baseDelayMs: 5, maxDelayMs: 20 },
    },
  })
  const req = { logicalStep: 1, purpose: 'task' }
  const retryable503 = Object.assign(new Error('unavailable'), { httpStatus: 503, retryAfterMs: 5 })
  assert.equal(await llm.shouldRetryTransport(req, retryable503), true)
  assert.equal(await llm.shouldRetryTransport(req, retryable503), true)
  assert.equal(await llm.shouldRetryTransport(req, retryable503), false)

  const quotaErr = Object.assign(new Error('quota'), { httpStatus: 429, providerError: { code: 'insufficient_quota' } })
  assert.equal(await llm.shouldRetryTransport({ logicalStep: 2 }, quotaErr), false)
})

test('Upstream Pi 1.10.0 (@earendil-works/pi-coding-agent): compatibility metadata and modelRuntime fallback in session-adapter', async () => {
  const c10 = compatibility('1.10.0')
  assert.equal(c10.slot, 0)
  assert.equal(c10.packageName, '@earendil-works/pi-coding-agent')
  assert.equal(peerPackageForLine(c10), '@earendil-works/pi-coding-agent')
  assert.equal(c10.modelRuntime, true)
  assert.equal(c10.pendingNamespaces, true)

  // Verify modelRuntime fallback when modelRegistry is absent (Pi >= 1.x modelRuntime API)
  const fakeModel = { provider: 'earendil', id: 'pi-1-10-model', api: 'openai-completions', baseUrl: 'http://127.0.0.1:9999' }
  const ctx = {
    cwd: process.cwd(),
    hasUI: false,
    model: fakeModel,
    modelRuntime: {
      getApiKeyAndHeaders: async model => ({ ok: true, apiKey: 'rt-key-110', headers: { 'x-pi-rt': model.id } }),
    },
    sessionManager: { getSessionId: () => 's-rt', getEntries: () => [] },
  }
  const services = piSessionServices({}, { VERSION: '1.10.0' }, () => ctx)
  const obs = services.observation({ provider: 'earendil', model: 'pi-1-10-model' })
  const auth = await services.resolveAuth(obs)
  assert.equal(auth.apiKey, 'rt-key-110')
  assert.equal(auth.headers['x-pi-rt'], 'pi-1-10-model')
})
