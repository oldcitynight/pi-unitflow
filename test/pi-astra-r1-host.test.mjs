// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { execFileSync, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { UnitFlowEngine, UnitFlowOrchestrator, digest } from 'unitflow-core'
import { LIFECYCLE_RECORD } from 'unitflow-core/engine/runtime/orchestrator.mjs'
import { GUIDANCE_RECORD } from 'unitflow-core/engine/runtime/guidance-state.mjs'
import { install } from '../adapter/extension.mjs'
import { createPiHost } from '../adapter/pi-host.mjs'
import { createLlm } from '../adapter/llm-adapter.mjs'
import { piSessionServices } from '../adapter/session-adapter.mjs'
import { workspacePrivacy } from '../adapter/privacy.mjs'
import { resolveShellArgv } from '../adapter/pi-operations.mjs'
import { readCompletion } from '../adapter/sse.mjs'
import { readArtifactIdentity, artifactProof, artifactCurrentIdentity } from '../adapter/artifacts.mjs'
import { createTempWorkspace, startMockSseServer } from './fixtures.mjs'

function __ufWinSafeRm(target) {
  if (process.platform !== 'win32') {
    fs.rmSync(target, { recursive: true, force: true })
    return
  }
  const removeNow = () => {
    const walk = dir => {
      try { fs.chmodSync(dir, 0o700) } catch {}
      let entries = []
      try { entries = fs.readdirSync(dir, { withFileTypes: true }) } catch { return }
      for (const e of entries) {
        if (e.isSymbolicLink()) continue
        const p = path.join(dir, e.name)
        if (e.isDirectory()) walk(p)
        else { try { fs.chmodSync(p, 0o600) } catch {} }
      }
    }
    const st = fs.lstatSync(target, { throwIfNoEntry: false })
    if (st && !st.isSymbolicLink()) {
      if (st.isDirectory()) walk(target)
      else { try { fs.chmodSync(target, 0o600) } catch {} }
    }
    fs.rmSync(target, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  }
  try {
    removeNow()
  } catch (err) {
    if (err && (err.code === 'EPERM' || err.code === 'EBUSY')) {
      setTimeout(() => { try { removeNow() } catch {} }, 25).unref()
      process.once('exit', () => { try { removeNow() } catch {} })
      return
    }
    throw err
  }
}


const root = fileURLToPath(new URL('../', import.meta.url))
const packCli = path.join(root, 'scripts', 'pack-line.mjs')
const allTools = ['read', 'write', 'edit', 'ls', 'find', 'grep', 'bash']
const bwrapAvailable = process.platform === 'linux' &&
  spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true']).status === 0

function makePiSessionHarness(t, { config = {}, sseHandler, activeTools = ['read', 'write', 'edit', 'bash'] } = {}) {
  const ws = createTempWorkspace('pi-astra-r1-')
  const hooks = new Map(), controls = new Map(), commands = new Map(), entries = []
  let leaf = null
  function append(entry) {
    const row = { id: String(entries.length + 1), parentId: leaf, ...entry }
    entries.push(row)
    leaf = row.id
    return row.id
  }
  const manager = {
    getSessionId: () => 'controller',
    getEntries: () => entries,
    getBranch() {
      const branch = []
      let id = leaf
      while (id) {
        const row = entries.find(e => e.id === id)
        branch.unshift(row)
        id = row.parentId
      }
      return branch
    },
  }
  return startMockSseServer(sseHandler ?? (() => ({ text: 'Waiting for a plan.' }))).then(async server => {
    const ctx = {
      cwd: ws.projectRoot,
      sessionManager: manager,
      hasUI: true,
      ui: { select: (_q, labels) => labels[0], notify() {} },
      model: {
        provider: 'local',
        id: 'model',
        api: 'openai-completions',
        baseUrl: server.endpoint.replace('/chat/completions', ''),
      },
      modelRegistry: { getApiKeyAndHeaders: () => ({ ok: true }) },
      abort() {},
    }
    const pi = {
      on: (name, fn) => hooks.set(name, fn),
      registerTool: def => controls.set(def.name, def),
      registerCommand: (name, def) => commands.set(name, def),
      getActiveTools: () => activeTools,
      appendEntry: (customType, data) => append({ type: 'custom', customType, data }),
      sendMessage() {},
    }
    const setup = (extraOptions = {}) => install(
      pi,
      { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
      { config: { storageRoot: ws.storageRoot, storageFormat: 'files', ...config }, ...extraOptions },
    )
    await setup()
    const emit = (name, event = {}) => hooks.get(name)(event, ctx)
    t.after(async () => {
      await emit('session_shutdown')
      await server.close()
      ws.cleanup()
    })
    const dir = path.join(ws.storageRoot, digest(ws.projectRoot), digest('controller'))
    return {
      ws, ctx, server, entries, append, setup, emit, dir,
      control: async (name, args) => (await controls.get(name).execute('call', args, undefined, undefined, ctx)).details,
      command: arg => commands.get('task-graph').handler(arg, ctx),
    }
  })
}

// ---------------------------------------------------------------------------
// [P1 #10] Per-execution privateReadRoots applied consistently across all 7
// tools, consistent read/write/edit filename resolution, and scope.dispose()
// propagating AbortSignal to Core tools.
// ---------------------------------------------------------------------------
test('#10: per-execution privateReadRoots applies to all 7 tools, read/write/edit resolve identically, and dispose aborts Core tools', async t => {
  const ws = createTempWorkspace('pi-astra-10-')
  const scopedSecretDir = path.join(ws.projectRoot, 'sub', 'scoped-secret')
  const scopedSecretFile = path.join(scopedSecretDir, 'flag.txt')
  fs.mkdirSync(scopedSecretDir, { recursive: true })
  fs.writeFileSync(scopedSecretFile, 'SCOPED_PRIVATE_FLAG\n')
  fs.writeFileSync(path.join(ws.projectRoot, 'sub', 'public.txt'), 'PUBLIC_VISIBLE\n')

  const host = createPiHost({ ...ws, storageFormat: 'files', direct: { runtime: { cwd: 'sub' } } })
  t.after(async () => { await host.storage.close(); ws.cleanup() })

  let observedCoreSignal = null
  const coreStarted = Promise.withResolvers()
  const coreDone = Promise.withResolvers()
  const scope = await host.tools.createExecutionScope({
    allowedTools: [...allTools, 'core_wait'],
    config: { direct: { runtime: { privateReadRoots: [scopedSecretDir] } } },
    coreTools: [{
      name: 'core_wait',
      description: 'Wait for abort',
      parameters: { type: 'object', properties: {} },
      execute(_args, ctx) {
        observedCoreSignal = ctx.signal
        coreStarted.resolve()
        return new Promise((_resolve, reject) => {
          ctx.signal.addEventListener('abort', () => {
            coreDone.resolve()
            reject(ctx.signal.reason)
          }, { once: true })
        })
      },
    }],
  })
  t.after(() => scope.dispose())

  // In-process read / write / edit / ls / grep-target all reject scoped privateReadRoots.
  for (const [name, args] of [
    ['read', { path: 'scoped-secret/flag.txt' }],
    ['write', { path: 'scoped-secret/new.txt', content: 'blocked' }],
    ['edit', { path: 'scoped-secret/flag.txt', edits: [{ oldText: 'SCOPED', newText: 'HACKED' }] }],
    ['ls', { path: 'scoped-secret' }],
    ['grep', { pattern: 'SCOPED', path: 'scoped-secret' }],
  ]) {
    const res = await scope.executeTool({ name, args })
    assert.equal(res.isError, true, name + ' must reject scoped privateReadRoot')
    assert.equal(res.value.errorCode, 'WORKSPACE_PRIVATE_PATH_DENIED', name + ': ' + res.content)
  }

  // ls and find on scope root exclude scoped-secret completely.
  const lsRes = await scope.executeTool({ name: 'ls', args: {} })
  assert.equal(lsRes.isError, false, lsRes.content)
  assert.match(lsRes.content, /public\.txt/)
  assert.doesNotMatch(lsRes.content, /scoped-secret/)

  const findRes = await scope.executeTool({ name: 'find', args: { pattern: '*.txt' } })
  assert.equal(findRes.isError, false, findRes.content)
  assert.match(findRes.content, /public\.txt/)
  assert.doesNotMatch(findRes.content, /flag\.txt/)

  // Subprocess grep & bash also enforce the exact same scoped privateReadRoots.
  if (bwrapAvailable) {
    const grepRes = await scope.executeTool({ name: 'grep', args: { pattern: 'SCOPED_PRIVATE_FLAG' } })
    assert.equal(grepRes.isError, false, grepRes.content)
    assert.doesNotMatch(grepRes.content, /SCOPED_PRIVATE_FLAG/)

    const bashRes = await scope.executeTool({ name: 'bash', args: { command: 'cat scoped-secret/flag.txt 2>/dev/null || echo MASKED' } })
    assert.equal(bashRes.isError, false, bashRes.content)
    assert.doesNotMatch(bashRes.content, /SCOPED_PRIVATE_FLAG/)
    assert.match(bashRes.content, /MASKED/)
  }

  // Headless read, write, and edit resolve identical filenames (including leading '@') identically.
  const writeAt = await scope.executeTool({ name: 'write', args: { path: '@literal.txt', content: 'hello alpha\n' } })
  assert.equal(writeAt.isError, false, writeAt.content)
  const editAt = await scope.executeTool({ name: 'edit', args: { path: '@literal.txt', edits: [{ oldText: 'alpha', newText: 'beta' }] } })
  assert.equal(editAt.isError, false, editAt.content)
  const readAt = await scope.executeTool({ name: 'read', args: { path: '@literal.txt' } })
  assert.equal(readAt.isError, false, readAt.content)
  assert.equal(readAt.content.trim(), 'hello beta')
  assert.equal(fs.readFileSync(path.join(ws.projectRoot, 'sub', '@literal.txt'), 'utf8'), 'hello beta\n')

  // Scope cannot escape base runtime cwd.
  await assert.rejects(
    host.tools.createExecutionScope({ allowedTools: ['read'], config: { direct: { runtime: { cwd: '.' } } } }),
    { code: 'WORKSPACE_PATH_OUTSIDE_PROJECT' },
  )

  // scope.dispose() propagates combined AbortSignal to Core tool callbacks.
  const corePending = scope.executeTool({ name: 'core_wait', args: {} })
  await coreStarted.promise
  assert.ok(observedCoreSignal instanceof AbortSignal)
  assert.equal(observedCoreSignal.aborted, false)
  scope.dispose()
  await coreDone.promise
  assert.equal(observedCoreSignal.aborted, true)
  assert.equal(observedCoreSignal.reason?.code, 'SCOPE_CLOSED')
  await assert.rejects(corePending, { code: 'SCOPE_CLOSED' })
})

// ---------------------------------------------------------------------------
// [P1 #11] Declared absent private directory included in workspacePrivacy
// declaredDirectories/absentDirectories and filtered when covered by an
// existing private ancestor.
// ---------------------------------------------------------------------------
test('#11: declared absent private directories are surfaced and filtered against existing private ancestors', async t => {
  const ws = createTempWorkspace('pi-astra-11-')
  t.after(ws.cleanup)
  const existingVault = path.join(ws.projectRoot, 'existing-vault')
  const coveredAbsent = path.join(existingVault, 'future-child')
  const uncoveredAbsent = path.join(ws.projectRoot, 'future-vault')
  const gitDir = path.join(ws.projectRoot, '.git')
  const gitCoveredAbsent = path.join(gitDir, 'future-hooks')
  const existingPrivateFile = path.join(ws.projectRoot, 'single-secret.txt')
  fs.mkdirSync(existingVault, { recursive: true })
  fs.mkdirSync(gitDir, { recursive: true })
  fs.writeFileSync(existingPrivateFile, 'top-secret')

  const config = {
    ...ws,
    direct: {
      runtime: {
        privateReadRoots: [existingVault, coveredAbsent, uncoveredAbsent, gitCoveredAbsent, existingPrivateFile],
      },
    },
  }
  for (const subprocess of [false, true]) {
    const inv = workspacePrivacy(config, { subprocess })
    assert.ok(inv.declaredDirectories.includes(existingVault))
    assert.ok(inv.declaredDirectories.includes(uncoveredAbsent))
    assert.ok(inv.declaredDirectories.includes(coveredAbsent))
    assert.equal(inv.declaredDirectories.includes(existingPrivateFile), false)
    assert.ok(inv.absentDirectories.includes(uncoveredAbsent), 'uncovered absent root must remain in absentDirectories')
    assert.equal(inv.absentDirectories.includes(existingVault), false)
    assert.equal(inv.absentDirectories.includes(coveredAbsent), false, 'absent child of existing private dir must be filtered')
    assert.equal(inv.absentDirectories.includes(gitCoveredAbsent), false, 'absent child of .git must be filtered')
    assert.equal(inv.absentDirectories.includes(existingPrivateFile), false)
  }

  // Storage root containing projectRoot does NOT cover an absent private root inside projectRoot (workspace carve-out).
  const nestedProject = path.join(ws.storageRoot, 'nested-project')
  fs.mkdirSync(nestedProject, { recursive: true })
  const nestedAbsent = path.join(nestedProject, 'future-inside')
  const nestedInv = workspacePrivacy({
    projectRoot: nestedProject,
    storageRoot: ws.storageRoot,
    directory: ws.directory,
    direct: { runtime: { privateReadRoots: [nestedAbsent] } },
  }, { subprocess: true })
  assert.ok(nestedInv.absentDirectories.includes(nestedAbsent))

  // In-process write/read/edit also refuse paths inside the absent private directory,
  // and subprocess policy passes declaredDirectories + absentDirectories to the sandbox.
  const hostPolicies = []
  const host = createPiHost({ ...config, storageFormat: 'files' }, {
    sandbox: { confine(_argv, policy) { hostPolicies.push(policy); throw Error('host-stop') } },
  })
  t.after(() => host.storage.close())
  const scope = await host.tools.createExecutionScope({ allowedTools: ['read', 'write', 'edit', 'bash'] })
  t.after(() => scope.dispose())
  const writeAttempt = await scope.executeTool({ name: 'write', args: { path: 'future-vault/x.txt', content: 'nope' } })
  assert.equal(writeAttempt.isError, true)
  assert.equal(writeAttempt.value.errorCode, 'WORKSPACE_PRIVATE_PATH_DENIED')
  assert.equal(fs.existsSync(uncoveredAbsent), false)

  const bashAttempt = await scope.executeTool({ name: 'bash', args: { command: 'echo ok' } })
  assert.equal(hostPolicies.length, 1)
  assert.ok(hostPolicies[0].privateRoots.includes(uncoveredAbsent), 'subprocess policy must include absent declared private dir')
  if (process.platform === 'linux') {
    assert.equal(bashAttempt.isError, true)
    assert.equal(bashAttempt.value.errorCode, 'DIRECT_SANDBOX_UNAVAILABLE')
  }
})

// ---------------------------------------------------------------------------
// [P1 #12] LLM credentials and destination cannot resolve from different
// registry routes / origins.
// ---------------------------------------------------------------------------
test('#12: LLM credentials and destination are strictly origin-bound across registry routes', async t => {
  const ws = createTempWorkspace('pi-astra-12-')
  const serverA = await startMockSseServer(() => ({ text: 'from-a' }))
  const serverB = await startMockSseServer(() => ({ text: 'from-b' }))
  t.after(async () => { await serverA.close(); await serverB.close(); ws.cleanup() })

  const modelA = { provider: 'provA', id: 'modelA', api: 'openai-completions', baseUrl: serverA.endpoint.replace('/chat/completions', '') }
  const modelB = { provider: 'provB', id: 'modelB', api: 'openai-completions', baseUrl: serverB.endpoint.replace('/chat/completions', '') }
  const ctx = {
    cwd: ws.projectRoot,
    model: modelA,
    sessionManager: { getSessionId: () => 's12' },
    modelRegistry: {
      find(provider, id) {
        if (provider === 'provA' && id === 'modelA') return modelA
        if (provider === 'provB' && id === 'modelB') return modelB
        return undefined
      },
      async getApiKeyAndHeaders(m) {
        if (m === modelA) return { ok: true, apiKey: 'KEY_A', headers: { 'x-prov': 'A' } }
        if (m === modelB) return { ok: true, apiKey: 'KEY_B', headers: { 'x-prov': 'B' } }
        return { ok: false }
      },
    },
  }
  const services = piSessionServices({}, {}, () => ctx)
  const baseConfig = { provider: 'default', model: 'default', direct: {} }
  const llm = createLlm(baseConfig, services)
  const payloadB = { model: 'modelB', messages: [], stream: true }

  // Attack 1: route requests provB/modelB without endpoint while baseConfig resolves to provA/modelA (serverA).
  await assert.rejects(
    llm.complete(payloadB, { route: { provider: 'provB', model: 'modelB' } }),
    /PI_PROVIDER_ROUTE_CHANGED/,
  )
  assert.equal(serverA.requests.length, 0, 'provB credentials must NEVER be sent to serverA')
  assert.equal(serverB.requests.length, 0)

  // Attack 2: route requests provB/modelB with serverA's endpoint explicitly supplied.
  await assert.rejects(
    llm.complete(payloadB, { route: { provider: 'provB', model: 'modelB', endpoint: serverA.endpoint } }),
    /PI_PROVIDER_ROUTE_CHANGED/,
  )
  assert.equal(serverA.requests.length, 0)
  assert.equal(serverB.requests.length, 0)

  // Attack 3: resolveAuth directly rejects endpoint with mismatched origin or missing baseURL.
  await assert.rejects(
    services.resolveAuth({ provider: 'provB', model: 'modelB', api: 'openai-completions', baseURL: modelB.baseUrl, endpoint: serverA.endpoint }),
    /PI_PROVIDER_ROUTE_CHANGED/,
  )
  await assert.rejects(
    services.resolveAuth({ provider: 'provB', model: 'modelB', api: 'openai-completions', baseURL: undefined }),
    /PI_PROVIDER_ROUTE_CHANGED/,
  )

  // Legitimate role-model config for provB/modelB (omitting route.endpoint) resolves destination from modelB -> serverB with KEY_B.
  const roleConfig = { provider: 'provB', model: 'modelB', direct: {} }
  const resB = await llm.complete(payloadB, { config: roleConfig, route: { provider: 'provB', model: 'modelB' } })
  assert.equal(resB.text, 'from-b')
  assert.equal(serverA.requests.length, 0)
  assert.equal(serverB.requests.length, 1)
  assert.equal(serverB.requests[0].headers.authorization, 'Bearer KEY_B')
  assert.equal(serverB.requests[0].headers['x-prov'], 'B')
})

// ---------------------------------------------------------------------------
// [P1 #13] Cancelling setup never leaves abandoned task in subsequent planner
// request or transcript/command store.
// ---------------------------------------------------------------------------
test('#13: cancelling setup leaves zero command/transcript pollution for subsequent planner requests', async t => {
  const x = await makePiSessionHarness(t)

  // 1. User cancels execution choice (Esc -> undefined).
  x.ctx.ui.select = () => undefined
  await x.command('CANCELLED-TASK-ALPHA')
  assert.equal(x.server.requests.length, 0)
  assert.equal(x.entries.some(e => e.customType === 'pi-unitflow:task'), false)

  // 2. Model changes mid-prompt -> PI_PROVIDER_ROUTE_CHANGED -> also leaves zero task entries.
  const originalModel = x.ctx.model
  x.ctx.ui.select = (_q, labels) => {
    x.ctx.model = { ...originalModel, id: 'switched-mid-prompt' }
    return labels[0]
  }
  await assert.rejects(x.command('CANCELLED-TASK-BETA'), /PI_PROVIDER_ROUTE_CHANGED/)
  x.ctx.model = originalModel
  assert.equal(x.entries.some(e => e.customType === 'pi-unitflow:task'), false)

  // 3. Subsequent accepted task sends ONLY CURRENT-TASK to the planner!
  x.ctx.ui.select = (_q, labels) => labels[0]
  await x.command('CURRENT-TASK-ONLY')
  assert.ok(x.server.requests.length >= 1)
  const plannerPayload = JSON.stringify(x.server.requests[0].body.messages)
  assert.match(plannerPayload, /CURRENT-TASK-ONLY/)
  assert.doesNotMatch(plannerPayload, /CANCELLED-TASK-ALPHA/)
  assert.doesNotMatch(plannerPayload, /CANCELLED-TASK-BETA/)
})

// ---------------------------------------------------------------------------
// [P1 #14] Human /task-graph continue acknowledges a recoverable tool-error
// block while model-facing dynamic_context_workflow remains strictly blocked.
// ---------------------------------------------------------------------------
test('#14: human /task-graph continue acknowledges recoverable BLOCKED_TOOL_ERROR while model tool remains blocked', async t => {
  let blockConfinement = true
  let turn = 0
  const ws = createTempWorkspace('pi-astra-14-')
  const server = await startMockSseServer(() => {
    turn++
    if (turn === 1) {
      return { toolCalls: [{ id: 'bash_1', name: 'bash', arguments: { command: 'echo hi' } }] }
    }
    return { text: 'Resumed and completed after human acknowledgement.' }
  })
  const hooks = new Map(), controls = new Map(), commands = new Map(), entries = []
  let leaf = null
  const append = entry => {
    const row = { id: String(entries.length + 1), parentId: leaf, ...entry }
    entries.push(row)
    leaf = row.id
    return row.id
  }
  const manager = {
    getSessionId: () => 'controller',
    getEntries: () => entries,
    getBranch() {
      const b = []
      let id = leaf
      while (id) { const r = entries.find(e => e.id === id); b.unshift(r); id = r.parentId }
      return b
    },
  }
  const ctx = {
    cwd: ws.projectRoot,
    sessionManager: manager,
    hasUI: true,
    ui: { select: (_q, labels) => labels[0], notify() {} },
    model: { provider: 'local', id: 'model', api: 'openai-completions', baseUrl: server.endpoint.replace('/chat/completions', '') },
    modelRegistry: { getApiKeyAndHeaders: () => ({ ok: true }) },
    abort() {},
  }
  const pi = {
    on: (name, fn) => hooks.set(name, fn),
    registerTool: def => controls.set(def.name, def),
    registerCommand: (name, def) => commands.set(name, def),
    getActiveTools: () => ['read', 'bash'],
    appendEntry: (customType, data) => append({ type: 'custom', customType, data }),
    sendMessage() {},
  }
  await install(
    pi,
    { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
    {
      config: { storageRoot: ws.storageRoot, storageFormat: 'files', supervision: false },
      authorize(_ctx, name) {
        if (name === 'bash' && blockConfinement) {
          throw Object.assign(Error('No usable sandbox'), { code: 'DIRECT_SANDBOX_UNAVAILABLE' })
        }
      },
    },
  )
  t.after(async () => {
    await hooks.get('session_shutdown')({}, ctx)
    await server.close()
    ws.cleanup()
  })

  // Submit a simple leaf plan that uses bash, then start the workflow so it hits BLOCKED_TOOL_ERROR.
  const proposal = {
    taskGraph: {
      title: 'Confinement block test',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'run', kind: 'leaf', label: 'Run bash', parent: 'root' },
      ],
      edges: [],
    },
    contextGraph: {
      nodes: [],
      bindings: [{ task: 'run', instruction: 'Run bash.', contexts: [], inheritReports: [], tools: ['bash'] }],
    },
  }
  await controls.get('dynamic_context_submit').execute('s1', { proposal }, undefined, undefined, ctx)
  await commands.get('task-graph').handler('start', ctx)

  const statusAfterBlock = (await controls.get('dynamic_context_workflow').execute('st1', { action: 'status' }, undefined, undefined, ctx)).details
  assert.equal(statusAfterBlock.phase, 'BLOCKED_TOOL_ERROR')
  assert.ok(statusAfterBlock.toolErrorBlock)

  // Fix the underlying confinement error, then verify MODEL continue is STILL blocked!
  blockConfinement = false
  const modelContinue = (await controls.get('dynamic_context_workflow').execute('mc1', { action: 'continue' }, undefined, undefined, ctx)).details
  assert.equal(modelContinue.phase, 'BLOCKED_TOOL_ERROR')
  assert.equal(modelContinue.requiresHumanResume, true)
  assert.equal(turn, 1, 'model continue must NOT drive resumed execution')

  // Now HUMAN /task-graph continue acknowledges the recoverable block and completes the workflow!
  await commands.get('task-graph').handler('continue', ctx)
  const finalStatus = (await controls.get('dynamic_context_workflow').execute('st2', { action: 'status' }, undefined, undefined, ctx)).details
  assert.equal(finalStatus.phase, 'COMPLETE')
  assert.equal(finalStatus.toolErrorBlock, null)
  assert.equal(finalStatus.toolErrorAcknowledgement?.source, 'human-view')
  assert.equal(turn, 2)
})

// ---------------------------------------------------------------------------
// [P1 #15] Crash between Core durable afterPlanning and writing pi-managed.json
// restores managed boundaries on reopen; COMPLETE stays unmanaged.
// ---------------------------------------------------------------------------
test('#15: reopen reconciles missing pi-managed.json from Core durable adoption and keeps COMPLETE unmanaged', async t => {
  const x = await makePiSessionHarness(t)
  await x.command('adopt this task')
  await x.command('pause')
  assert.equal(fs.existsSync(path.join(x.dir, 'pi-managed.json')), true)
  await x.emit('session_shutdown')

  // Simulate crash right after Core persisted afterPlanning before pi-managed.json was written.
  fs.unlinkSync(path.join(x.dir, 'pi-managed.json'))
  assert.equal(fs.existsSync(path.join(x.dir, 'pi-managed.json')), false)

  await x.setup()
  await x.emit('session_start')

  assert.equal(JSON.parse(fs.readFileSync(path.join(x.dir, 'pi-managed.json'), 'utf8')), true)
  assert.equal(x.emit('tool_call', { toolName: 'bash' }).block, true)
  assert.equal(x.emit('user_bash').result.exitCode, 126)
  assert.match(x.emit('before_agent_start', { systemPrompt: 'sys' }).systemPrompt, /UnitFlow|dynamic_context/)

  // Now simulate COMPLETE lifecycle with stale pi-managed.json=true -> reopen must NOT re-enable managed mode.
  await x.emit('session_shutdown')
  const db = new DatabaseSync(path.join(x.dir, 'pi-session.sqlite'))
  try {
    const latest = JSON.parse(db.prepare('SELECT data FROM records WHERE sid=? AND kind=? ORDER BY seq DESC LIMIT 1').get('controller', LIFECYCLE_RECORD).data)
    db.prepare('INSERT INTO records(sid,kind,data) VALUES (?,?,?)')
      .run('controller', LIFECYCLE_RECORD, JSON.stringify({ ...latest, phase: 'COMPLETE', reason: null }))
  } finally { db.close() }
  fs.writeFileSync(path.join(x.dir, 'pi-managed.json'), 'true')

  await x.setup()
  await x.emit('session_start')
  assert.equal(JSON.parse(fs.readFileSync(path.join(x.dir, 'pi-managed.json'), 'utf8')), false)
  assert.equal(x.emit('tool_call', { toolName: 'bash' }), undefined)
  assert.equal(x.emit('user_bash'), undefined)
})

// ---------------------------------------------------------------------------
// [P2 #27] Surrogate-pair pagination progress with limit: 1 & empty `{}`
// evidence options in adapter/artifacts.mjs.
// ---------------------------------------------------------------------------
test('#27: UTF-16 surrogate-pair pagination advances with limit=1 and empty {} evidence options default cleanly', async t => {
  const ws = createTempWorkspace('pi-astra-27-')
  fs.writeFileSync(path.join(ws.projectRoot, 'emoji.txt'), '😀🚀x')
  const host = createPiHost({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { await host.storage.close(); ws.cleanup() })

  const pages = []
  let start = 0
  while (start !== null) {
    const page = host.workspace.readTextPage('emoji.txt', { start, limit: 1 })
    assert.ok(page.end > page.start, 'pagination must always make strict progress')
    pages.push(page.text)
    start = page.next
    assert.ok(pages.length <= 5, 'pagination must not stall')
  }
  assert.deepEqual(pages, ['😀', '🚀', 'x'])

  // Empty {} options on both filesystem and SQLite-stored artifacts in adapter/artifacts.mjs.
  const fileHash = createHash('sha256').update('😀🚀x').digest('hex')
  const fileRef = { kind: 'artifact', ref: 'emoji.txt', sha256: fileHash }
  assert.equal(readArtifactIdentity(ws.projectRoot, fileRef, undefined, {}).sha256, fileHash)
  assert.equal(artifactProof(ws.projectRoot, fileRef, undefined, {}).sha256, fileHash)
  assert.equal(artifactCurrentIdentity(ws.projectRoot, fileRef, undefined, {}).status, 'UNCHANGED')

  const blobRef = host.storage.blobs.writeBytes('records/proof.txt', Buffer.from('sqlite evidence'))
  const storedRef = { kind: 'artifact', ref: 'records/proof.txt', sha256: blobRef.sha256 }
  assert.equal(readArtifactIdentity(ws.directory, storedRef, undefined, {}).sha256, blobRef.sha256)
  assert.equal(artifactProof(ws.directory, storedRef, undefined, {}).sha256, blobRef.sha256)
  assert.equal(artifactCurrentIdentity(ws.directory, storedRef, undefined, {}).status, 'UNCHANGED')
  assert.throws(() => readArtifactIdentity(ws.directory, storedRef, undefined, { maxBytes: 0 }), { code: 'ARTIFACT_BYTE_POLICY_INVALID' })
})

// ---------------------------------------------------------------------------
// [P2 #28] Writing/editing an executable (0755) file preserves execute bits
// while newly created files use 0600.
// ---------------------------------------------------------------------------
test('#28: write and edit preserve 0755 mode bits on existing files while new files keep 0600', {
  skip: process.platform === 'win32',
}, async t => {
  const ws = createTempWorkspace('pi-astra-28-')
  const scriptPath = path.join(ws.projectRoot, 'run.sh')
  fs.writeFileSync(scriptPath, '#!/bin/sh\necho one\n')
  fs.chmodSync(scriptPath, 0o755)

  const host = createPiHost({ ...ws, storageFormat: 'files' })
  t.after(async () => { await host.storage.close(); ws.cleanup() })
  const scope = await host.tools.createExecutionScope({ allowedTools: ['read', 'write', 'edit'] })
  t.after(() => scope.dispose())

  const wrote = await scope.executeTool({ name: 'write', args: { path: 'run.sh', content: '#!/bin/sh\necho two\n' } })
  assert.equal(wrote.isError, false, wrote.content)
  assert.equal(fs.statSync(scriptPath).mode & 0o777, 0o755)

  const edited = await scope.executeTool({ name: 'edit', args: { path: 'run.sh', edits: [{ oldText: 'two', newText: 'three' }] } })
  assert.equal(edited.isError, false, edited.content)
  assert.equal(fs.statSync(scriptPath).mode & 0o777, 0o755)
  assert.equal(fs.readFileSync(scriptPath, 'utf8'), '#!/bin/sh\necho three\n')

  const created = await scope.executeTool({ name: 'write', args: { path: 'fresh.txt', content: 'private default\n' } })
  assert.equal(created.isError, false, created.content)
  assert.equal(fs.statSync(path.join(ws.projectRoot, 'fresh.txt')).mode & 0o777, 0o600)
})

// ---------------------------------------------------------------------------
// [P2 #29] grep applies requested limit incrementally BEFORE hitting 1 MiB
// TOOL_OUTPUT_LIMIT across many matching files.
// ---------------------------------------------------------------------------
test('#29: grep enforces requested limit incrementally before hitting 1 MiB output limit', async t => {
  const ws = createTempWorkspace('pi-astra-29-')
  const pad = 'X'.repeat(4096)
  // 80 files * 5 matching lines * ~4 KiB = ~1.6 MiB total if rg is not stopped early!
  for (let i = 0; i < 80; i++) {
    const lines = Array.from({ length: 5 }, (_, j) => `NEEDLE_LIMIT_TEST file=${i} line=${j} ${pad}`).join('\n') + '\n'
    fs.writeFileSync(path.join(ws.projectRoot, `f${String(i).padStart(3, '0')}.txt`), lines)
  }

  const host = createPiHost({ ...ws, storageFormat: 'files' })
  t.after(async () => { await host.storage.close(); ws.cleanup() })
  const scope = await host.tools.createExecutionScope({ allowedTools: ['grep'] })
  t.after(() => scope.dispose())

  const res = await scope.executeTool({ name: 'grep', args: { pattern: 'NEEDLE_LIMIT_TEST', limit: 3 } })
  assert.equal(res.isError, false, res.content)
  const lines = res.content.split('\n').filter(Boolean)
  assert.equal(lines.length, 3)
  assert.ok(lines.every(line => line.includes('NEEDLE_LIMIT_TEST')))
})

// ---------------------------------------------------------------------------
// [P2 #30] Guidance text without event.entryId is excluded from originalUserTask
// (both live and after reopen), while identical earlier original task text stays.
// ---------------------------------------------------------------------------
test('#30: guidance text without entryId is excluded from originalUserTask while identical earlier task text stays', async t => {
  const x = await makePiSessionHarness(t)
  // Record an original user message BEFORE adoption with the same text we will also send as guidance later.
  x.append({ type: 'message', message: { role: 'user', content: 'SAME-TEXT-CHECK' } })
  await x.command('ORIGINAL-TASK-SEED')
  await x.command('pause')

  // Real Pi fires input (no entryId) BEFORE appending the message entry to sessionManager.
  x.emit('input', { source: 'interactive', text: 'GUIDANCE-ONLY-STEER' })
  x.append({ type: 'message', message: { role: 'user', content: 'GUIDANCE-ONLY-STEER' } })

  x.emit('input', { source: 'interactive', text: 'SAME-TEXT-CHECK' })
  x.append({ type: 'message', message: { role: 'user', content: 'SAME-TEXT-CHECK' } })

  // Reopen the session to verify correlation persists across restarts!
  await x.emit('session_shutdown')
  await x.setup()
  await x.emit('session_start')

  // Inspect Core's UserGuidanceController.input() output directly using the persisted session store.
  const engineConfig = {
    projectRoot: x.ws.projectRoot,
    storageRoot: x.ws.storageRoot,
    directory: x.dir,
    storageFormat: 'files',
    provider: 'local',
    model: 'model',
    direct: { durable: true, runtime: { modules: ['filesystem', 'shell', 'state'] } },
  }
  const host = createPiHost(engineConfig, piSessionServices({}, {}, () => x.ctx))
  const engine = new UnitFlowEngine({ host, config: engineConfig })
  engine.controller = 'controller'
  const orchestrator = new UnitFlowOrchestrator(engine)
  t.after(() => engine.close())

  const guidanceRows = orchestrator.guidance.records('controller', engine)
  assert.equal(guidanceRows.length, 2)
  const payload = orchestrator.guidance.input('controller', engine, guidanceRows[0])

  const originalTexts = payload.originalUserTask.map(m => m.content.map(p => p.text).join('\n'))
  assert.ok(originalTexts.includes('ORIGINAL-TASK-SEED'), 'original slash task must remain in originalUserTask')
  assert.equal(originalTexts.filter(txt => txt === 'SAME-TEXT-CHECK').length, 1, 'pre-adoption SAME-TEXT-CHECK stays, post-adoption guidance copy is excluded')
  assert.equal(originalTexts.includes('GUIDANCE-ONLY-STEER'), false, 'guidance text must NOT appear in originalUserTask')
  assert.equal(payload.originalUserGuidance.content[0].text, 'GUIDANCE-ONLY-STEER')
})

// ---------------------------------------------------------------------------
// [P2 #31, #32, #33, #34] SSE framing, exact media type, non-object abort
// reason, and non-hanging idle timeout.
// ---------------------------------------------------------------------------
test('#31-#34: SSE framing (CRLF/CR/EOF), exact media type, non-object abort reason, and non-hanging idle timeout', async t => {
  const frame = obj => JSON.stringify(obj)
  const chunk1Obj = { id: 'r1', choices: [{ index: 0, delta: { role: 'assistant', content: 'hi' }, finish_reason: null }] }
  const chunk2Obj = { id: 'r1', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] }

  const streamFromChunks = parts => new ReadableStream({
    start(ctrl) {
      for (const p of parts) ctrl.enqueue(new TextEncoder().encode(p))
      ctrl.close()
    },
  })

  // #31a: CRLF split across chunk boundaries + #32: uppercase media type with charset parameter.
  const splitCrlf = new Response(streamFromChunks([
    '\uFEFF: keepalive\r',
    `\ndata: ${frame(chunk1Obj)}\r`,
    '\n\r',
    `\ndata: ${frame(chunk2Obj)}\r\n\r`,
    '\ndata: [DONE]\r',
    '\n\r\n',
  ]), { headers: { 'content-type': 'TEXT/EVENT-STREAM; charset=utf-8' } })
  const crlfRes = await readCompletion(splitCrlf, { signal: new AbortController().signal, direct: {}, maxResponseBytes: null })
  assert.equal(crlfRes.text, 'hi')
  assert.equal(crlfRes.finish, 'stop')

  // #31b: Standalone CR line endings (including across chunks).
  const crOnly = new Response(streamFromChunks([
    `data: ${frame(chunk1Obj)}\r`,
    `\rdata: ${frame(chunk2Obj)}\r\rdata: [DONE]\r\r`,
  ]), { headers: { 'content-type': 'text/event-stream' } })
  const crRes = await readCompletion(crOnly, { signal: new AbortController().signal, direct: {}, maxResponseBytes: null })
  assert.equal(crRes.text, 'hi')

  // #31c: Unterminated trailing event at EOF is discarded -> DIRECT_INCOMPLETE_SSE.
  for (const tail of ['data: [DONE]', 'data: [DONE]\n']) {
    const truncated = new Response(
      `data: ${frame(chunk1Obj)}\n\ndata: ${frame(chunk2Obj)}\n\n${tail}`,
      { headers: { 'content-type': 'text/event-stream' } },
    )
    await assert.rejects(
      readCompletion(truncated, { signal: new AbortController().signal, direct: {}, maxResponseBytes: null }),
      { code: 'DIRECT_INCOMPLETE_SSE' },
    )
  }

  // #32: Non-matching media types containing text/event-stream substring are rejected.
  for (const badType of ['text/plain; x=text/event-stream', 'application/json; note=text/event-stream', 'text/event-stream-x']) {
    const badResp = new Response('not sse', { status: 200, headers: { 'content-type': badType } })
    await assert.rejects(
      readCompletion(badResp, { signal: new AbortController().signal, direct: {}, maxResponseBytes: null }),
      { code: 'DIRECT_EXPECTED_SSE' },
    )
  }

  // #33: Non-object abort reason (primitive string) never throws TypeError on property assignment.
  const abortCtrl = new AbortController()
  const abortStarted = Promise.withResolvers()
  const abortResp = new Response(new ReadableStream({ pull() { abortStarted.resolve() } }), {
    headers: { 'content-type': 'text/event-stream' },
  })
  const abortPending = readCompletion(abortResp, { signal: abortCtrl.signal, direct: {}, maxResponseBytes: null })
  await abortStarted.promise
  abortCtrl.abort('cancelled')
  await assert.rejects(abortPending, err => err === 'cancelled')

  // Also test non-object abort reason through createLlm().complete()!
  const server = await startMockSseServer(() => ({
    raw: true,
    write(res) {
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.write(': wait\n\n')
    },
  }))
  t.after(() => server.close())
  const llm = createLlm({ direct: { endpoint: server.endpoint } })
  const llmAbort = new AbortController()
  const llmPending = llm.complete(
    { model: 'm', messages: [], stream: true },
    { signal: llmAbort.signal, onTransportEvent: () => queueMicrotask(() => llmAbort.abort('cancelled')) },
  )
  await assert.rejects(llmPending, err => err === 'cancelled')

  // #34: Idle timeout rejects promptly even when underlying reader.cancel() hangs forever!
  let cancelCalled = false
  const hungResp = new Response(new ReadableStream({
    pull() {},
    cancel() { cancelCalled = true; return new Promise(() => {}) },
  }), { headers: { 'content-type': 'text/event-stream' } })
  const t0 = Date.now()
  await assert.rejects(
    readCompletion(hungResp, { signal: new AbortController().signal, direct: { streamIdleTimeoutMs: 30 }, maxResponseBytes: null }),
    { code: 'DIRECT_STREAM_IDLE_TIMEOUT' },
  )
  assert.ok(Date.now() - t0 < 2000, 'idle timeout must not hang waiting on reader.cancel()')
  assert.equal(cancelCalled, true)
  assert.equal(hungResp.body.locked, false)
})

// ---------------------------------------------------------------------------
// [P2 #36 tools-adapter side] danger-full-access mode preserved (never silently
// narrowed to workspace-write) + Windows powershell.exe fallback.
// ---------------------------------------------------------------------------
test('#36: danger-full-access sandboxMode is honored and Windows bash falls back to inbox powershell.exe', async t => {
  const ws = createTempWorkspace('pi-astra-36-')
  const captured = []
  let planMode = false
  const host = createPiHost({ ...ws, storageFormat: 'files' }, {
    authority: () => ({ sessionId: 'controller', planMode }),
    sandbox: { confine(_argv, policy) { captured.push(policy); throw Error('probe-stop') } },
  })
  t.after(async () => { await host.storage.close(); ws.cleanup() })

  // Explicit danger-full-access mode must reach sandbox policy as 'danger-full-access'.
  const dangerScope = await host.tools.createExecutionScope({
    allowedTools: ['bash'],
    config: { direct: { runtime: { sandboxMode: 'danger-full-access' } } },
  })
  t.after(() => dangerScope.dispose())
  await dangerScope.executeTool({ name: 'bash', args: { command: 'echo ok' } })
  assert.equal(captured.length, 1)
  assert.equal(captured[0].mode, 'danger-full-access')

  // planMode / preplanning still enforce 'read-only' even if sandboxMode is danger-full-access.
  captured.length = 0
  planMode = true
  const planScope = await host.tools.createExecutionScope({
    allowedTools: ['bash'],
    config: { direct: { runtime: { sandboxMode: 'danger-full-access' } } },
  })
  t.after(() => planScope.dispose())
  await planScope.executeTool({ name: 'bash', args: { command: 'echo ok' } })
  assert.equal(captured[0].mode, 'read-only')

  // Invalid sandboxMode fails closed.
  planMode = false
  await assert.rejects(
    host.tools.createExecutionScope({ allowedTools: ['bash'], config: { direct: { runtime: { sandboxMode: 'bogus' } } } }),
    { code: 'DIRECT_SANDBOX_MODE_INVALID' },
  )

  // Windows shell fallback: uses pwsh.exe when present on absolute PATH, else inbox powershell.exe from SystemRoot.
  assert.deepEqual(
    resolveShellArgv('Write-Output hi', {
      platform: 'win32',
      env: { PATH: 'relative\\skip;"C:\\Program Files\\PowerShell\\7";C:\\Tools', SystemRoot: 'C:\\Windows' },
      exists: file => file === 'C:\\Program Files\\PowerShell\\7\\pwsh.exe',
    }),
    ['C:\\Program Files\\PowerShell\\7\\pwsh.exe', '-NoProfile', '-NonInteractive', '-Command', 'Write-Output hi'],
  )
  assert.deepEqual(
    resolveShellArgv('Write-Output hi', {
      platform: 'win32',
      env: { PATH: 'C:\\Tools', SystemRoot: 'D:\\Win' },
      exists: () => false,
    }),
    ['D:\\Win\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', '-NoProfile', '-NonInteractive', '-Command', 'Write-Output hi'],
  )
  assert.deepEqual(
    resolveShellArgv('echo hi', { platform: 'linux', env: {} }),
    ['/bin/bash', '--noprofile', '--norc', '-c', 'echo hi'],
  )
})

// ---------------------------------------------------------------------------
// [P2 #42] Partial --slots pack merges into existing PI-COMPATIBILITY.json and
// SHA256SUMS.json without wiping untouched slots.
// ---------------------------------------------------------------------------
test('#42: partial --slots pack merges into existing aggregate PI-COMPATIBILITY.json and SHA256SUMS.json', t => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-pack-merge-'))
  t.after(() => __ufWinSafeRm(out))

  execFileSync(process.execPath, [packCli, '--slots', '0,9', '--out', out])
  const beforeCompat = JSON.parse(fs.readFileSync(path.join(out, 'PI-COMPATIBILITY.json'), 'utf8'))
  const beforeSums = JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'))
  assert.deepEqual(beforeCompat.map(row => row.slot), [0, 9])
  assert.equal(Object.keys(beforeSums).length, 2)

  // Re-pack ONLY slot 0 into the same output directory.
  execFileSync(process.execPath, [packCli, '--slots', '0', '--out', out])
  const afterCompat = JSON.parse(fs.readFileSync(path.join(out, 'PI-COMPATIBILITY.json'), 'utf8'))
  const afterSums = JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'))
  assert.deepEqual(afterCompat.map(row => row.slot), [0, 9], 'slot 9 must be preserved in PI-COMPATIBILITY.json')
  assert.equal(Object.keys(afterSums).length, 2, 'slot 9 must be preserved in SHA256SUMS.json')
  for (const row of afterCompat) {
    const tar = 'pi-unitflow-' + row.packageVersion + '.tgz'
    assert.equal(
      afterSums[tar],
      createHash('sha256').update(fs.readFileSync(path.join(out, tar))).digest('hex'),
      tar,
    )
  }
})
