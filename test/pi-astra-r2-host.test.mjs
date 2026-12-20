// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { UnitFlowEngine, UnitFlowOrchestrator, digest } from 'unitflow-core'
import { LIFECYCLE_RECORD } from 'unitflow-core/engine/runtime/orchestrator.mjs'
import { install } from '../adapter/extension.mjs'
import { createPiHost } from '../adapter/pi-host.mjs'
import { createLlm } from '../adapter/llm-adapter.mjs'
import { piSessionServices } from '../adapter/session-adapter.mjs'
import { historyRows } from '../compat/pi-shims.mjs'
import { detectLandlockAbi, sandboxLaunch } from '../platform/sandbox.mjs'
import { validateAppSandboxPolicy } from '../platform/native/app-sandbox.mjs'
import { acquireFileLease } from '../platform/lease.mjs'
import manifest from '../package.json' with { type: 'json' }
import lines from '../compat/lines.json' with { type: 'json' }
import { publishPackArtifacts } from '../scripts/pack-line.mjs'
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
const bwrapAvailable = process.platform === 'linux' &&
  spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true']).status === 0
const landlockAvailable = process.platform === 'linux' && Number.isSafeInteger(detectLandlockAbi())

function makePiSessionHarness(t, { config = {}, sseHandler, activeTools = ['read', 'write', 'edit', 'bash'] } = {}) {
  const ws = createTempWorkspace('pi-astra-r2-')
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
      ws, ctx, server, entries, manager, append, setup, emit, dir,
      control: async (name, args) => (await controls.get(name).execute('call', args, undefined, undefined, ctx)).details,
      command: arg => commands.get('task-graph').handler(arg, ctx),
    }
  })
}

function makeLandlockHostSandbox() {
  return {
    confine(argv, policy) {
      const wrapped = sandboxLaunch('landlock-seccomp', {
        platform: 'linux',
        workspace: policy.workspaceRoot,
        directories: policy.privateRoots,
        declaredDirectories: policy.privateRoots,
        absentDirectories: [],
        locations: policy.credentialFiles,
        privateFiles: policy.credentialFiles,
        mode: policy.mode,
        protect: true,
        excluded: policy.credentialEnvironment,
        readPaths: policy.readPaths ?? [],
      }, argv)
      return {
        argv: wrapped,
        enforcement: 'full',
        capabilities: {
          privatePaths: true,
          credentialFiles: true,
          credentialEnvironment: true,
          workspaceWrites: true,
          shell: true,
        },
      }
    },
  }
}

// ---------------------------------------------------------------------------
// [P1 #8] Landlock backend overwrites ordinary 0644/0664/0444 files and edits
// 0755 scripts atomically via umask(0)+openSync without issuing fchmod!
// ---------------------------------------------------------------------------
test('#8: write and edit preserve 0644/0664/0755/0444 modes under real Landlock + seccomp (fchmod EPERM) and default backend', {
  skip: process.platform === 'win32',
}, async t => {
  const backends = [{ label: 'default', services: {} }]
  if (landlockAvailable) {
    backends.unshift({ label: 'landlock-seccomp', services: { sandbox: makeLandlockHostSandbox() } })
  }

  for (const { label, services } of backends) {
    const ws = createTempWorkspace('pi-astra-r2-8-')
    const file644 = path.join(ws.projectRoot, 'ordinary.txt')
    const file664 = path.join(ws.projectRoot, 'group-writable.txt')
    const file755 = path.join(ws.projectRoot, 'run.sh')
    const file444 = path.join(ws.projectRoot, 'readonly.txt')
    fs.writeFileSync(file644, 'initial 644\n')
    fs.chmodSync(file644, 0o644)
    fs.writeFileSync(file664, 'initial 664\n')
    fs.chmodSync(file664, 0o664)
    fs.writeFileSync(file755, '#!/bin/sh\necho one\n')
    fs.chmodSync(file755, 0o755)
    fs.writeFileSync(file444, 'initial 444\n')
    fs.chmodSync(file444, 0o444)

    const host = createPiHost({ ...ws, storageFormat: 'files' }, services)
    t.after(async () => { await host.storage.close(); ws.cleanup() })
    const scope = await host.tools.createExecutionScope({ allowedTools: ['read', 'write', 'edit', 'bash'] })
    t.after(() => scope.dispose())

    // Confirm Landlock seccomp genuinely denies fchmod with EPERM in this scope.
    if (label === 'landlock-seccomp') {
      const fchmodProbe = await scope.executeTool({
        name: 'bash',
        args: {
          command: `/usr/bin/python3 -IS -c "import errno, os; fd = os.open('ordinary.txt', os.O_RDONLY); \ntry:\n os.fchmod(fd, 0o644); raise SystemExit(2)\nexcept OSError as e:\n raise SystemExit(0 if e.errno == errno.EPERM else 3)\nfinally:\n os.close(fd)"`,
        },
      })
      assert.equal(fchmodProbe.isError, false, `Landlock must block fchmod with EPERM: ${fchmodProbe.content}`)
    }

    // Overwrite ordinary 0644 file.
    const w644 = await scope.executeTool({ name: 'write', args: { path: 'ordinary.txt', content: 'updated 644\n' } })
    assert.equal(w644.isError, false, `${label} write 0644 failed: ${w644.content}`)
    assert.equal(fs.statSync(file644).mode & 0o777, 0o644, `${label} 0644 mode`)
    assert.equal(fs.readFileSync(file644, 'utf8'), 'updated 644\n')

    // Overwrite 0664 file (tests umask(0) so group write bit survives default 0o022 umask).
    const w664 = await scope.executeTool({ name: 'write', args: { path: 'group-writable.txt', content: 'updated 664\n' } })
    assert.equal(w664.isError, false, `${label} write 0664 failed: ${w664.content}`)
    assert.equal(fs.statSync(file664).mode & 0o777, 0o664, `${label} 0664 mode`)

    // Edit 0755 executable script.
    const e755 = await scope.executeTool({
      name: 'edit',
      args: { path: 'run.sh', edits: [{ oldText: 'echo one', newText: 'echo two' }] },
    })
    assert.equal(e755.isError, false, `${label} edit 0755 failed: ${e755.content}`)
    assert.equal(fs.statSync(file755).mode & 0o777, 0o755, `${label} 0755 edit mode`)
    assert.equal(fs.readFileSync(file755, 'utf8'), '#!/bin/sh\necho two\n')

    // Overwrite 0755 script with write tool.
    const w755 = await scope.executeTool({ name: 'write', args: { path: 'run.sh', content: '#!/bin/sh\necho three\n' } })
    assert.equal(w755.isError, false, `${label} write 0755 failed: ${w755.content}`)
    assert.equal(fs.statSync(file755).mode & 0o777, 0o755, `${label} 0755 write mode`)

    // Overwrite 0444 read-only file.
    const w444 = await scope.executeTool({ name: 'write', args: { path: 'readonly.txt', content: 'updated 444\n' } })
    assert.equal(w444.isError, false, `${label} write 0444 failed: ${w444.content}`)
    assert.equal(fs.statSync(file444).mode & 0o777, 0o444, `${label} 0444 mode`)
    assert.equal(fs.readFileSync(file444, 'utf8'), 'updated 444\n')

    // Brand-new file remains 0600.
    const created = await scope.executeTool({ name: 'write', args: { path: 'fresh.txt', content: 'new file\n' } })
    assert.equal(created.isError, false, `${label} new write failed: ${created.content}`)
    assert.equal(fs.statSync(path.join(ws.projectRoot, 'fresh.txt')).mode & 0o777, 0o600, `${label} new 0600 mode`)
  }
})

// ---------------------------------------------------------------------------
// [P2 #20 - Host side] write/edit pass executablePath without adding external
// process.execPath to readPaths, so macOS App Sandbox accepts normal write/edit.
// ---------------------------------------------------------------------------
test('#20: write and edit pass executablePath without polluting readPaths for macOS App Sandbox', async t => {
  const ws = createTempWorkspace('pi-astra-r2-20-')
  fs.writeFileSync(path.join(ws.projectRoot, 'note.txt'), 'before\n')
  t.after(ws.cleanup)

  // 1) Host sandbox capture via createPiHost confirms readPaths never contains process.execPath.
  const hostPolicies = []
  const host = createPiHost({ ...ws, storageFormat: 'files' }, {
    sandbox: {
      confine(_argv, policy) {
        hostPolicies.push(policy)
        throw Error('capture-stop')
      },
    },
  })
  t.after(() => host.storage.close())
  const scope = await host.tools.createExecutionScope({ allowedTools: ['write', 'edit'] })
  t.after(() => scope.dispose())

  await scope.executeTool({ name: 'write', args: { path: 'out.txt', content: 'hi\n' } })
  await scope.executeTool({ name: 'edit', args: { path: 'note.txt', edits: [{ oldText: 'before', newText: 'after' }] } })
  assert.equal(hostPolicies.length, 2)
  for (const policy of hostPolicies) {
    assert.equal(
      (policy.readPaths ?? []).includes(process.execPath),
      false,
      'write/edit must not place external process.execPath in readPaths',
    )
  }

  // 2) Intercept platform/sandbox.mjs directly to assert exact policy.executablePath and policy.readPaths.
  const toolsUrl = pathToFileURL(path.join(root, 'adapter', 'tools-adapter.mjs')).href
  const workspaceUrl = pathToFileURL(path.join(root, 'adapter', 'workspace.mjs')).href
  const appSandboxUrl = pathToFileURL(path.join(root, 'platform', 'native', 'app-sandbox.mjs')).href
  const sandboxPath = path.join(root, 'platform', 'sandbox.mjs')
  const probeScript = `
    import { registerHooks } from 'node:module'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { fileURLToPath } from 'node:url'
    const sandboxPath = ${JSON.stringify(sandboxPath)}
    const mockUrl = 'data:text/javascript,' + encodeURIComponent(\`
      export const captured = []
      export async function resolveSandbox(policy) {
        captured.push({
          executablePath: policy.executablePath,
          readPaths: policy.readPaths,
          mode: policy.mode,
          workspace: policy.workspace,
          directories: policy.directories,
        })
        return { tier: 'mock', wrap: argv => argv, close() {} }
      }
    \`)
    registerHooks({
      resolve(specifier, context, next) {
        const res = next(specifier, context)
        if (res.url?.startsWith('file://') && path.resolve(fileURLToPath(res.url)) === sandboxPath) {
          return { url: mockUrl, shortCircuit: true }
        }
        return res
      },
    })
    const { createTools } = await import(${JSON.stringify(toolsUrl)})
    const { createWorkspace } = await import(${JSON.stringify(workspaceUrl)})
    const { validateAppSandboxPolicy } = await import(${JSON.stringify(appSandboxUrl)})
    const { captured } = await import(mockUrl)
    const config = ${JSON.stringify({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory })}
    const workspace = createWorkspace(config)
    const tools = createTools(config, workspace, { sessionId: 's20', authority: () => ({ sessionId: 's20', planMode: false }) })
    const scope = await tools.createExecutionScope({ allowedTools: ['write', 'edit', 'bash'] })
    const w = await scope.executeTool({ name: 'write', args: { path: 'probe.txt', content: 'alpha\\n' } })
    assert.equal(w.isError, false, w.content)
    const e = await scope.executeTool({ name: 'edit', args: { path: 'probe.txt', edits: [{ oldText: 'alpha', newText: 'beta' }] } })
    assert.equal(e.isError, false, e.content)
    const b = await scope.executeTool({ name: 'bash', args: { command: 'true' } })
    assert.equal(b.isError, false, b.content)
    scope.dispose()
    assert.equal(captured.length, 3)
    for (const entry of captured.slice(0, 2)) {
      assert.equal(entry.executablePath, process.execPath)
      assert.deepEqual(entry.readPaths, [])
      assert.doesNotThrow(() => validateAppSandboxPolicy({
        workspace: entry.workspace,
        mode: entry.mode,
        privateRoots: entry.directories,
        readPaths: entry.readPaths,
      }))
    }
    assert.equal(captured[2].executablePath, undefined)
    assert.deepEqual(captured[2].readPaths, [])
  `
  const probe = spawnSync(process.execPath, ['--input-type=module', '-e', probeScript], { encoding: 'utf8' })
  assert.equal(probe.status, 0, probe.stderr || probe.stdout)
})

// ---------------------------------------------------------------------------
// [P2 #21] Checking status (slash or tool) during the execution-choice prompt
// must NOT clear pending task commit or corrupt the durable taskContractChecksum.
// ---------------------------------------------------------------------------
test('#21: checking status during setup preserves the durable taskContractChecksum', async t => {
  const taskText = 'Implement verified setup checksum preservation'

  const latestLifecycle = dir => {
    const db = new DatabaseSync(path.join(dir, 'pi-session.sqlite'), { readOnly: true })
    try {
      const rows = db.prepare('SELECT data FROM records WHERE sid=? AND kind=? ORDER BY seq DESC LIMIT 1')
        .all('controller', LIFECYCLE_RECORD)
      assert.equal(rows.length, 1)
      return JSON.parse(rows[0].data)
    } finally { db.close() }
  }

  // Baseline session: accept execution choice directly without checking status.
  const baseline = await makePiSessionHarness(t)
  await baseline.command(taskText)
  const baselineRecord = latestLifecycle(baseline.dir)
  assert.notEqual(baselineRecord.taskContractChecksum, digest([]), 'baseline checksum must include the task')

  // Repro session: check status (slash + both control tools) while execution-choice prompt is open.
  const repro = await makePiSessionHarness(t)
  const promptOpened = Promise.withResolvers()
  const promptChoice = Promise.withResolvers()
  repro.ctx.ui.select = (_question, labels, opts) => {
    promptOpened.resolve(labels)
    return new Promise((resolve, reject) => {
      opts?.signal?.addEventListener('abort', () => reject(opts.signal.reason), { once: true })
      promptChoice.promise.then(resolve, reject)
    })
  }

  const startPromise = repro.command(taskText)
  const labels = await promptOpened.promise

  // Run read-only status commands while setup prompt is still awaiting user choice.
  await repro.command('status')
  const toolStatus = await repro.control('dynamic_context_workflow', { action: 'status' })
  assert.equal(toolStatus.phase, 'NOT_ADOPTED')
  const quickStatus = await repro.control('dynamic_context_status', {})
  assert.equal(quickStatus.graphPresence.state, 'NEVER_CREATED')

  // Accept the execution choice now.
  promptChoice.resolve(labels[0])
  await startPromise

  const reproRecord = latestLifecycle(repro.dir)
  assert.notEqual(reproRecord.taskContractChecksum, digest([]), 'status during setup must not record digest([])')
  assert.equal(reproRecord.taskContractChecksum, baselineRecord.taskContractChecksum, 'taskContractChecksum must match baseline')
  assert.equal(repro.entries.filter(e => e.customType === 'pi-unitflow:task').length, 1)

  // Cancelling AFTER checking status must still leave zero committed task entries.
  const cancelCase = await makePiSessionHarness(t)
  const cancelOpened = Promise.withResolvers()
  const cancelChoice = Promise.withResolvers()
  cancelCase.ctx.ui.select = (_question, _labels, opts) => {
    cancelOpened.resolve()
    return new Promise((resolve, reject) => {
      opts?.signal?.addEventListener('abort', () => reject(opts.signal.reason), { once: true })
      cancelChoice.promise.then(resolve, reject)
    })
  }
  const cancelledStart = cancelCase.command('SHOULD-NOT-COMMIT')
  await cancelOpened.promise
  await cancelCase.command('status')
  cancelChoice.resolve(undefined)
  await cancelledStart
  assert.equal(cancelCase.entries.some(e => e.customType === 'pi-unitflow:task'), false)
})

// ---------------------------------------------------------------------------
// [P2 #22] Back-to-back queued guidance inputs delivered before either message
// is appended to Pi history remain aliased and NEVER reappear in originalUserTask.
// ---------------------------------------------------------------------------
test('#22: back-to-back queued guidance messages stay excluded from originalUserTask live and after reopen', async t => {
  const x = await makePiSessionHarness(t)
  x.append({ type: 'message', message: { role: 'user', content: 'initial request' } })
  await x.command('original slash task')
  await x.command('pause')

  // Deliver THREE queued guidance inputs back-to-back BEFORE any of them are appended to Pi history!
  // All three observe the exact same preceding-message anchor ('1' = 'initial request').
  x.emit('input', { source: 'interactive', text: 'follow up one' })
  x.emit('input', { source: 'interactive', text: 'follow up two' })
  x.emit('input', { source: 'interactive', text: 'initial request' })

  // Pi may also append an assistant message before flushing queued user messages.
  x.append({ type: 'message', message: { role: 'assistant', content: 'acknowledged' } })
  x.append({ type: 'message', message: { role: 'user', content: 'follow up one' } })
  x.append({ type: 'message', message: { role: 'user', content: 'follow up two' } })
  x.append({ type: 'message', message: { role: 'user', content: 'initial request' } })

  const assertOriginalTaskClean = async label => {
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
    try {
      const guidanceRows = orchestrator.guidance.records('controller', engine)
      assert.equal(guidanceRows.length, 3, `${label}: expected 3 guidance rows`)
      const payload = orchestrator.guidance.input('controller', engine, guidanceRows[0])
      const originalTexts = payload.originalUserTask.map(m => m.content.map(p => p.text).join('\n'))
      assert.deepEqual(originalTexts, ['initial request', 'original slash task'], `${label}: queued guidance leaked into originalUserTask`)
    } finally {
      await engine.close()
    }
  }

  // Verify both live and after session_shutdown + reopen.
  await assertOriginalTaskClean('live')
  await x.emit('session_shutdown')
  await x.setup()
  await x.emit('session_start')
  await assertOriginalTaskClean('reopened')

  // Direct unit check on historyRows:
  // - duplicate-text queued aliases (distinct IDs via timestamps) consume FIFO one-by-one,
  // - a later non-guidance message with the same text keeps its own ID after aliases are consumed.
  const entries = [
    { id: 'm1', type: 'message', message: { role: 'user', content: 'ping' } },
    { id: 'm2', type: 'message', message: { role: 'user', content: 'ping' } },
    { id: 'm3', type: 'message', message: { role: 'user', content: 'ping' } },
    { id: 'm4', type: 'message', message: { role: 'user', content: 'ping' } },
  ]
  const rows = historyRows({ getEntries: () => entries }, [
    { id: 'g1', anchor: 'm1', text: 'ping' },
    { id: 'g2', anchor: 'm1', text: 'ping' },
  ])
  assert.deepEqual(rows.map(r => r.id), ['m1', 'g1', 'g2', 'm4'])
})

// ---------------------------------------------------------------------------
// [P2 #23] grep with context and limit counts ONLY match lines against limit
// and returns leading context, match line, and up to `context` trailing lines.
// ---------------------------------------------------------------------------
test('#23: grep with context and limit returns match line plus surrounding context without cutting off early', async t => {
  const ws = createTempWorkspace('pi-astra-r2-23-')
  const docLines = Array.from({ length: 40 }, (_, i) => {
    const n = i + 1
    if (n === 23) return 'line 23 NEEDLE_23'
    if (n === 35) return 'line 35 NEEDLE_23'
    return `line ${n} plain`
  }).join('\n') + '\n'
  fs.writeFileSync(path.join(ws.projectRoot, 'doc.md'), docLines)

  // File whose name contains colons and digits to ensure -0 parsing never misclassifies context as match!
  const trickyDir = path.join(ws.projectRoot, 'tricky')
  fs.mkdirSync(trickyDir)
  fs.writeFileSync(
    path.join(trickyDir, process.platform === 'win32' ? 'a_9_b.txt' : 'a:9:b.txt'),
    'before-ctx\nTRICKY_MATCH_1\nafter-ctx\nfiller-1\nfiller-2\nTRICKY_MATCH_2\nafter-ctx-2\n',
  )

  // Adjacent matches with context: 2, limit: 1 must NOT include the 2nd match line.
  fs.writeFileSync(path.join(ws.projectRoot, 'adj.txt'), 'pre\nADJ_HIT_1\nADJ_HIT_2\npost\n')

  // EOF match followed by another file with context: 2, limit: 1 must NOT leak `--` or 2nd file lines.
  const eofDir = path.join(ws.projectRoot, 'eofdir')
  fs.mkdirSync(eofDir)
  fs.writeFileSync(path.join(eofDir, '01-first.txt'), 'eof-pre\nEOF_HIT_TOKEN\n')
  fs.writeFileSync(path.join(eofDir, '02-second.txt'), 'sec-pre\nEOF_HIT_TOKEN\nsec-post\n')

  // Many large files with context: 1, limit: 2 still stop well below 1 MiB TOOL_OUTPUT_LIMIT.
  const bigDir = path.join(ws.projectRoot, 'bigdir')
  fs.mkdirSync(bigDir)
  const pad = 'Z'.repeat(4096)
  for (let i = 0; i < 60; i++) {
    const body = `ctx-pre ${pad}\nBIG_CTX_NEEDLE file=${i} ${pad}\nctx-post ${pad}\n`
    fs.writeFileSync(path.join(bigDir, `f${String(i).padStart(3, '0')}.txt`), body)
  }

  const host = createPiHost({ ...ws, storageFormat: 'files' })
  t.after(async () => { await host.storage.close(); ws.cleanup() })
  const scope = await host.tools.createExecutionScope({ allowedTools: ['grep'] })
  t.after(() => scope.dispose())

  // 1) Exact audit repro: single file, context: 1, limit: 1.
  const single = await scope.executeTool({ name: 'grep', args: { path: 'doc.md', pattern: 'NEEDLE_23', context: 1, limit: 1 } })
  assert.equal(single.isError, false, single.content)
  assert.equal(single.value.exitCode, 0)
  assert.deepEqual(single.content.split('\n'), [
    '22-line 22 plain',
    '23:line 23 NEEDLE_23',
    '24-line 24 plain',
  ])

  // 2) Directory search with tricky filename `a:9:b.txt`, context: 1, limit: 1.
  const tricky = await scope.executeTool({ name: 'grep', args: { path: 'tricky', pattern: 'TRICKY_MATCH', context: 1, limit: 1 } })
  assert.equal(tricky.isError, false, tricky.content)
  const trickyLines = tricky.content.split('\n')
  assert.equal(trickyLines.length, 3, tricky.content)
  const trickyName = process.platform === 'win32' ? 'a_9_b.txt' : 'a:9:b.txt'
  const trickyRePrefix = trickyName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  assert.match(trickyLines[0], new RegExp(trickyRePrefix + '-1-before-ctx$'))
  assert.match(trickyLines[1], new RegExp(trickyRePrefix + ':2:TRICKY_MATCH_1$'))
  assert.match(trickyLines[2], new RegExp(trickyRePrefix + '-3-after-ctx$'))
  assert.doesNotMatch(tricky.content, /TRICKY_MATCH_2/)

  // 3) Adjacent matches with context: 2, limit: 1 stops before 2nd match.
  const adj = await scope.executeTool({ name: 'grep', args: { path: 'adj.txt', pattern: 'ADJ_HIT', context: 2, limit: 1 } })
  assert.equal(adj.isError, false, adj.content)
  assert.deepEqual(adj.content.split('\n'), ['1-pre', '2:ADJ_HIT_1'])

  // 4) EOF match followed by another file with context: 2, limit: 1 never emits `--` or 2nd file.
  const eof = await scope.executeTool({ name: 'grep', args: { path: 'eofdir', pattern: 'EOF_HIT_TOKEN', context: 2, limit: 1 } })
  assert.equal(eof.isError, false, eof.content)
  const eofLines = eof.content.split('\n').filter(Boolean)
  assert.equal(eofLines.includes('--'), false, 'must not emit dangling group separator: ' + eof.content)
  assert.equal(eofLines.filter(l => l.includes('EOF_HIT_TOKEN')).length, 1, 'must return exactly 1 match: ' + eof.content)

  // 5) Many large files with context: 1, limit: 2 still stay bounded under 1 MiB.
  const big = await scope.executeTool({ name: 'grep', args: { path: 'bigdir', pattern: 'BIG_CTX_NEEDLE', context: 1, limit: 2 } })
  assert.equal(big.isError, false, big.content)
  const bigMatches = big.content.split('\n').filter(l => l.includes('BIG_CTX_NEEDLE'))
  assert.equal(bigMatches.length, 2)
})

// ---------------------------------------------------------------------------
// [P2 #24] Unrelated Pi registry URL (e.g. with ?version=2) must NOT reject
// a valid explicit Direct route in validateAdmission() or complete().
// ---------------------------------------------------------------------------
test('#24: explicit Direct route succeeds despite unrelated Pi registry URL with query/fragment', async t => {
  const server = await startMockSseServer(() => ({ text: 'explicit-direct-ok' }))
  t.after(() => server.close())

  const badPiObservation = () => ({
    provider: 'pi-registry',
    model: 'pi-model',
    api: 'anthropic-messages',
    baseURL: 'https://pi-registry.example/v1?version=2#frag',
    contextWindow: 128000,
  })

  // 1) Explicit HTTPS direct.endpoint passes resolveRoute + validateAdmission without network.
  const httpsConfig = {
    provider: 'default',
    model: 'default',
    direct: { endpoint: 'https://direct.example/v1/chat/completions' },
  }
  const httpsLlm = createLlm(httpsConfig, { observation: badPiObservation })
  assert.equal(httpsLlm.resolveRoute().endpoint, 'https://direct.example/v1/chat/completions')
  assert.doesNotThrow(() => httpsLlm.validateAdmission(httpsConfig))

  // 2) Explicit loopback direct.endpoint AND direct.baseUrl both pass validateAdmission AND complete().
  for (const direct of [
    { endpoint: server.endpoint },
    { baseUrl: server.endpoint.replace('/chat/completions', '') },
  ]) {
    const cfg = { provider: 'custom', model: 'direct-m', direct }
    const llm = createLlm(cfg, { observation: badPiObservation })
    assert.doesNotThrow(() => llm.validateAdmission(cfg))
    const res = await llm.complete({ model: 'direct-m', messages: [], stream: true })
    assert.equal(res.text, 'explicit-direct-ok')
  }
  assert.equal(server.requests.length, 2)

  // 3) Negative controls: invalid explicit Direct endpoint, host-derived invalid Pi URL,
  //    and mismatched route override STILL fail closed!
  const invalidExplicit = { provider: 'custom', model: 'm', direct: { endpoint: 'https://direct.example/v1/chat/completions?version=2' } }
  assert.throws(() => createLlm(invalidExplicit, { observation: badPiObservation }).validateAdmission(invalidExplicit), /DIRECT_ENDPOINT_INVALID/)

  const hostDerived = { provider: 'default', model: 'default', direct: {} }
  assert.throws(() => createLlm(hostDerived, { observation: badPiObservation }).validateAdmission(hostDerived), /DIRECT_ENDPOINT_INVALID/)

  await assert.rejects(
    httpsLlm.complete({ model: 'm', messages: [], stream: true }, { route: { endpoint: 'https://other.example/v1/chat/completions' } }),
    /PI_PROVIDER_ROUTE_CHANGED/,
  )
})

// ---------------------------------------------------------------------------
// [P2 #25] Failed session open() with an asynchronously rejecting storage.close()
// must preserve the original open() error and emit ZERO unhandledRejection.
// ---------------------------------------------------------------------------
test('#25: failed session open() with rejecting storage.close() emits zero unhandledRejection', t => {
  const ws = createTempWorkspace('pi-astra-r2-25-')
  t.after(ws.cleanup)

  const extUrl = pathToFileURL(path.join(root, 'adapter', 'extension.mjs')).href
  const piHostPath = path.join(root, 'adapter', 'pi-host.mjs')
  const probeScript = `
    import { registerHooks } from 'node:module'
    import path from 'node:path'
    import fs from 'node:fs'
    import assert from 'node:assert/strict'
    import { fileURLToPath } from 'node:url'

    const unhandled = []
    process.on('unhandledRejection', reason => unhandled.push(reason))

    const piHostPath = ${JSON.stringify(piHostPath)}
    const realPiHostUrl = new URL('file://' + piHostPath).href + '?real=1'
    const proxyUrl = 'data:text/javascript,' + encodeURIComponent(\`
      import { createPiHost as realCreatePiHost } from \${JSON.stringify(realPiHostUrl)}
      export let closeCalls = 0
      export let failKey = 'pi-managed.json'
      export function setFailKey(key) { failKey = key }
      export function createPiHost(config, services) {
        const host = realCreatePiHost(config, services)
        const realExists = host.storage.blobs.exists.bind(host.storage.blobs)
        const realReadJson = host.storage.blobs.readJson.bind(host.storage.blobs)
        const realClose = host.storage.close.bind(host.storage)
        return {
          ...host,
          storage: {
            ...host.storage,
            blobs: {
              ...host.storage.blobs,
              exists: key => key === failKey ? true : realExists(key),
              readJson: key => {
                if (key === failKey) throw new Error('INJECTED_MARKER_READ_FAILURE:' + key)
                return realReadJson(key)
              },
            },
            close: () => {
              closeCalls++
              return realClose().then(() => new Promise((_, reject) => setTimeout(() => reject(new Error('INJECTED_ASYNC_BACKUP_FLUSH_FAIL')), 15)))
            },
          },
        }
      }
    \`)
    registerHooks({
      resolve(specifier, context, next) {
        const res = next(specifier, context)
        if (res.url?.startsWith('file://') && !res.url.includes('?real=1') && path.resolve(fileURLToPath(res.url)) === piHostPath) {
          return { url: proxyUrl, shortCircuit: true }
        }
        return res
      },
    })

    const { install } = await import(${JSON.stringify(extUrl)})
    const proxy = await import(proxyUrl)
    const hooks = new Map(), commands = new Map()
    const notifications = []
    const pi = {
      on: (name, fn) => hooks.set(name, fn),
      registerTool() {},
      registerCommand: (name, def) => commands.set(name, def),
      getActiveTools: () => ['read'],
      appendEntry() {},
      sendMessage() {},
    }
    const ctx = {
      cwd: ${JSON.stringify(ws.projectRoot)},
      sessionManager: { getSessionId: () => 's25', getEntries: () => [], getBranch: () => [] },
      hasUI: true,
      ui: { notify: msg => notifications.push(msg) },
      model: { provider: 'local', id: 'm', api: 'openai-completions', baseUrl: 'http://127.0.0.1:1' },
      modelRegistry: { getApiKeyAndHeaders: () => ({ ok: true }) },
      abort() {},
    }
    await install(
      pi,
      { VERSION: '1.10.0', getAgentDir: () => ${JSON.stringify(ws.storageRoot)} },
      { config: { storageRoot: ${JSON.stringify(ws.storageRoot)}, storageFormat: 'files' } },
    )

    // 1) Async command path (post-engine marker failure): rejects with original error, awaits cleanup, zero unhandledRejection.
    await assert.rejects(commands.get('task-graph').handler('status', ctx), /INJECTED_MARKER_READ_FAILURE:pi-managed\.json/)
    assert.equal(proxy.closeCalls, 1)

    // 2) Synchronous hook path (post-engine marker failure): blocks with original error,
    //    schedules engine+storage cleanup with rejection handler drained by session_shutdown.
    const blocked = hooks.get('tool_call')({ toolName: 'bash' }, ctx)
    assert.equal(blocked.block, true)
    assert.match(blocked.reason, /INJECTED_MARKER_READ_FAILURE:pi-managed\.json/)
    await hooks.get('session_shutdown')({}, ctx)
    assert.equal(proxy.closeCalls, 2)

    // 3) Pre-engine failure (pi-model-route.json read failure): directly closes host.storage cleanly with zero unhandledRejection.
    proxy.setFailKey('pi-model-route.json')
    const blockedPre = hooks.get('tool_call')({ toolName: 'bash' }, ctx)
    assert.equal(blockedPre.block, true)
    assert.match(blockedPre.reason, /INJECTED_MARKER_READ_FAILURE:pi-model-route\.json/)
    assert.equal(proxy.closeCalls, 3)

    await hooks.get('session_shutdown')({}, ctx)
    await new Promise(resolve => setTimeout(resolve, 50))
    assert.deepEqual(unhandled, [], 'must emit zero unhandledRejection')
    assert.ok(notifications.filter(n => String(n).includes('INJECTED_ASYNC_BACKUP_FLUSH_FAIL')).length >= 3)
  `
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', probeScript], { encoding: 'utf8' })
  assert.equal(res.status, 0, res.stderr || res.stdout)
})

// ---------------------------------------------------------------------------
// [P2 #26] Concurrent partial pack-line.mjs publications serialize via file
// lease and atomic rename so zero slots or checksums are ever lost.
// ---------------------------------------------------------------------------
test('#26: concurrent partial packs serialize publication and preserve all slots in PI-COMPATIBILITY.json and SHA256SUMS.json', async t => {
  // 1) Real overlapping multi-process partial packs targeting the same output directory.
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r2-pack-concurrent-'))
  t.after(() => __ufWinSafeRm(out))

  const runChild = args => new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [packCli, ...args], { stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = '', stderr = ''
    child.stdout.on('data', d => { stdout += d })
    child.stderr.on('data', d => { stderr += d })
    child.once('error', reject)
    child.once('close', code => resolve({ code, stdout, stderr }))
  })

  const results = await Promise.all([
    runChild(['--slots', '0', '--out', out]),
    runChild(['--slots', '1', '--out', out]),
    runChild(['--slots', '9', '--out', out]),
  ])
  for (const res of results) assert.equal(res.code, 0, res.stderr || res.stdout)

  const compat = JSON.parse(fs.readFileSync(path.join(out, 'PI-COMPATIBILITY.json'), 'utf8'))
  const sums = JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'))
  assert.deepEqual(compat.map(row => row.slot), [0, 1, 9], 'all 3 concurrent slots must be preserved')
  assert.equal(Object.keys(sums).length, 3, 'all 3 checksum entries must be preserved')
  for (const row of compat) {
    const tar = 'pi-unitflow-' + row.packageVersion + '.tgz'
    assert.equal(sums[tar], createHash('sha256').update(fs.readFileSync(path.join(out, tar))).digest('hex'), tar)
  }

  // 2) Deterministic lock-contention test: parent holds .pack-manifest.lock while child waits to publish slot 1;
  //    parent publishes slot 0 manifests and releases the lock -> child merges both slots deterministically!
  const contOut = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r2-pack-lock-'))
  const temp0 = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r2-stage0-'))
  const temp1 = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r2-stage1-'))
  t.after(() => {
    fs.rmSync(contOut, { recursive: true, force: true })
    fs.rmSync(temp0, { recursive: true, force: true })
    fs.rmSync(temp1, { recursive: true, force: true })
  })

  const expectedPeerRange = line => {
    const ranges = []
    for (const patch of line.patches) {
      if (ranges.at(-1)?.end === patch - 1) ranges.at(-1).end = patch
      else ranges.push({ start: patch, end: patch })
    }
    return ranges.map(({ start, end }) =>
      start === end ? line.minor + '.' + start : '>=' + line.minor + '.' + start + ' <=' + line.minor + '.' + end).join(' || ')
  }
  const fullReceiptForSlot = (slot, packageVersion, extra = {}) => {
    const line = lines[slot]
    return {
      ...structuredClone(line),
      packageVersion,
      peer: expectedPeerRange(line),
      protocol: { major: 1, minor: 0 },
      platforms: [...manifest.os],
      ...extra,
    }
  }
  const makeSyntheticTgz = ({ slot, packageVersion, marker }) => {
    const tarHeader = (name, size) => {
      const hdr = Buffer.alloc(512, 0)
      hdr.write(name, 0, 100, 'utf8')
      hdr.write('0000644\0', 100, 8, 'ascii')
      hdr.write('0000000\0', 108, 8, 'ascii')
      hdr.write('0000000\0', 116, 8, 'ascii')
      hdr.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii')
      hdr.write('00000000000\0', 136, 12, 'ascii')
      hdr.fill(0x20, 148, 156)
      hdr[156] = 0x30
      hdr.write('ustar\0', 257, 6, 'ascii')
      hdr.write('00', 263, 2, 'ascii')
      let sum = 0
      for (let i = 0; i < 512; i++) sum += hdr[i]
      hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii')
      return hdr
    }
    const files = {
      'package/package.json': JSON.stringify({
        name: manifest.name,
        version: packageVersion,
        type: manifest.type,
        os: [...manifest.os],
        engines: structuredClone(manifest.engines),
        peerDependencies: { '@earendil-works/pi-coding-agent': expectedPeerRange(lines[slot]) },
        main: './index.mjs',
        exports: { '.': './index.mjs' },
        pi: { extensions: ['./index.mjs'] },
        piSlot: slot,
      }, null, 2) + '\n',
      'package/PI-COMPATIBILITY.json': JSON.stringify(fullReceiptForSlot(slot, packageVersion), null, 2) + '\n',
      'package/index.mjs': 'export default function ext() {}\n',
      'package/marker.txt': String(marker) + '\n',
    }
    const chunks = []
    for (const [name, content] of Object.entries(files)) {
      const body = Buffer.from(content, 'utf8')
      chunks.push(tarHeader(name, body.length), body)
      const pad = (512 - (body.length % 512)) % 512
      if (pad > 0) chunks.push(Buffer.alloc(pad, 0))
    }
    chunks.push(Buffer.alloc(1024, 0))
    return gzipSync(Buffer.concat(chunks))
  }
  const tar0 = 'pi-unitflow-1.0.0.line.0.tgz'
  const tar1 = 'pi-unitflow-1.0.0.line.1.tgz'
  const bytes0 = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'tarball-slot-0' })
  const bytes1 = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'tarball-slot-1' })
  fs.writeFileSync(path.join(temp0, tar0), bytes0)
  fs.writeFileSync(path.join(temp1, tar1), bytes1)
  const sum0 = createHash('sha256').update(bytes0).digest('hex')
  const sum1 = createHash('sha256').update(bytes1).digest('hex')
  const receipt0 = fullReceiptForSlot(0, '1.0.0.line.0')
  const receipt1 = fullReceiptForSlot(1, '1.0.0.line.1')

  const lease = acquireFileLease(path.join(contOut, '.pack-manifest.lock'), { busy: 'PACK_MANIFEST_BUSY' })
  let released = false
  t.after(() => { if (!released) lease.release() })

  // Timeout check while lock is held.
  assert.throws(
    () => publishPackArtifacts(contOut, temp1, { [tar1]: sum1 }, [receipt1], { lockTimeoutMs: 40 }),
    { code: 'PACK_MANIFEST_BUSY' },
  )

  // Spawn child publisher for slot 1 while parent still holds the lock!
  const packUrl = pathToFileURL(packCli).href
  const childPromise = new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [
      '--input-type=module', '-e',
      `import { publishPackArtifacts } from ${JSON.stringify(packUrl)};
       publishPackArtifacts(${JSON.stringify(contOut)}, ${JSON.stringify(temp1)}, ${JSON.stringify({ [tar1]: sum1 })}, ${JSON.stringify([receipt1])}, { lockTimeoutMs: 10000 })`,
    ], { stdio: ['ignore', 'pipe', 'pipe'] })
    let stderr = ''
    child.stderr.on('data', d => { stderr += d })
    child.once('error', reject)
    child.once('close', code => resolve({ code, stderr }))
  })

  // Hold the lock long enough for child to hit contention, then commit slot 0 and release!
  await new Promise(resolve => setTimeout(resolve, 150))
  fs.copyFileSync(path.join(temp0, tar0), path.join(contOut, tar0))
  fs.writeFileSync(path.join(contOut, 'PI-COMPATIBILITY.json'), JSON.stringify([receipt0], null, 2) + '\n')
  fs.writeFileSync(path.join(contOut, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: sum0 }, null, 2) + '\n')
  lease.release()
  released = true

  const childRes = await childPromise
  assert.equal(childRes.code, 0, childRes.stderr)

  const mergedCompat = JSON.parse(fs.readFileSync(path.join(contOut, 'PI-COMPATIBILITY.json'), 'utf8'))
  const mergedSums = JSON.parse(fs.readFileSync(path.join(contOut, 'SHA256SUMS.json'), 'utf8'))
  assert.deepEqual(mergedCompat.map(r => r.slot), [0, 1])
  assert.deepEqual(mergedSums, { [tar0]: sum0, [tar1]: sum1 })
})
