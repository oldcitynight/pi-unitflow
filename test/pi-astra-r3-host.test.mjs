// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { execFileSync, spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { UnitFlowEngine, UnitFlowOrchestrator, digest } from 'unitflow-core'
import { install } from '../adapter/extension.mjs'
import { createPiHost } from '../adapter/pi-host.mjs'
import { resolveShellArgv } from '../adapter/pi-operations.mjs'
import { piSessionServices } from '../adapter/session-adapter.mjs'
import { resolveWindowsPowerShell } from '../platform/native/windows.mjs'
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

function makePiSessionHarness(t, { config = {}, sseHandler, activeTools = ['read', 'write', 'edit', 'bash'] } = {}) {
  const ws = createTempWorkspace('pi-astra-r3-')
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

// ---------------------------------------------------------------------------
// [P2 #15] Guidance received during an active run (when Core persists the
// guidance and returns false because the controller is already running) must
// still record an alias and stay excluded from originalUserTask.
// ---------------------------------------------------------------------------
test('#15: guidance received during an active run is aliased and excluded from originalUserTask live and after reopen', async t => {
  const inFlight = Promise.withResolvers()
  const releaseRun = Promise.withResolvers()
  let requestCount = 0

  const x = await makePiSessionHarness(t, {
    config: { supervision: false },
    sseHandler: () => {
      requestCount++
      if (requestCount === 1) {
        return {
          raw: true,
          async write(res) {
            res.writeHead(200, { 'content-type': 'text/event-stream' })
            res.write(': active-run\n\n')
            inFlight.resolve()
            await releaseRun.promise
            res.write('data: ' + JSON.stringify({
              id: 'r1',
              choices: [{ index: 0, delta: { role: 'assistant', content: 'step finished' }, finish_reason: null }],
            }) + '\n\n')
            res.write('data: ' + JSON.stringify({
              id: 'r1',
              choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
            }) + '\n\n')
            res.write('data: [DONE]\n\n')
            res.end()
          },
        }
      }
      return { text: 'follow-up response' }
    },
  })

  // Seed an original user message BEFORE adoption, then submit a simple plan
  // and start it so the controller enters an active in-flight run.
  x.append({ type: 'message', message: { role: 'user', content: 'ORIGINAL-TASK-MESSAGE' } })
  const proposal = {
    taskGraph: {
      title: 'Active run guidance test',
      nodes: [
        { key: 'root', kind: 'container', label: 'Root' },
        { key: 'step1', kind: 'leaf', label: 'Step 1', parent: 'root' },
        { key: 'step2', kind: 'leaf', label: 'Step 2', parent: 'root' },
      ],
      edges: [{ from: 'step1', to: 'step2', kind: 'prerequisite' }],
    },
    contextGraph: {
      nodes: [],
      bindings: [
        { task: 'step1', instruction: 'Run step 1.', contexts: [], inheritReports: [], tools: ['read'] },
        { task: 'step2', instruction: 'Run step 2.', contexts: [], inheritReports: [], tools: ['read'] },
      ],
    },
  }
  await x.control('dynamic_context_submit', { proposal })

  const activeStart = x.command('start')
  await inFlight.promise

  // Deliver interactive inputs WITHOUT entryId/id while the controller is actively running!
  // Core persists each new guidance record with receivedWhileRunning=true and returns false.
  x.emit('input', { source: 'interactive', text: 'ACTIVE-RUN-GUIDANCE-ONE' })
  // Repeat exact same input event (no timestamp) -> Core deduplicates it, no extra alias written.
  x.emit('input', { source: 'interactive', text: 'ACTIVE-RUN-GUIDANCE-ONE' })
  // Also send mid-run guidance with identical text to the original user message!
  x.emit('input', { source: 'interactive', text: 'ORIGINAL-TASK-MESSAGE', timestamp: 424242 })

  // Pi appends the user transcript entries after emitting input.
  x.append({ type: 'message', message: { role: 'user', content: 'ACTIVE-RUN-GUIDANCE-ONE' } })
  x.append({ type: 'message', message: { role: 'user', content: 'ORIGINAL-TASK-MESSAGE' } })

  // Pause before finishing step1 so step2 stays open while we inspect guidance state.
  await x.command('pause')
  releaseRun.resolve()
  await activeStart

  const assertActiveRunGuidanceClean = async label => {
    const engineConfig = {
      projectRoot: x.ws.projectRoot,
      storageRoot: x.ws.storageRoot,
      directory: x.dir,
      storageFormat: 'files',
      provider: 'local',
      model: 'model',
      supervision: false,
      direct: { durable: true, runtime: { modules: ['filesystem', 'shell', 'state'] } },
    }
    const host = createPiHost(engineConfig, piSessionServices({}, {}, () => x.ctx))
    const engine = new UnitFlowEngine({ host, config: engineConfig })
    engine.controller = 'controller'
    const orchestrator = new UnitFlowOrchestrator(engine)
    try {
      const guidanceRows = orchestrator.guidance.records('controller', engine)
      assert.equal(guidanceRows.length, 2, `${label}: expected 2 deduplicated guidance rows`)
      assert.ok(
        guidanceRows.every(row => row.receivedWhileRunning === true),
        `${label}: both guidance rows must have been persisted while controller was actively running`,
      )
      const payload = orchestrator.guidance.input('controller', engine, guidanceRows[0])
      const originalTexts = payload.originalUserTask.map(m => m.content.map(p => p.text).join('\n'))
      assert.deepEqual(
        originalTexts,
        ['ORIGINAL-TASK-MESSAGE'],
        `${label}: active-run guidance must NEVER leak into originalUserTask`,
      )
      assert.equal(payload.originalUserGuidance.content[0].text, 'ACTIVE-RUN-GUIDANCE-ONE')
    } finally {
      await engine.close()
    }
  }

  await assertActiveRunGuidanceClean('live')
  await x.emit('session_shutdown')
  await x.setup({ config: { supervision: false } })
  await x.emit('session_start')
  await assertActiveRunGuidanceClean('reopened')
})

// ---------------------------------------------------------------------------
// [P2 #16] grep preserves leading context, match, and trailing context for a
// legal POSIX filename containing a newline under NUL-framed rg -0 output.
// ---------------------------------------------------------------------------
test('#16: grep preserves trailing context for POSIX filenames containing newlines and split NUL-framed chunks', async t => {
  const ws = createTempWorkspace('pi-astra-r3-16-')
  t.after(ws.cleanup)

  if (process.platform !== 'win32') {
    const nlDir = path.join(ws.projectRoot, 'nldir')
    fs.mkdirSync(nlDir)
    fs.writeFileSync(
      path.join(nlDir, 'a\nb.txt'),
      'before-ctx\nNEEDLE_NL_1\nafter-ctx\nspacer-1\nspacer-2\nNEEDLE_NL_2\nafter-ctx-2\n',
    )
    fs.writeFileSync(
      path.join(nlDir, 'c\nd.txt'),
      'other-pre\nNEEDLE_NL_3\nother-post\n',
    )

    // Filename embedding a `--` line between newlines must NOT be mistaken for a group separator!
    const dashDir = path.join(ws.projectRoot, 'dashdir')
    fs.mkdirSync(dashDir)
    fs.writeFileSync(
      path.join(dashDir, 'sub\n--\nx.txt'),
      'dash-pre\nDASH_NEEDLE_1\ndash-post\nfiller-1\nfiller-2\nDASH_NEEDLE_2\ndash-post-2\n',
    )

    // Match at EOF of a newline-named file followed by another newline-named file must NOT leak `--` or file 2.
    const eofDir = path.join(ws.projectRoot, 'eofdir')
    fs.mkdirSync(eofDir)
    fs.writeFileSync(path.join(eofDir, '01\nfirst.txt'), 'eof-pre\nEOF_NL_TOKEN\n')
    fs.writeFileSync(path.join(eofDir, '02\nsecond.txt'), 'sec-pre\nEOF_NL_TOKEN\nsec-post\n')

    const host = createPiHost({ ...ws, storageFormat: 'files' })
    t.after(() => host.storage.close())
    const scope = await host.tools.createExecutionScope({ allowedTools: ['grep'] })
    t.after(() => scope.dispose())

    // 1) Exact audit repro: limit: 1, context: 1 on a directory containing a\nb.txt
    //    (target NEEDLE_NL_[12] so parallel rg directory traversal does not race with c\nd.txt).
    const single = await scope.executeTool({
      name: 'grep',
      args: { path: 'nldir', pattern: 'NEEDLE_NL_[12]', context: 1, limit: 1 },
    })
    assert.equal(single.isError, false, single.content)
    assert.equal(single.value.exitCode, 0)
    assert.match(single.content, /a\nb\.txt-1-before-ctx/, 'leading context missing: ' + single.content)
    assert.match(single.content, /a\nb\.txt:2:NEEDLE_NL_1/, 'match line missing: ' + single.content)
    assert.match(single.content, /a\nb\.txt-3-after-ctx/, 'trailing context dropped: ' + single.content)
    assert.doesNotMatch(single.content, /NEEDLE_NL_2/)
    assert.doesNotMatch(single.content, /NEEDLE_NL_3/)

    // 2) Filename containing `\n--\n` still preserves leading, match, and trailing context.
    const dash = await scope.executeTool({
      name: 'grep',
      args: { path: 'dashdir', pattern: 'DASH_NEEDLE', context: 1, limit: 1 },
    })
    assert.equal(dash.isError, false, dash.content)
    assert.match(dash.content, /sub\n--\nx\.txt-1-dash-pre/)
    assert.match(dash.content, /sub\n--\nx\.txt:2:DASH_NEEDLE_1/)
    assert.match(dash.content, /sub\n--\nx\.txt-3-dash-post/)
    assert.doesNotMatch(dash.content, /DASH_NEEDLE_2/)

    // 3) EOF match on a newline-named file followed by another file never emits `--` or 2nd file.
    const eof = await scope.executeTool({
      name: 'grep',
      args: { path: 'eofdir', pattern: 'EOF_NL_TOKEN', context: 2, limit: 1 },
    })
    assert.equal(eof.isError, false, eof.content)
    assert.equal(eof.content.split('\n').filter(l => l === '--').length, 0, 'dangling separator: ' + eof.content)
    assert.equal((eof.content.match(/EOF_NL_TOKEN/g) ?? []).length, 1, eof.content)

    // 4) limit: 2 across both newline-named files preserves trailing context on both files.
    const both = await scope.executeTool({
      name: 'grep',
      args: { path: 'nldir', pattern: 'NEEDLE_NL_(?:1|3)', context: 1, limit: 2 },
    })
    assert.equal(both.isError, false, both.content)
    assert.match(both.content, /a\nb\.txt-3-after-ctx/)
    assert.match(both.content, /c\nd\.txt-3-other-post/)
  }

  // 5) Chunk-split replay of NUL-framed rg -0 output (splitting inside filenames,
  //    across `\0`, and across `--\n`) through tools-adapter's real stream parser.
  const streamDir = path.join(ws.projectRoot, 'streamdir')
  fs.mkdirSync(streamDir)
  const replayChunks = [
    '/ws/dir/a\n',
    'b.txt',
    '\x001-lead',
    'ing\n/ws/dir/a\n',
    'b.txt\x002:HIT_CHUNK_1\n',
    '/ws/dir/a\n',
    'b.txt\x003-trail',
    'ing\n-',
    '-\n/ws/dir/c\nd.txt\x001-next-pre\n/ws/dir/c\nd.txt\x002:HIT_CHUNK_2\n/ws/dir/c\nd.txt\x003-next-post\n',
  ]
  const chunkEmitter = `
    const chunks = ${JSON.stringify(replayChunks)};
    let i = 0;
    const tick = () => {
      if (i >= chunks.length) return;
      process.stdout.write(chunks[i++]);
      setTimeout(tick, 2);
    };
    tick();
  `
  const toolsUrl = pathToFileURL(path.join(root, 'adapter', 'tools-adapter.mjs')).href
  const workspaceUrl = pathToFileURL(path.join(root, 'adapter', 'workspace.mjs')).href
  const sandboxPath = path.join(root, 'platform', 'sandbox.mjs')
  const replayScript = `
    import { registerHooks } from 'node:module'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { fileURLToPath } from 'node:url'
    const sandboxPath = ${JSON.stringify(sandboxPath)}
    const emitter = ${JSON.stringify(chunkEmitter)}
    const mockUrl = 'data:text/javascript,' + encodeURIComponent(\`
      export async function resolveSandbox() {
        return {
          tier: 'mock-stream',
          wrap: () => [process.execPath, '-e', \${JSON.stringify(emitter)}],
          close() {},
        }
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
    const config = ${JSON.stringify({ projectRoot: ws.projectRoot, storageRoot: ws.storageRoot, directory: ws.directory })}
    const workspace = createWorkspace(config)
    const tools = createTools(config, workspace, { sessionId: 's16', authority: () => ({ sessionId: 's16', planMode: false }) })
    const scope = await tools.createExecutionScope({ allowedTools: ['grep'] })
    try {
      const r1 = await scope.executeTool({ name: 'grep', args: { path: 'streamdir', pattern: 'HIT_CHUNK', context: 1, limit: 1 } })
      assert.equal(r1.isError, false, r1.content)
      assert.equal(r1.content, '/ws/dir/a\\nb.txt-1-leading\\n/ws/dir/a\\nb.txt:2:HIT_CHUNK_1\\n/ws/dir/a\\nb.txt-3-trailing')
      const r2 = await scope.executeTool({ name: 'grep', args: { path: 'streamdir', pattern: 'HIT_CHUNK', context: 1, limit: 2 } })
      assert.equal(r2.isError, false, r2.content)
      assert.equal(
        r2.content,
        '/ws/dir/a\\nb.txt-1-leading\\n/ws/dir/a\\nb.txt:2:HIT_CHUNK_1\\n/ws/dir/a\\nb.txt-3-trailing\\n--\\n/ws/dir/c\\nd.txt-1-next-pre\\n/ws/dir/c\\nd.txt:2:HIT_CHUNK_2\\n/ws/dir/c\\nd.txt-3-next-post',
      )
    } finally {
      scope.dispose()
    }
  `
  const replay = spawnSync(process.execPath, ['--input-type=module', '-e', replayScript], { encoding: 'utf8' })
  assert.equal(replay.status, 0, replay.stderr || replay.stdout)
})

// ---------------------------------------------------------------------------
// [P2 #17 - Host side] Worker shell resolution in adapter/pi-operations.mjs
// must select the exact same PowerShell executable as resolveWindowsPowerShell
// in platform/native/windows.mjs (including C:\Tools\powershell.exe on PATH).
// ---------------------------------------------------------------------------
test('#17: resolveShellArgv delegates Windows shell selection to resolveWindowsPowerShell consistently with probe', () => {
  const cases = [
    {
      label: 'only C:\\Tools\\powershell.exe on PATH (exact audit counterexample)',
      env: { PATH: 'C:\\Tools', SystemRoot: 'C:\\Windows' },
      exists: file => file === 'C:\\Tools\\powershell.exe',
      expected: 'C:\\Tools\\powershell.exe',
    },
    {
      label: 'lowercase env.path and quoted PATH entry with powershell.exe',
      env: { path: '"C:\\Custom Shell";relative\\ignored', WINDIR: 'D:\\Win' },
      exists: file => file === 'C:\\Custom Shell\\powershell.exe',
      expected: 'C:\\Custom Shell\\powershell.exe',
    },
    {
      label: 'pwsh.exe on PATH takes precedence over inbox and PATH powershell.exe',
      env: { PATH: 'C:\\Tools;C:\\Program Files\\PowerShell\\7', SystemRoot: 'C:\\Windows' },
      exists: file => [
        'C:\\Tools\\powershell.exe',
        'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
        'C:\\Program Files\\PowerShell\\7\\pwsh.exe',
      ].includes(file),
      expected: 'C:\\Program Files\\PowerShell\\7\\pwsh.exe',
    },
    {
      label: 'inbox powershell.exe takes precedence over PATH powershell.exe when pwsh.exe is absent',
      env: { PATH: 'C:\\Tools', SystemRoot: 'C:\\Windows' },
      exists: file => [
        'C:\\Tools\\powershell.exe',
        'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
      ].includes(file),
      expected: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    },
    {
      label: 'fallback to inbox path when no executable is present',
      env: { PATH: 'C:\\Tools', SystemRoot: 'D:\\Win' },
      exists: () => false,
      expected: 'D:\\Win\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    },
  ]

  for (const { label, env, exists, expected } of cases) {
    const probeExe = resolveWindowsPowerShell(env, { exists })
    const workerArgv = resolveShellArgv('Write-Output hi', { platform: 'win32', env, exists })
    assert.equal(probeExe, expected, `${label}: probe resolver`)
    assert.deepEqual(
      workerArgv,
      [probeExe, '-NoProfile', '-NonInteractive', '-Command', 'Write-Output hi'],
      `${label}: worker resolver must match probe resolver`,
    )
  }

  assert.deepEqual(
    resolveShellArgv('echo hi', { platform: 'linux', env: {} }),
    ['/bin/bash', '--noprofile', '--norc', '-c', 'echo hi'],
  )
})

// ---------------------------------------------------------------------------
// [P2 #20] Failed createPiHost() must NOT leak a SQLite store reference count
// (both on invalid LLM config and on failures after storage acquisition).
// ---------------------------------------------------------------------------
test('#20: failed createPiHost() leaves SQLite store refcount unchanged and emits zero unhandledRejection', async t => {
  const unhandled = []
  const onUnhandled = reason => unhandled.push(reason)
  process.on('unhandledRejection', onUnhandled)
  t.after(() => process.off('unhandledRejection', onUnhandled))

  // 1) Exact audit repro: already-open SQLite store + two failed createPiHost() calls
  //    with invalid tokenCountEndpoint -> registered user count must stay 1 (never 2 -> 3).
  const ws = createTempWorkspace('pi-astra-r3-20-open-')
  const primary = createPiHost({ ...ws, storageFormat: 'sqlite' })
  t.after(async () => { await primary.storage.close(); ws.cleanup() })
  assert.equal(primary.storage._storage.users, 1)

  for (const badEndpoint of ['http://remote.example/v1/count', 'https://example.com/v1/count?bad=1']) {
    assert.throws(
      () => createPiHost({ ...ws, storageFormat: 'sqlite', direct: { tokenCountEndpoint: badEndpoint } }),
      /INVALID_TOKEN_COUNT_ENDPOINT/,
    )
    assert.equal(
      primary.storage._storage.users,
      1,
      `failed createPiHost(${badEndpoint}) leaked a SQLite store reference`,
    )
  }

  // 2) Failure AFTER createPiStorageAdapter has already incremented users (bindHost rejects invalid port):
  //    refcount must STILL decrement synchronously back to 1!
  assert.throws(
    () => createPiHost({ ...ws, storageFormat: 'sqlite' }, { authority: null }),
  )
  assert.equal(
    primary.storage._storage.users,
    1,
    'post-storage constructor failure must synchronously decrement SQLite store refcount',
  )

  // 3) Fresh directory with invalid tokenCountEndpoint must not leave a stray DB or open handle.
  const freshWs = createTempWorkspace('pi-astra-r3-20-fresh-')
  t.after(freshWs.cleanup)
  assert.throws(
    () => createPiHost({ ...freshWs, storageFormat: 'sqlite', direct: { tokenCountEndpoint: 'http://remote.example/count' } }),
    /INVALID_TOKEN_COUNT_ENDPOINT/,
  )
  assert.equal(fs.existsSync(path.join(freshWs.directory, 'workflow.sqlite')), false)
  const filesHost = createPiHost({ ...freshWs, storageFormat: 'files' })
  await filesHost.storage.close()

  // 4) Fresh directory failing AFTER createPiStorageAdapter (users 1 -> 0) must close and deregister synchronously.
  const freshPostWs = createTempWorkspace('pi-astra-r3-20-post-')
  t.after(freshPostWs.cleanup)
  assert.throws(
    () => createPiHost({ ...freshPostWs, storageFormat: 'sqlite' }, { authority: null }),
  )
  const reopened = createPiHost({ ...freshPostWs, storageFormat: 'sqlite' })
  try {
    assert.equal(reopened.storage._storage.users, 1, 'fresh post-storage failure must deregister store handle')
  } finally {
    await reopened.storage.close()
  }

  await new Promise(resolve => setTimeout(resolve, 25))
  assert.deepEqual(unhandled, [], 'failed createPiHost() must emit zero unhandledRejection')
})

// ---------------------------------------------------------------------------
// [P2 #21] Interrupted publishPackArtifacts rolls back tarballs and manifests
// atomically, and partial packs recompute actual on-disk archive SHA-256s.
// ---------------------------------------------------------------------------
test('#21: interrupted pack rolls back archives and manifests atomically, and partial pack recomputes stale digests', t => {
  const sha = bytes => createHash('sha256').update(bytes).digest('hex')
  const packUrl = pathToFileURL(packCli).href

  // 1) Injected EIO on SHA256SUMS.json rename rolls back overwritten tarball + PI-COMPATIBILITY.json
  //    AND releases .pack-manifest.lock cleanly (tested in an isolated child process).
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r3-pack-rollback-'))
  const tempV1 = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r3-v1-'))
  const tempV2 = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r3-v2-'))
  const tempNew = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r3-new-'))
  t.after(() => {
    fs.rmSync(out, { recursive: true, force: true })
    fs.rmSync(tempV1, { recursive: true, force: true })
    fs.rmSync(tempV2, { recursive: true, force: true })
    fs.rmSync(tempNew, { recursive: true, force: true })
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
  const v1Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'archive-slot-0-version-1' })
  const v2Bytes = makeSyntheticTgz({ slot: 0, packageVersion: '1.0.0.line.0', marker: 'archive-slot-0-version-2-interrupted' })
  const new1Bytes = makeSyntheticTgz({ slot: 1, packageVersion: '1.0.0.line.1', marker: 'archive-slot-1-brand-new' })
  const v1Sum = sha(v1Bytes)
  const v2Sum = sha(v2Bytes)
  const new1Sum = sha(new1Bytes)
  const receipt0v1 = fullReceiptForSlot(0, '1.0.0.line.0', { marker: 'v1' })
  const receipt0v2 = fullReceiptForSlot(0, '1.0.0.line.0', { marker: 'v2' })
  const receipt1 = fullReceiptForSlot(1, '1.0.0.line.1', { marker: 'new' })

  fs.writeFileSync(path.join(tempV1, tar0), v1Bytes)
  fs.writeFileSync(path.join(tempV2, tar0), v2Bytes)
  fs.writeFileSync(path.join(tempNew, tar1), new1Bytes)

  publishPackArtifacts(out, tempV1, { [tar0]: v1Sum }, [receipt0v1])
  assert.deepEqual(fs.readFileSync(path.join(out, tar0)), v1Bytes)
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8')), { [tar0]: v1Sum })

  const faultProbe = `
    import fs from 'node:fs'
    import path from 'node:path'
    import assert from 'node:assert/strict'
    import { publishPackArtifacts } from ${JSON.stringify(packUrl)}

    const origRename = fs.renameSync
    let failTarget = 'SHA256SUMS.json'
    fs.renameSync = (from, to) => {
      if (path.basename(to) === failTarget) {
        throw Object.assign(new Error('INJECTED_RENAME_EIO:' + failTarget), { code: 'EIO' })
      }
      return origRename(from, to)
    }

    // A) Persistent EIO on SHA256SUMS.json while updating existing slot 0 -> tar0 + compat roll back to v1!
    assert.throws(
      () => publishPackArtifacts(${JSON.stringify(out)}, ${JSON.stringify(tempV2)}, ${JSON.stringify({ [tar0]: v2Sum })}, ${JSON.stringify([receipt0v2])}),
      { code: 'EIO' },
    )
    assert.deepEqual(fs.readFileSync(path.join(${JSON.stringify(out)}, ${JSON.stringify(tar0)})), Buffer.from(${JSON.stringify(v1Bytes.toString('base64'))}, 'base64'))
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(${JSON.stringify(out)}, 'PI-COMPATIBILITY.json'), 'utf8')), ${JSON.stringify([receipt0v1])})
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(${JSON.stringify(out)}, 'SHA256SUMS.json'), 'utf8')), ${JSON.stringify({ [tar0]: v1Sum })})
    assert.equal(fs.existsSync(path.join(${JSON.stringify(out)}, '.pack-manifest.lock.owner')), false)

    // B) Persistent EIO on SHA256SUMS.json while adding brand-new slot 1 -> tar1 removed + compat stays [v1]!
    assert.throws(
      () => publishPackArtifacts(${JSON.stringify(out)}, ${JSON.stringify(tempNew)}, ${JSON.stringify({ [tar1]: new1Sum })}, ${JSON.stringify([receipt1])}),
      { code: 'EIO' },
    )
    assert.equal(fs.existsSync(path.join(${JSON.stringify(out)}, ${JSON.stringify(tar1)})), false, 'brand-new tarball must be removed on rollback')
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(${JSON.stringify(out)}, 'PI-COMPATIBILITY.json'), 'utf8')), ${JSON.stringify([receipt0v1])})
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(${JSON.stringify(out)}, 'SHA256SUMS.json'), 'utf8')), ${JSON.stringify({ [tar0]: v1Sum })})

    // C) Multi-tarball failure on 2nd tarball rename rolls back 1st overwritten tarball cleanly!
    fs.writeFileSync(path.join(${JSON.stringify(tempV2)}, ${JSON.stringify(tar1)}), Buffer.from(${JSON.stringify(new1Bytes.toString('base64'))}, 'base64'))
    failTarget = ${JSON.stringify(tar1)}
    assert.throws(
      () => publishPackArtifacts(${JSON.stringify(out)}, ${JSON.stringify(tempV2)}, ${JSON.stringify({ [tar0]: v2Sum, [tar1]: new1Sum })}, ${JSON.stringify([receipt0v2, receipt1])}),
      { code: 'EIO' },
    )
    assert.deepEqual(fs.readFileSync(path.join(${JSON.stringify(out)}, ${JSON.stringify(tar0)})), Buffer.from(${JSON.stringify(v1Bytes.toString('base64'))}, 'base64'))
    assert.equal(fs.existsSync(path.join(${JSON.stringify(out)}, ${JSON.stringify(tar1)})), false)
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(${JSON.stringify(out)}, 'PI-COMPATIBILITY.json'), 'utf8')), ${JSON.stringify([receipt0v1])})
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(${JSON.stringify(out)}, 'SHA256SUMS.json'), 'utf8')), ${JSON.stringify({ [tar0]: v1Sum })})
  `
  const probe = spawnSync(process.execPath, ['--input-type=module', '-e', faultProbe], { encoding: 'utf8' })
  assert.equal(probe.status, 0, probe.stderr || probe.stdout)

  // 2) OC R7 P1 #5: Partial pack verifies untouched archives against pre-existing SHA256SUMS.json
  //    and fails closed with PACK_INTEGRITY_MISMATCH on stale/mismatched digests instead of blessing them.
  const staleDigest = '0'.repeat(64)
  assert.notEqual(staleDigest, v1Sum)
  fs.writeFileSync(path.join(out, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: staleDigest }, null, 2) + '\n')

  assert.throws(
    () => publishPackArtifacts(out, tempNew, { [tar1]: new1Sum }, [receipt1]),
    { code: 'PACK_INTEGRITY_MISMATCH' },
  )
  assert.equal(fs.existsSync(path.join(out, tar1)), false)

  // Restore valid slot 0 SHA256SUMS.json -> partial pack for slot 1 succeeds and preserves verified slot 0.
  fs.writeFileSync(path.join(out, 'SHA256SUMS.json'), JSON.stringify({ [tar0]: v1Sum }, null, 2) + '\n')
  const merged = publishPackArtifacts(out, tempNew, { [tar1]: new1Sum }, [receipt1])
  assert.equal(merged.sums[tar0], v1Sum)
  assert.equal(merged.sums[tar1], new1Sum)
  const diskSums = JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json'), 'utf8'))
  assert.deepEqual(diskSums, { [tar0]: v1Sum, [tar1]: new1Sum })

  // 3) End-to-end CLI verification: partial --slots 1 pack fails closed with PACK_INTEGRITY_MISMATCH
  //    when slot 0's SHA256SUMS.json entry is stale/corrupted, and succeeds once slot 0 is intact!
  const cliOut = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-r3-pack-cli-'))
  t.after(() => __ufWinSafeRm(cliOut))
  execFileSync(process.execPath, [packCli, '--slots', '0', '--out', cliOut])
  const slot0Compat = JSON.parse(fs.readFileSync(path.join(cliOut, 'PI-COMPATIBILITY.json'), 'utf8'))
  const slot0Tar = 'pi-unitflow-' + slot0Compat[0].packageVersion + '.tgz'
  const realSlot0Hash = sha(fs.readFileSync(path.join(cliOut, slot0Tar)))
  fs.writeFileSync(path.join(cliOut, 'SHA256SUMS.json'), JSON.stringify({ [slot0Tar]: staleDigest }, null, 2) + '\n')

  const cliFail = spawnSync(process.execPath, [packCli, '--slots', '1', '--out', cliOut], { encoding: 'utf8' })
  assert.notEqual(cliFail.status, 0, 'CLI partial --slots pack must fail closed on stale/mismatched retained digest')
  assert.match(cliFail.stderr, /PACK_INTEGRITY_MISMATCH/)

  fs.writeFileSync(path.join(cliOut, 'SHA256SUMS.json'), JSON.stringify({ [slot0Tar]: realSlot0Hash }, null, 2) + '\n')
  execFileSync(process.execPath, [packCli, '--slots', '1', '--out', cliOut])
  const cliSums = JSON.parse(fs.readFileSync(path.join(cliOut, 'SHA256SUMS.json'), 'utf8'))
  assert.equal(cliSums[slot0Tar], realSlot0Hash)
  const cliCompat = JSON.parse(fs.readFileSync(path.join(cliOut, 'PI-COMPATIBILITY.json'), 'utf8'))
  assert.deepEqual(cliCompat.map(row => row.slot), [0, 1])
  for (const row of cliCompat) {
    const tar = 'pi-unitflow-' + row.packageVersion + '.tgz'
    assert.equal(cliSums[tar], sha(fs.readFileSync(path.join(cliOut, tar))), tar)
  }
})
