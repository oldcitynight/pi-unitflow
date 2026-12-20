// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { DatabaseSync } from 'node:sqlite'
import { UnitFlowEngine, digest } from 'unitflow-core'
import { GUIDANCE_RECORD } from 'unitflow-core/engine/runtime/guidance-state.mjs'
import { install } from '../adapter/extension.mjs'
import { createPiHost } from '../adapter/pi-host.mjs'
import { piOperations } from '../adapter/pi-operations.mjs'
import { readCompletion } from '../adapter/sse.mjs'
import manifest from '../package.json' with { type: 'json' }
import { createTempWorkspace, startMockSseServer } from './fixtures.mjs'

const native = ['read', 'write', 'edit', 'bash']
const catalog = [...native, 'grep', 'find', 'ls']
const sid = 'controller'

function inspectionPlan(tool = 'read') {
  return { taskGraph: { title: 'Inspect', nodes: [{ key: 'root', kind: 'container', label: 'Project' },
    { key: 'inspect', kind: 'leaf', label: 'Inspect file', parent: 'root' }], edges: [] },
    contextGraph: { nodes: [], bindings: [{ task: 'inspect', instruction: 'Inspect the public file.', contexts: [], inheritReports: [], tools: [tool] }] } }
}

async function piSession(t, config = {}) {
  const ws = createTempWorkspace()
  const server = await startMockSseServer(() => ({ text: 'Waiting for a plan.' }))
  const hooks = new Map(), controls = new Map(), commands = new Map(), entries = []
  let leaf = null
  function append(entry) {
    const row = { id: String(entries.length + 1), parentId: leaf, ...entry }
    entries.push(row)
    leaf = row.id
    return leaf
  }
  const manager = {
    getSessionId: () => sid,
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
  const ctx = { cwd: ws.projectRoot, sessionManager: manager, hasUI: true,
    ui: { select: (_question, labels) => labels[0] },
    model: { provider: 'local', id: 'model', api: 'openai-completions', baseUrl: server.endpoint.replace('/chat/completions', '') },
    modelRegistry: { getApiKeyAndHeaders: () => ({ ok: true }) } }
  const pi = { on: (name, fn) => hooks.set(name, fn), registerTool: def => controls.set(def.name, def),
    registerCommand: (name, def) => commands.set(name, def), getActiveTools: () => native,
    appendEntry: (customType, data) => append({ type: 'custom', customType, data }), sendMessage() {} }
  const setup = () => install(pi, { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
    { config: { storageRoot: ws.storageRoot, storageFormat: 'files', ...config } })
  await setup()
  const emit = (name, event = {}) => hooks.get(name)(event, ctx)
  t.after(async () => { await emit('session_shutdown'); await server.close(); ws.cleanup() })
  const dir = path.join(ws.storageRoot, digest(ws.projectRoot), digest(sid))
  return { ws, ctx, emit, server, entries, append, setup, dir, leaf: () => leaf, select: id => { leaf = id },
    control: async (name, args) => (await controls.get(name).execute('call', args, undefined, undefined, ctx)).details,
    command: arg => commands.get('task-graph').handler(arg, ctx),
    free() {
      assert.equal(emit('tool_call', { toolName: 'read' }), undefined)
      assert.equal(emit('user_bash'), undefined)
    },
    unpinned() {
      this.free()
      assert.equal(fs.existsSync(path.join(dir, 'pi-model-route.json')), false)
      assert.equal(fs.existsSync(path.join(dir, 'pi-managed.json')), false)
    },
  }
}

for (const api of ['anthropic-messages', 'google-generative-ai', 'openai-responses']) {
  test(api + ' rejects before persistence and a compatible selection can start', async t => {
    const x = await piSession(t)
    x.ctx.model.api = api
    await assert.rejects(x.command('first task'), /DIRECT_CHAT_COMPLETIONS_ROUTE_REQUIRED/)
    x.unpinned()
    assert.equal(x.entries.length, 0)
    assert.equal(x.server.requests.length, 0)
    x.ctx.model = { ...x.ctx.model, id: 'replacement', api: 'openai-completions' }
    await x.command('replacement task')
    assert.equal(x.server.requests[0].body.model, 'replacement')
    assert.match(JSON.stringify(x.server.requests[0].body.messages), /replacement task/)
    assert.equal(JSON.parse(fs.readFileSync(path.join(x.dir, 'pi-model-route.json'))).model, 'replacement')
    assert.equal(x.emit('tool_call', { toolName: 'bash' }).block, true)
    const names = x.server.requests[0].body.tools.map(tool => tool.function.name)
    assert.ok(names.includes('read') && names.includes('bash'))
    assert.deepEqual(names.filter(n => ['grep', 'find', 'ls', 'edit', 'write'].includes(n)), [])
  })
}

test('status, unadopted pause, Esc and RPC setup leave native Pi available across reopen', async t => {
  const x = await piSession(t)
  await x.command('status')
  x.unpinned()
  await x.command('pause')
  x.unpinned()
  x.ctx.ui.select = () => undefined
  await x.command('abandoned task')
  x.unpinned()
  x.ctx.hasUI = false
  await x.command('RPC task')
  x.unpinned()
  await x.emit('session_shutdown')
  await x.emit('session_start')
  x.unpinned()
  assert.equal(x.server.requests.length, 0)
})

test('a busy slash task leaves both command history and transcript intact and blocks tree navigation', async t => {
  const x = await piSession(t)
  const prompted = Promise.withResolvers(), answer = Promise.withResolvers()
  x.ctx.ui.select = () => { prompted.resolve(); return answer.promise }
  const first = x.command('task in progress')
  await prompted.promise
  try {
    const db = new DatabaseSync(path.join(x.dir, 'pi-session.sqlite'), { readOnly: true })
    try {
      const count = () => db.prepare('SELECT COUNT(*) AS n FROM records').get().n
      const rows = count(), entries = x.entries.length
      assert.deepEqual(x.emit('session_before_tree'), { cancel: true })
      await assert.rejects(x.command('unwanted task'), /PI_WORKFLOW_BUSY/)
      assert.equal(x.entries.length, entries)
      assert.equal(count(), rows)
      x.unpinned()
    } finally { db.close() }
  } finally { answer.resolve(); await first }
})

test('tree rewind and sibling branches recover only their own lifecycle and graph storage', async t => {
  const x = await piSession(t)
  const ancestor = x.append({ type: 'message', message: { role: 'user', content: 'original' } })
  await x.command('branch A task')
  await x.command('pause')
  const a = x.leaf()
  assert.equal(x.emit('session_before_tree'), undefined)
  x.select(ancestor)
  await x.emit('session_tree')
  x.free()
  const status = () => x.control('dynamic_context_workflow', { action: 'status' })
  assert.equal((await status()).phase, 'NOT_ADOPTED')
  x.append({ type: 'message', message: { role: 'user', content: 'branch B' } })
  await x.command('branch B task')
  const b = x.leaf()
  assert.doesNotMatch(JSON.stringify(x.server.requests.at(-1).body.messages), /branch A task/)
  const bStatus = await status()
  assert.notEqual(bStatus.phase, 'NOT_ADOPTED')
  x.select(a)
  await x.emit('session_tree')
  assert.equal((await status()).phase, 'PAUSED')
  assert.equal(x.emit('user_bash').result.exitCode, 126)
  await x.emit('session_shutdown')
  x.select(b)
  await x.setup()
  await x.emit('session_start')
  assert.equal((await status()).taskContractChecksum, bStatus.taskContractChecksum)
  assert.equal(x.emit('user_bash').result.exitCode, 126)
})

test('concurrent shutdown shares one engine close and UI cleanup', async t => {
  const x = await piSession(t)
  await x.command('status')
  let cleared = 0
  x.ctx.ui.setStatus = (_name, value) => { if (value === undefined) cleared++ }
  const first = x.emit('session_shutdown'), second = x.emit('session_shutdown')
  assert.equal(first, second)
  await Promise.all([first, second])
  assert.equal(cleared, 1)
  await x.command('status')
})

test('repeated input deduplicates guidance while later identical user entries remain distinct', async t => {
  const x = await piSession(t)
  await x.command('guidance task')
  const input = { source: 'interactive', text: 'Inspect the result.' }
  x.emit('input', input)
  x.emit('input', { ...input })
  x.append({ type: 'message', message: { role: 'user', content: input.text } })
  x.emit('input', { ...input })
  x.emit('input', { ...input, entryId: 'pi-user-id' })
  x.emit('input', { ...input, entryId: 'pi-user-id' })
  const db = new DatabaseSync(path.join(x.dir, 'pi-session.sqlite'), { readOnly: true })
  try {
    const rows = db.prepare('SELECT data FROM records WHERE kind=?').all(GUIDANCE_RECORD).map(r => JSON.parse(r.data))
    assert.equal(rows.length, 3)
    assert.equal(new Set(rows.map(r => r.id)).size, 3)
    assert.equal(rows.at(-1).message.id, 'pi-user-id')
  } finally { db.close() }
})

test('Core graph recovery is registered and inspects a new session without adopting it', async t => {
  const x = await piSession(t)
  const plan = await x.control('dynamic_context_recover_graphs', {})
  assert.equal(plan.state, 'NEVER_CREATED')
  assert.equal(plan.canRestore, false)
  x.unpinned()
})

function worker(t, services = {}, config = {}) {
  const ws = createTempWorkspace()
  const host = createPiHost({ ...ws, storageFormat: 'files', ...config }, services)
  t.after(async () => { await host.storage.close(); ws.cleanup() })
  const scope = (spec = {}) => host.tools.createExecutionScope({ allowedTools: catalog, ...spec })
  return { ws, host, scope }
}

test('execution scopes intersect live native tools, preserve Core tools and keep headless defaults', async t => {
  let activeTools = native
  const w = worker(t, { authority: () => ({ activeTools }) })
  const spec = { role: 'preplanning', allowedTools: [...catalog, 'core_read'], coreTools: [{ name: 'core_read' }] }
  const scope = await w.scope(spec)
  assert.deepEqual(scope.toolSchemas.map(tool => tool.name), ['read', 'bash', 'core_read'])
  activeTools = catalog
  assert.deepEqual((await w.scope(spec)).toolSchemas.map(tool => tool.name), ['read', 'bash', 'grep', 'find', 'ls', 'core_read'])
  await assert.rejects(scope.executeTool({ name: 'read', args: { path: '.' } }), { code: 'DIRECT_PERMISSION_CHANGED' })
  const standalone = await worker(t).scope()
  assert.deepEqual(standalone.toolSchemas.map(tool => tool.name), catalog)
})

test('ordinary I/O, SDK and authorization errors return Core-matchable codes, while aborts propagate', async t => {
  const w = worker(t, { sdk: { createEditToolDefinition: () => ({ execute() { throw Error('oldText was not found') } }) },
    authorize(_sid, _name, args) {
      if (args.path === 'forbidden') throw Object.assign(Error('Access denied'), { code: 'EACCES' })
      if (args.path === 'cancel') throw new DOMException('Cancelled', 'AbortError')
    } })
  const scope = await w.scope()
  for (const [name, args, code] of [
    ['read', { path: 'missing' }, 'ENOENT'],
    ['edit', { path: 'file', edits: [{ oldText: 'a', newText: 'b' }] }, 'PI_TOOL_FAILED'],
    ['read', { path: 'forbidden' }, 'EACCES'],
    ['read', { path: '.env' }, 'WORKSPACE_PRIVATE_PATH_DENIED'],
  ]) {
    const result = await scope.executeTool({ name, args })
    assert.equal(result.isError, true)
    assert.equal(result.value.errorCode, code)
    assert.equal(result.error.code, code)
    assert.ok(result.content.length)
  }
  await assert.rejects(scope.executeTool({ name: 'read', args: { path: 'cancel' } }), { name: 'AbortError' })
  const signal = AbortSignal.abort(new Error('user interrupted'))
  await assert.rejects(scope.executeTool({ name: 'read', args: { path: 'missing' } }, { signal }), /user interrupted/)
})

test('durable execution journals a failed read and lets the next model turn correct it', async t => {
  const ws = createTempWorkspace()
  fs.writeFileSync(path.join(ws.projectRoot, 'public.txt'), 'observed evidence')
  const server = await startMockSseServer((_body, _entry, n) => n > 2 ? { text: 'Verified.' } : {
    toolCalls: [{ id: 'read' + n, name: 'read', arguments: { path: n === 1 ? 'missing' : 'public.txt' } }],
  })
  t.after(async () => { await server.close(); ws.cleanup() })
  const config = { projectRoot: ws.projectRoot, directory: ws.directory, storageRoot: ws.storageRoot, storageFormat: 'files', provider: 'local', model: 'model', allowedTools: ['read'],
    timeoutMs: 60000,
    direct: { durable: true, endpoint: server.endpoint, runtime: { modules: ['filesystem'] } } }
  const engine = new UnitFlowEngine({ config, host: createPiHost(config) })
  t.after(() => engine.close())
  engine.submit(inspectionPlan())
  const result = await engine.runNext({ expectedRevision: 1, choice: 0 })
  const receipts = result.trace.events.filter(e => e.type === 'tool/result').map(e => e.data)
  assert.deepEqual(receipts.map(r => [r.callId, r.isError]), [['read1', true], ['read2', false]])
  assert.equal(receipts[0].value.errorCode, 'ENOENT')
  assert.match(server.requests[1].body.messages.at(-1).content, /ENOENT/)
  assert.match(server.requests[2].body.messages.at(-1).content, /observed evidence/)
})

test('a symlink named .env leaves all seven public tools usable and protects its target', { skip: process.platform === 'win32' ? 'Windows AppContainer/ACL sandbox fails closed on workspace symlinks targeting outside workspace' : false }, async t => {
  const w = worker(t, { sdk: { createEditToolDefinition: (_root, { operations }) => ({
    async execute(_id, args) {
      const text = await operations.readFile(args.path)
      await operations.writeFile(args.path, text.toString().replace(args.edits[0].oldText, args.edits[0].newText))
      return { content: [{ type: 'text', text: 'edited' }] }
    },
  }) } })
  const external = path.join(w.ws.storageRoot, 'private-value')
  const link = path.join(w.ws.projectRoot, '.env')
  fs.symlinkSync(external, link)
  const scope = await w.scope()
  const run = (name, args) => scope.executeTool({ name, args })
  for (const existing of [false, true]) {
    if (existing) fs.writeFileSync(external, 'private evidence')
    const operations = [
      ['write', { path: 'public.txt', content: 'public data' }],
      ['edit', { path: 'public.txt', edits: [{ oldText: 'data', newText: 'text' }] }],
      ['read', { path: 'public.txt' }], ['ls', {}], ['find', { pattern: '*.txt' }],
      ['grep', { pattern: 'public text' }], ['bash', { command: 'echo public' }],
    ]
    for (const [name, args] of operations) {
      const result = await run(name, args)
      assert.equal(result.isError, false, name + ': ' + result.content)
      assert.doesNotMatch(result.content, /private evidence/)
    }
    assert.equal((await run('read', { path: '.env' })).value.errorCode, 'WORKSPACE_PRIVATE_PATH_DENIED')
  }
})

test('bash and grep apply nested workspace secrets and configured roots to their subprocess policy', async t => {
  const ws = createTempWorkspace()
  const file = name => path.join(ws.projectRoot, name)
  const hidden = ['.git/config', '.pi/settings', 'sub/.agents/config', '.env.local', 'sub/.env',
    'auth.json', 'credentials.json', 'keys/test.pem', 'secrets/value', 'private/data']
  for (const name of [...hidden, 'public.txt']) {
    fs.mkdirSync(path.dirname(file(name)), { recursive: true })
    fs.writeFileSync(file(name), name === 'public.txt' ? 'needle public' : 'needle private')
  }
  const policies = []
  const host = createPiHost({ ...ws, storageFormat: 'files', direct: { runtime: { privateReadRoots: [file('private')] } } },
    { sandbox: { confine(_argv, policy) { policies.push(policy) } } })
  t.after(async () => { await host.storage.close(); ws.cleanup() })
  const scope = await host.tools.createExecutionScope({ allowedTools: ['bash', 'grep'] })
  for (const name of hidden) {
    assert.throws(() => host.workspace.readTextPage(name), { code: 'WORKSPACE_PRIVATE_PATH_DENIED' })
  }
  for (const [name, args] of [['bash', { command: 'echo public' }], ['grep', { pattern: 'needle' }]]) {
    policies.length = 0
    const result = await scope.executeTool({ name, args })
    assert.equal(policies.length, 1)
    const policy = policies[0]
    for (const target of hidden.map(file)) {
      assert.ok(policy.privateRoots.some(dir => target === dir || target.startsWith(dir + path.sep)) ||
        policy.credentialFiles.includes(target), target)
    }
    if (result.isError) {
      if (name === 'grep' && (process.platform === 'darwin' || process.platform === 'win32') && result.value.errorCode === 'PI_TOOL_FAILED' && result.value.exitCode === 2) {
        assert.match(result.content, /needle public/)
      } else {
        assert.equal(result.value.errorCode, 'DIRECT_SANDBOX_UNAVAILABLE', result.content)
      }
    } else assert.match(result.content, /public/)
    assert.doesNotMatch(result.content, /needle private/)
  }
})

test('live confined bash and grep read public siblings while masking nested secrets', {
  skip: process.platform !== 'linux' || spawnSync('/usr/bin/bwrap', ['--ro-bind', '/', '/', '--', '/bin/true']).status !== 0,
}, async t => {
  const w = worker(t)
  const hidden = ['.git/config', '.env.local', 'sub/.env', 'credentials.json', 'sub/key.pem', 'secrets/key']
  for (const name of [...hidden, 'public.txt']) {
    const file = path.join(w.ws.projectRoot, name)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, name === 'public.txt' ? 'needle public\n' : 'needle private\n')
  }
  const scope = await w.scope()
  for (const [name, args] of [
    ['bash', { command: 'cat public.txt ' + hidden.join(' ') + ' 2>/dev/null || true' }],
    ['grep', { pattern: 'needle', glob: '*' }],
  ]) {
    const result = await scope.executeTool({ name, args })
    assert.equal(result.isError, false, result.content)
    assert.match(result.content, /needle public/)
    assert.doesNotMatch(result.content, /needle private/)
  }
})

test('nonzero bash exits and timeouts return structured failures', async t => {
  const scope = await worker(t).scope()
  const failed = await scope.executeTool({ name: 'bash', args: { command: 'exit 17' } })
  assert.equal(failed.isError, true)
  assert.equal(failed.value.exitCode, 17)
  assert.ok(failed.value.errorCode)
  const command = process.platform === 'win32' ? 'Start-Sleep -Seconds 5' : 'sleep 5'
  const timeout = await scope.executeTool({ name: 'bash', args: { command, timeout: 0.05 } })
  assert.equal(timeout.isError, true)
  assert.equal(timeout.value.errorCode, 'TOOL_TIMEOUT')
})

test('SSE accepts empty and null fragments and streams fallback reasoning consistently', async () => {
  const fragment = call => ({ function_call: null, role: null, tool_calls: [{ index: 0, ...call }] })
  const deltas = [fragment({ id: 'call', type: 'function', function: { name: 'read', arguments: '{' } }),
    fragment({ id: '', type: '', function: { name: null, arguments: '' } }),
    fragment({ id: null, type: null, function: { name: '', arguments: null } }),
    { reasoning_content: '', reasoning: 'fallback' }, fragment({ function: { arguments: '}' } })]
  const frames = [...deltas, {}].map((delta, index) => 'data: ' + JSON.stringify({ choices: [
    { index: 0, delta, finish_reason: index === deltas.length ? 'tool_calls' : null },
  ] }) + '\n\n')
  const response = new Response(frames.join('') + 'data: [DONE]\n\n', { headers: { 'content-type': 'text/event-stream' } })
  const seen = []
  const result = await readCompletion(response, { direct: {}, signal: new AbortController().signal,
    maxResponseBytes: null, onDelta: part => seen.push(part.reasoning) })
  assert.equal(result.message.reasoning_content, 'fallback')
  assert.equal(seen.join(''), 'fallback')
  assert.deepEqual(result.message.tool_calls, [{ id: 'call', type: 'function', function: { name: 'read', arguments: '{}' } }])
})

test('aborting a stalled HTTP error body interrupts the pending read and cancels the stream', async () => {
  let cancelled = false
  const started = Promise.withResolvers(), controller = new AbortController()
  const response = new Response(new ReadableStream({ pull() { started.resolve() }, cancel() { cancelled = true } }), { status: 503 })
  const pending = readCompletion(response, { direct: { streamIdleTimeoutMs: 2000 }, signal: controller.signal })
  await started.promise
  controller.abort(new Error('stop reading'))
  await assert.rejects(pending, /stop reading/)
  assert.equal(cancelled, true)
  assert.equal(response.body.locked, false)
})

test('glob defaults its limit for omitted options and respects an explicit limit', async t => {
  const w = worker(t)
  for (const name of ['a.txt', 'b.txt']) fs.writeFileSync(path.join(w.ws.projectRoot, name), '')
  const ops = piOperations(w.host.workspace, w.ws.projectRoot, undefined, new AbortController().signal)
  assert.deepEqual(await ops.glob('*.txt', '.', {}), ['a.txt', 'b.txt'])
  assert.deepEqual(await ops.glob('*.txt', '.'), ['a.txt', 'b.txt'])
  assert.deepEqual(await ops.glob('*.txt', '.', { limit: 1 }), ['a.txt'])
})

test('the package has no unused direct YAML dependency', () => {
  assert.equal(Object.hasOwn(manifest.dependencies, 'yaml'), false)
})

test('a legacy pin and managed marker from cancelled setup are repaired on reopen', async t => {
  const x = await piSession(t)
  await x.command('pause')
  await x.emit('session_shutdown')
  fs.writeFileSync(path.join(x.dir, 'pi-managed.json'), 'true')
  fs.writeFileSync(path.join(x.dir, 'pi-model-route.json'), JSON.stringify({
    model: 'previous', provider: 'previous', baseURL: 'https://example.invalid', api: 'anthropic-messages',
  }))
  await x.emit('session_start')
  x.free()
  assert.equal(fs.existsSync(path.join(x.dir, 'pi-model-route.json')), false)
  await x.command('new task')
  assert.equal(x.server.requests[0].body.model, 'model')
})

test('a committed graph stays on its own tree path and recovery requires approval of its witness', async t => {
  const x = await piSession(t, { supervision: false })
  const ancestor = x.append({ type: 'message', message: { role: 'user', content: 'common history' } })
  const submitted = await x.control('dynamic_context_submit', { proposal: inspectionPlan() })
  assert.equal(submitted.revision, 1)
  const head = x.leaf()
  x.select(ancestor)
  await x.emit('session_tree')
  x.free()
  assert.equal((await x.control('dynamic_context_status', {})).revision, 0)
  x.select(head)
  await x.emit('session_tree')
  assert.equal((await x.control('dynamic_context_status', {})).revision, 1)
  const ledger = path.join(x.dir, 'dynamic-context.json')
  fs.renameSync(ledger, path.join(x.dir, 'fixture-removed-graph'))
  x.ctx.ui.confirm = () => false
  const plan = await x.control('dynamic_context_recover_graphs', {})
  assert.equal(plan.recoveryRequired, true)
  assert.equal(fs.existsSync(ledger), false)
  x.ctx.ui.confirm = () => true
  const recovered = await x.control('dynamic_context_recover_graphs', {})
  assert.equal(recovered.restored, true)
  assert.equal(recovered.executionResumed, false)
  assert.equal((await x.control('dynamic_context_status', {})).revision, 1)
})

test('the Pi confinement rule sees the structured native error and blocks the durable loop', async t => {
  const ws = createTempWorkspace()
  const server = await startMockSseServer(() => ({ toolCalls: [{ id: 'confined', name: 'bash', arguments: { command: 'echo ok' } }] }))
  const config = { projectRoot: ws.projectRoot, directory: ws.directory, storageRoot: ws.storageRoot, storageFormat: 'files',
    provider: 'local', model: 'model', allowedTools: ['bash'],
    direct: { durable: true, endpoint: server.endpoint, runtime: { modules: ['shell'] } } }
  const host = createPiHost(config, { authorize() {
    throw Object.assign(Error('No usable sandbox'), { code: 'DIRECT_SANDBOX_UNAVAILABLE' })
  } })
  const engine = new UnitFlowEngine({ config, host })
  t.after(async () => { await engine.close(); await server.close(); ws.cleanup() })
  engine.submit(inspectionPlan('bash'))
  await assert.rejects(engine.runNext({ expectedRevision: 1, choice: 0 }),
    error => error.code === 'DIRECT_TOOL_ERROR_BLOCKED' && error.details.rules[0].ruleId === 'confinement')
  assert.equal(server.requests.length, 1)
})
