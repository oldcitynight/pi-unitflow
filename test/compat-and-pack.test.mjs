// SPDX-License-Identifier: GPL-3.0-only
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { execFileSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createHash } from 'node:crypto'
import extension from '../index.mjs'
import { appendEntry, compatibility, historyRows, openPiSession, piParameters } from '../compat/pi-shims.mjs'
import lines from '../compat/lines.json' with { type: 'json' }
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
const cli = path.join(root, 'scripts', 'pack-line.mjs')

async function boot(factory, version, ws) {
  const tools = new Map(), commands = new Map(), hooks = new Map(), uiEvents = [], entries = []
  const sdk = { VERSION: version, getAgentDir: () => ws.storageRoot }
  const pi = { registerTool: def => tools.set(def.name, def), registerCommand: (name, def) => commands.set(name, def),
    on: (name, fn) => hooks.set(name, fn), appendEntry: (customType, data) => entries.push({ id: String(entries.length + 1), type: 'custom', customType, data }),
    getActiveTools: () => [...tools.keys(), 'read', 'write', 'edit', 'bash'], sendMessage: m => entries.push(m) }
  const ctx = { cwd: ws.projectRoot, hasUI: true, sessionManager: { getSessionId: () => 'controller', getEntries: () => entries },
    ui: Object.fromEntries(['select','input','notify','setWidget','setStatus','confirm'].map(key => [key, (...args) => { uiEvents.push([key, ...args]) }])),
    abort() { uiEvents.push(['abort']) } }
  await factory(pi, { sdk, config: { storageRoot: ws.storageRoot, storageFormat: 'sqlite' } })
  await hooks.get('session_start')({ type: 'session_start' }, ctx)
  const emit = (name, data = {}) => hooks.get(name)({ type: name, ...data }, ctx)
  return { pi, tools, commands, hooks, ctx, entries, emit, uiEvents }
}

for (const version of ['1.10.0', '1.8.0', '1.5.2', '1.1.0']) {
  test(version + ' boots the extension, executes lifecycle hooks and restores managed boundaries', async t => {
    const ws = createTempWorkspace()
    t.after(ws.cleanup)
    const x = await boot(extension, version, ws)
    try {
      assert.ok(x.commands.has('task-graph'))
      assert.equal(x.hooks.has('session_switch'), false)
      assert.equal(x.hooks.has('session_fork'), false)
      assert.ok([...x.tools.keys()].every(name => !name.startsWith('transaction_graph_')))
      const def = x.tools.get('dynamic_context_workflow')
      assert.equal(def.executionMode, compatibility(version).executionMode ? 'sequential' : undefined)
      assert.deepEqual(def.parameters.required, ['action'])
      assert.equal(await x.emit('tool_call', { toolName: 'bash' }), undefined)
      assert.equal(await x.emit('user_bash'), undefined)
      const execute = action => def.execute('call', { action }, undefined, undefined, x.ctx)
      assert.equal((await execute('status')).details.phase, 'NOT_ADOPTED')
      const server = await startMockSseServer(() => ({ text: 'No plan submitted.' }))
      t.after(() => server.close())
      x.ctx.model = { id: 'fixture', provider: 'local', api: 'openai-completions', baseUrl: server.endpoint.replace('/chat/completions', '') }
      x.ctx.modelRegistry = { getApiKeyAndHeaders: () => ({ ok: true }) }
      x.ctx.ui.select = (question, choices) => { x.uiEvents.push(['select', question]); return choices[0] }
      await x.commands.get('task-graph').handler('check the project', x.ctx)
      assert.ok(x.entries.some(e => e.customType === 'pi-unitflow:task'))
      assert.ok(x.uiEvents.some(([kind]) => kind === 'select'))
      assert.equal((await x.emit('tool_call', { toolName: 'bash' })).block, true)
      assert.equal((await x.emit('user_bash')).result.exitCode, 126)
      assert.equal(await x.emit('tool_call', { toolName: def.name }), undefined)
      assert.ok((await x.emit('before_agent_start', { systemPrompt: 'original' })).systemPrompt.startsWith('original\n'))
      assert.deepEqual((await x.emit('context', { messages: [{ role: 'user' }, { customType: 'pi-unitflow:receipt' }] })).messages, [{ role: 'user' }])
      for (const event of ['agent_start','turn_start','before_provider_request','turn_end','agent_end','session_before_compact','session_compact']) await x.emit(event)
      await x.emit('tool_result', { toolName: def.name, toolCallId: 'call', content: [], isError: false })
      assert.deepEqual(await x.emit('input', { text: 'follow up', source: 'interactive' }), { action: 'continue' })
      assert.equal((await execute('pause')).details.phase, 'PAUSED')
      assert.ok(x.entries.some(e => e.customType === 'pi-unitflow:receipt'))
      assert.ok(x.uiEvents.some(([k]) => k === 'setWidget'))
    } finally { await x.emit('session_shutdown') }
    const y = await boot(extension, version, ws)
    try {
      assert.equal((await y.emit('user_bash')).result.exitCode, 126)
      const result = await y.tools.get('dynamic_context_workflow').execute('reopen', { action: 'status' }, undefined, undefined, y.ctx)
      assert.equal(result.details.phase, 'PAUSED')
    } finally { await y.emit('session_shutdown') }
  })
}

test('published patches, schema normalization, branch history and era-specific SDK factories', async () => {
  assert.equal(lines.reduce((n, row) => n + row.patches.length, 0), 14)
  assert.throws(() => compatibility('0.73.1'), /OUTSIDE_SLOT/)
  assert.throws(() => compatibility('1.1.0', 1), /OUTSIDE_SLOT/)
  assert.equal(compatibility('1.1.0').beforeAgentStartUnion, false)
  assert.equal(compatibility('1.2.0').beforeAgentStartUnion, true)
  assert.equal(compatibility('1.4.0').blockedUI, false)
  assert.equal(compatibility('1.5.0').blockedUI, true)
  assert.equal(compatibility('1.7.0').appendUsage, false)
  assert.equal(compatibility('1.8.0').appendUsage, true)
  assert.equal(compatibility('1.9.1').pendingNamespaces, false)
  assert.equal(compatibility('1.10.0').pendingNamespaces, true)
  const nested = piParameters({ rows: { type: 'array', items: { type: 'object', properties: { id: { type: 'string', required: true } } } } })
  assert.deepEqual(nested.properties.rows.items.required, ['id'])
  const entries = [], manager = { appendCustomEntry(customType, data) { entries.push({ type: 'custom', customType, data }) },
    getBranch: () => entries, getEntries: () => assert.fail('unselected branch') }
  appendEntry(null, manager, 'pi-unitflow:task', { content: [{ type: 'text', text: 'original' }] })
  assert.equal(historyRows(manager)[0].content[0].text, 'original')
  for (const row of lines) {
    const target = { cwd: '/project', agentDir: '/agent', sessionManager: {} }, tool = { name: 'read' }
    const session = { dispose() {} }, services = { diagnostics: [] }
    const sdk = { VERSION: row.verified, createReadTool: () => tool }
    if (row.era === 'legacy') sdk.createAgentSession = opts => { assert.deepEqual(opts.tools, [tool]); return { session } }
    else Object.assign(sdk, { createAgentSessionRuntime: (factory, active) => factory(active), createAgentSessionServices: () => services,
      createAgentSessionFromServices: opts => { assert.equal(opts.services, services)
        assert.deepEqual(opts.tools, compatibility(row.verified).toolNames ? ['read'] : [tool]); return { session } } })
    assert.equal((await openPiSession(sdk, target, { tools: ['read'] })).session, session)
  }
})

test('pack --all --check validates ten extracted archives', () => {
  const stdout = execFileSync(process.execPath, [cli, '--all', '--check'], { encoding: 'utf8' })
  assert.deepEqual([...stdout.matchAll(/Validated slot (\d)/g)].map(m => Number(m[1])), lines.map(row => row.slot))
})
test('released endpoint tarballs boot from their unpacked roots and enforce the stamped slot', async t => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'pi-test-pack-'))
  t.after(() => __ufWinSafeRm(out))
  execFileSync(process.execPath, [cli, '--slots', '0,9', '--out', out])
  const receipts = JSON.parse(fs.readFileSync(path.join(out, 'PI-COMPATIBILITY.json')))
  const sums = JSON.parse(fs.readFileSync(path.join(out, 'SHA256SUMS.json')))
  for (const row of receipts) {
    const tar = 'pi-unitflow-' + row.packageVersion + '.tgz', dest = path.join(out, String(row.slot))
    assert.equal(sums[tar], createHash('sha256').update(fs.readFileSync(path.join(out, tar))).digest('hex'))
    fs.mkdirSync(dest)
    execFileSync('tar', ['-xzf', path.join(out, tar), '-C', dest])
    const dir = path.join(dest, 'package')
    fs.symlinkSync(path.join(root, 'node_modules'), path.join(dir, 'node_modules'), 'junction')
    const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json')))
    const factory = (await import(pathToFileURL(path.join(dir, pkg.pi.extensions[0])))).default
    const ws = createTempWorkspace()
    try {
      const x = await boot(factory, row.verified, ws)
      try { await x.commands.get('task-graph').handler('status', x.ctx) } finally { await x.emit('session_shutdown') }
      await assert.rejects(boot(factory, row.slot === 0 ? '1.1.0' : '1.10.0', ws), /OUTSIDE_SLOT/)
    } finally { ws.cleanup() }
  }
})

test('Pi structured prompts preserve choices, cancellation and free text', async () => {
  const { piSessionServices } = await import('../adapter/session-adapter.mjs')
  const ctx = { cwd: root, hasUI: true, sessionManager: { getSessionId: () => 's' },
    ui: { select: (_title, labels) => labels[1], confirm: () => false, input: () => 'user answer' } }
  const { askUser } = piSessionServices({}, {}, () => ctx)
  const options = [{ mode: 'a', label: 'First' }, { mode: 'b', label: 'Second' }]
  assert.equal(await askUser('s', { question: '?', options }), 'b')
  ctx.ui.select = () => undefined
  assert.equal(await askUser('s', { question: '?', options }), null)
  assert.equal(await askUser('s', { question: '?', options: [{ mode: 'approve' }, { mode: 'wait' }] }), 'wait')
  assert.equal(await askUser('s', { question: '?' }), 'user answer')
  ctx.hasUI = false
  assert.equal(await askUser('s', { question: '?' }), null)
})

test('a slash task reaches the Direct wire with the selected Pi model and original command', async t => {
  const server = await startMockSseServer(() => ({ text: 'No plan submitted.' }))
  const ws = createTempWorkspace()
  t.after(ws.cleanup)
  t.after(() => server.close())
  const x = await boot(extension, '1.10.0', ws)
  x.ctx.model = { provider: 'pi-local', id: 'pi-active-model', baseUrl: server.endpoint.replace('/chat/completions',''),
    api: 'openai-completions', contextWindow: 65536, maxTokens: 4096 }
  x.ctx.modelRegistry = { getApiKeyAndHeaders: () => ({ ok: true, apiKey: 'fixture' }) }
  x.ctx.ui.select = (_q, labels) => labels[0]
  try {
    await x.commands.get('task-graph').handler('Inspect the distinctive project fixture.', x.ctx)
    assert.ok(server.requests.length > 0)
    const { body, headers } = server.requests[0]
    assert.equal(body.model, 'pi-active-model')
    assert.equal(headers.authorization, 'Bearer fixture')
    assert.match(JSON.stringify(body.messages), /distinctive project fixture/)
  } finally { await x.emit('session_shutdown') }
})
