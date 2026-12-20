// SPDX-License-Identifier: GPL-3.0-only
// Offline smoke test against a separately installed, actual upstream release.
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { execFileSync } from 'node:child_process'

const [archive, upstream] = process.argv.slice(2)
if (!archive || !upstream) throw Error('Usage: node test/real-pi.mjs <slot.tgz> <directory-with-Pi-node_modules>')
const root = fileURLToPath(new URL('../', import.meta.url))
const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'real-pi-unitflow-')))
const importFile = file => import(pathToFileURL(file).href)
const link = (source, dest) => fs.symlinkSync(fs.realpathSync(source), dest, 'junction')
try {
  execFileSync('tar', ['-xzf', path.resolve(archive), '-C', scratch])
  const pkg = path.join(scratch, 'package')
  const modules = path.join(pkg, 'node_modules'), scope = path.join(modules, '@mariozechner')
  fs.mkdirSync(scope, { recursive: true })
  const installed = path.resolve(upstream, 'node_modules', '@mariozechner')
  link(path.join(installed, 'pi-coding-agent'), path.join(scope, 'pi-coding-agent'))
  for (const dep of ['unitflow-core','undici','zod']) link(path.join(root, 'node_modules', dep), path.join(modules, dep))
  const cwd = path.join(scratch, 'work'), agentDir = path.join(scratch, 'agent')
  fs.mkdirSync(cwd); fs.mkdirSync(agentDir)
  process.env.PI_CODING_AGENT_DIR = agentDir
  const sdk = await importFile(path.join(installed, 'pi-coding-agent/dist/index.js'))
  const ai = await importFile(path.join(installed, 'pi-ai/dist/index.js'))
  const receipt = JSON.parse(fs.readFileSync(path.join(pkg, 'PI-COMPATIBILITY.json')))
  const { openPiSession, compatibility } = await importFile(path.join(pkg, 'compat/pi-shims.mjs'))
  const line = compatibility(sdk.VERSION, receipt.slot)
  const resourceLoaderOptions = { additionalExtensionPaths: [pkg], noSkills: true, noThemes: true, noPromptTemplates: true }
  const options = { settingsManager: sdk.SettingsManager.inMemory(), authStorage: sdk.AuthStorage.inMemory(), resourceLoaderOptions }
  if (line.era === 'legacy') {
    options.resourceLoader = new sdk.DefaultResourceLoader({ cwd, agentDir, ...options, ...resourceLoaderOptions })
    await options.resourceLoader.reload()
  }
  const runtime = await openPiSession(sdk, { cwd, agentDir, sessionManager: sdk.SessionManager.inMemory(cwd) }, options)
  const session = runtime.session
  try {
    const loaded = session.resourceLoader.getExtensions()
    assert.deepEqual(loaded.errors, [])
    assert.equal(loaded.extensions.length, 1)
    const x = loaded.extensions[0]
    assert.ok(x.commands.has('task-graph'))
    await session.bindExtensions({ onError: e => { throw Error(e.error) } })
    await session.prompt('/task-graph status')
    const def = x.tools.get('dynamic_context_status').definition
    const ctx = session.extensionRunner.createCommandContext()
    const result = await def.execute('probe', {}, undefined, undefined, ctx)
    assert.equal(result.details.revision, 0)
    const wf = x.tools.get('dynamic_context_workflow').definition
    assert.deepEqual(ai.validateToolArguments(wf, { arguments: { action: 'status' } }), { action: 'status' })
    assert.throws(() => ai.validateToolArguments(wf, { arguments: { action: 'invalid' } }))
    assert.ok([...x.tools.keys()].every(n => !n.startsWith('transaction_graph_')))
    const { createPiHost } = await importFile(path.join(pkg, 'adapter/pi-host.mjs'))
    const directory = path.join(agentDir, 'worker')
    fs.mkdirSync(directory)
    const host = createPiHost({ projectRoot: cwd, directory, storageRoot: agentDir, storageFormat: 'files' }, { sdk, context: () => ctx })
    try {
      const tools = host.tools.catalog().nativeTools.map(t => t.name)
      assert.equal(tools.length, 7)
      const worker = await host.tools.createExecutionScope({ allowedTools: tools })
      try {
        async function run(name, args) {
          const res = await worker.executeTool({ id: 'probe-' + name, name, args })
          assert.equal(res.isError, false, res.content)
          return res.content
        }
        await run('write', { path: 'hello.txt', content: 'before\n' })
        await run('edit', { path: 'hello.txt', edits: [{ oldText: 'before', newText: 'after' }] })
        assert.match(await run('read', { path: 'hello.txt' }), /after/)
        assert.match(await run('ls', {}), /hello.txt/)
        assert.match(await run('find', { pattern: '*.txt' }), /hello.txt/)
        assert.match(await run('grep', { pattern: 'after' }), /after/)
        assert.match(await run('bash', { command: 'echo scoped' }), /scoped/)
      } finally { worker.dispose() }
    } finally { await host.storage.close() }
    console.log('Pi ' + sdk.VERSION + ': ' + x.tools.size + ' controls, /task-graph status, schema validation and 7 worker tools passed')
  } finally {
    if (line.era === 'legacy') await session.extensionRunner?.emit({ type: 'session_shutdown' })
    await runtime.dispose()
  }
} finally { fs.rmSync(scratch, { recursive: true, force: true }) }
