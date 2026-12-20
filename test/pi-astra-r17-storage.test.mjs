// SPDX-License-Identifier: GPL-3.0-only
/**
 * Adversarial Regression Suite — Pi Astra Round 17 Storage & Session P2 Fixes:
 *   #1 (P2): Failed first open() whose own cleanup throws EIO retains cleanup
 *            target in pendingCleanupEntries so session_shutdown / next command /
 *            session_start drains .owner cleanly with zero EBUSY.
 *   #2 (P2): Retrying a slash command after session shutdown & reopen reuses the
 *            uncommitted durable SQLite command row instead of duplicating it,
 *            while genuine repeat submissions and superseded commands still create
 *            new rows.
 *   #3 (P2): Read-only win32 SQLite connection keeps unchanged POSIX backslash
 *            rows (Q1\actual.txt -> Q1/actual.txt) mapped when a POSIX writer
 *            opens/creates main.meta or migrates an unrelated legacy row, while
 *            still auto-invalidating after an actual win32 migration.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'

import { digest } from 'unitflow-core/graph'
import { LIFECYCLE_RECORD } from 'unitflow-core/engine/runtime/orchestrator.mjs'
import { WorkflowDatabase } from '../adapter/workflow-database.mjs'
import { install } from '../adapter/extension.mjs'
import { startMockSseServer } from './fixtures.mjs'

function createTempWorkspace(prefix = 'pi-r17-') {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)))
  const projectRoot = path.join(root, 'project')
  const storageRoot = path.join(root, 'storage')
  const directory = path.join(storageRoot, 'workflow')
  fs.mkdirSync(projectRoot, { recursive: true, mode: 0o700 })
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
  return {
    root,
    projectRoot,
    storageRoot,
    directory,
    cleanup() {
      try { fs.rmSync(root, { recursive: true, force: true }) } catch {}
    },
  }
}

function createPiHarness({ ws, server, sid, appendEntryOverride }) {
  const hooks = new Map()
  const commands = new Map()
  const entries = []
  let leaf = null
  const append = entry => {
    const row = { id: String(entries.length + 1), parentId: leaf, ...entry }
    entries.push(row)
    leaf = row.id
    return leaf
  }
  const manager = {
    getSessionId: () => sid,
    getEntries: () => entries,
    getBranch: () => entries,
  }
  const ctx = {
    cwd: ws.projectRoot,
    sessionManager: manager,
    hasUI: true,
    ui: {
      select: (_q, labels) => labels[0],
      notify() {},
      setWidget() {},
      setStatus() {},
    },
    model: {
      provider: 'local',
      id: 'model',
      api: 'openai-completions',
      baseUrl: server.endpoint.replace('/chat/completions', ''),
    },
    modelRegistry: { getApiKeyAndHeaders: () => ({ ok: true }) },
  }
  const pi = {
    on: (name, fn) => hooks.set(name, fn),
    registerTool() {},
    registerCommand: (name, def) => commands.set(name, def),
    getActiveTools: () => ['read', 'write', 'edit', 'bash'],
    appendEntry(customType, data) {
      if (appendEntryOverride) {
        return appendEntryOverride(customType, data, () => append({ type: 'custom', customType, data }))
      }
      return append({ type: 'custom', customType, data })
    },
    sendMessage() {},
  }
  return { hooks, commands, entries, manager, ctx, pi }
}

// =============================================================================
// 1. Pi R17 #1 (P2) — Failed first open() whose own cleanup throws EIO must
//    NOT discard the half-opened entry/host/engine needed to retry lease release
// =============================================================================

test('Pi R17 #1 (P2): failed first open() whose catch-block cleanup also throws EIO retains target so retry session_shutdown, next /task-graph status, or session_start drains .owner with zero EBUSY', async t => {
  const scenarios = [
    // Failure BEFORE UnitFlowEngine construction (routes.exists('pi-model-route.json'))
    { phase: 'pre-engine', failAtUnlink: 1, recoverVia: 'retry-shutdown' },
    { phase: 'pre-engine', failAtUnlink: 1, recoverVia: 'next-command' },
    { phase: 'pre-engine', failAtUnlink: 1, recoverVia: 'session-start' },
    // Failure AFTER UnitFlowEngine construction (host.storage.blobs.exists('pi-managed.json'))
    // so engine.close() already ran & cached a rejected promise and retry must call storage.close()
    { phase: 'post-engine', failAtUnlink: 2, recoverVia: 'retry-shutdown' },
    { phase: 'post-engine', failAtUnlink: 2, recoverVia: 'next-command' },
  ]

  for (const { phase, failAtUnlink, recoverVia } of scenarios) {
    const ws = createTempWorkspace(`pi-r17-1-${phase}-${recoverVia}-`)
    const server = await startMockSseServer(() => ({ text: 'Waiting for plan.' }))
    t.after(async () => { await server.close(); ws.cleanup() })

    const sid = `sess-r17-1-${phase}-${recoverVia}`
    const { hooks, commands, ctx, pi } = createPiHarness({ ws, server, sid })

    await install(
      pi,
      { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
      { config: { storageRoot: ws.storageRoot, storageFormat: 'files' } },
    )
    t.after(() => hooks.get('session_shutdown')?.({}, ctx))

    const workflowDir = path.join(ws.storageRoot, digest(ws.projectRoot), digest(sid))
    const blobsOwner = path.join(workflowDir, '.blobs-tx.lock.owner')
    const origExistsSync = fs.existsSync
    const origUnlinkSync = fs.unlinkSync

    t.mock.method(fs, 'existsSync', target => {
      if (typeof target === 'string' && target.endsWith('/flock')) return false
      return origExistsSync(target)
    })

    // Let the first (failAtUnlink - 1) .owner unlinks succeed, then fail:
    //   1) open()'s blob check release (triggers open() throw + records pending lease)
    //   2) open()'s catch-block cleanup (fails closeTarget(entry)!)
    //   3) one extra retry while fault is still active (for retry-shutdown & next-command)
    let ownerUnlinkCalls = 0
    let remainingEioFailures = recoverVia === 'session-start' ? 2 : 3
    t.mock.method(fs, 'unlinkSync', target => {
      if (path.resolve(String(target)) === path.resolve(blobsOwner)) {
        ownerUnlinkCalls++
        if (ownerUnlinkCalls >= failAtUnlink && remainingEioFailures > 0) {
          remainingEioFailures--
          throw Object.assign(new Error(`EIO: .blobs-tx.lock.owner unlink failed (${phase})`), { code: 'EIO' })
        }
      }
      return origUnlinkSync(target)
    })

    // First-ever /task-graph status fails during open() (current is NEVER assigned),
    // AND open()'s own cleanup ALSO fails with EIO!
    await assert.rejects(() => commands.get('task-graph').handler('status', ctx), { code: 'EIO' })
    assert.equal(fs.existsSync(blobsOwner), true, `${phase}/${recoverVia}: .owner MUST remain on disk after failed first open + failed cleanup`)

    if (recoverVia === 'retry-shutdown') {
      // Fault still active -> session_shutdown MUST retry & reject with EIO (NOT return undefined!)
      await assert.rejects(() => hooks.get('session_shutdown')({}, ctx), { code: 'EIO' })
      assert.equal(fs.existsSync(blobsOwner), true, '.owner MUST still exist while EIO persists')
      assert.equal(remainingEioFailures, 0)

      // Fault cleared -> session_shutdown drains pendingCleanupEntries and unlinks .owner!
      await hooks.get('session_shutdown')({}, ctx)
      assert.equal(fs.existsSync(blobsOwner), false, 'session_shutdown MUST release .owner after fault clears')

      // Subsequent /task-graph status opens cleanly with ZERO EBUSY!
      await commands.get('task-graph').handler('status', ctx)
      assert.equal(fs.existsSync(blobsOwner), false)
    } else if (recoverVia === 'next-command') {
      // Fault still active -> next /task-graph status retries drain and propagates EIO (NOT EBUSY!)
      await assert.rejects(() => commands.get('task-graph').handler('status', ctx), { code: 'EIO' })
      assert.equal(fs.existsSync(blobsOwner), true)
      assert.equal(remainingEioFailures, 0)

      // Fault cleared -> next /task-graph status drains .owner BEFORE opening and succeeds cleanly!
      await commands.get('task-graph').handler('status', ctx)
      assert.equal(fs.existsSync(blobsOwner), false, 'next /task-graph status MUST drain .owner and succeed without EBUSY')
    } else {
      // Fault cleared -> session_start drains pendingCleanupEntries and unlinks .owner!
      assert.equal(remainingEioFailures, 0)
      await hooks.get('session_start')({}, ctx)
      assert.equal(fs.existsSync(blobsOwner), false, 'session_start MUST drain .owner after fault clears')

      // Next /task-graph status succeeds cleanly with ZERO EBUSY!
      await commands.get('task-graph').handler('status', ctx)
      assert.equal(fs.existsSync(blobsOwner), false)
    }

    t.mock.restoreAll()
  }
})

// =============================================================================
// 2. Pi R17 #2 (P2) — Retrying a slash command after reopening the session
//    reuses durable SQLite command row instead of inserting a duplicate
// =============================================================================

test('Pi R17 #2 (P2): retrying /task-graph after failed pi.appendEntry(pi-unitflow:task) + session shutdown & reopen reuses the exact durable SQLite command row without duplicating it, while genuine repeat commands still insert new rows', async t => {
  // Part A & B: Fail -> shutdown -> reopen -> fail again -> shutdown -> reopen -> succeed (1 row)
  //             -> shutdown -> reopen -> submit identical task again (2 rows!)
  {
    const ws = createTempWorkspace('pi-r17-2a-')
    const server = await startMockSseServer(() => ({ text: 'Waiting for plan.' }))
    t.after(async () => { await server.close(); ws.cleanup() })

    const sid = 'sess-r17-2a'
    let failTaskAppendCount = 2
    const { hooks, commands, entries, ctx, pi } = createPiHarness({
      ws,
      server,
      sid,
      appendEntryOverride(customType, _data, proceed) {
        if (customType === 'pi-unitflow:task' && failTaskAppendCount > 0) {
          failTaskAppendCount--
          throw Object.assign(new Error('EIO: transcript task append failed'), { code: 'EIO' })
        }
        return proceed()
      },
    })

    await install(
      pi,
      { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
      { config: { storageRoot: ws.storageRoot, storageFormat: 'files' } },
    )
    t.after(() => hooks.get('session_shutdown')?.({}, ctx))

    const workflowDir = path.join(ws.storageRoot, digest(ws.projectRoot), digest(sid))
    const readCommandRows = () => {
      const db = new DatabaseSync(path.join(workflowDir, 'pi-session.sqlite'), { readOnly: true })
      try {
        return db.prepare("SELECT seq, data FROM records WHERE sid=? AND kind='command' ORDER BY seq")
          .all(sid)
          .map(r => ({ seq: r.seq, data: JSON.parse(r.data) }))
      } finally {
        db.close()
      }
    }

    // Attempt 1: commits SQLite command row, then fails pi.appendEntry('pi-unitflow:task') with EIO
    await assert.rejects(() => commands.get('task-graph').handler('Build widget', ctx), { code: 'EIO' })
    const rowsAfter1 = readCommandRows()
    assert.equal(rowsAfter1.length, 1, 'attempt 1 writes exactly 1 durable command row')
    const firstCommandId = rowsAfter1[0].data.id
    const firstTimestamp = rowsAfter1[0].data.timestamp
    assert.equal(entries.filter(e => e.customType === 'pi-unitflow:task').length, 0)

    // Shut down & reopen session (destroying in-RAM entry.pendingTranscriptCommand!)
    await hooks.get('session_shutdown')({}, ctx)
    await hooks.get('session_start')({}, ctx)

    // Attempt 2 (after reopen, still EIO): MUST reuse durable command row without inserting a 2nd row!
    await assert.rejects(() => commands.get('task-graph').handler('Build widget', ctx), { code: 'EIO' })
    const rowsAfter2 = readCommandRows()
    assert.equal(rowsAfter2.length, 1, 'retrying after reopen MUST NOT duplicate SQLite command row')
    assert.equal(rowsAfter2[0].data.id, firstCommandId)
    assert.equal(rowsAfter2[0].data.timestamp, firstTimestamp)
    assert.equal(entries.filter(e => e.customType === 'pi-unitflow:task').length, 0)

    // Shut down & reopen a SECOND time; EIO is now cleared!
    assert.equal(failTaskAppendCount, 0)
    await hooks.get('session_shutdown')({}, ctx)
    await hooks.get('session_start')({}, ctx)

    // Attempt 3: succeeds -> STILL exactly 1 durable SQLite command row, transcript carries exact ID & timestamp!
    await commands.get('task-graph').handler('Build widget', ctx)
    const rowsAfter3 = readCommandRows()
    assert.equal(rowsAfter3.length, 1, 'successful retry after reopen MUST keep exactly 1 durable SQLite command row')
    assert.equal(rowsAfter3[0].data.id, firstCommandId)
    assert.equal(rowsAfter3[0].data.timestamp, firstTimestamp)

    const taskEntriesAfter3 = entries.filter(e => e.customType === 'pi-unitflow:task')
    assert.equal(taskEntriesAfter3.length, 1)
    assert.equal(taskEntriesAfter3[0].data.commandId, firstCommandId)
    assert.equal(taskEntriesAfter3[0].data.timestamp, firstTimestamp)

    // Part B: Shut down, reopen, and submit 'Build widget' a SECOND time AFTER the first
    // already committed a pi-unitflow:task entry -> MUST be treated as a genuine new command!
    await hooks.get('session_shutdown')({}, ctx)
    await hooks.get('session_start')({}, ctx)
    await commands.get('task-graph').handler('Build widget', ctx)

    const rowsAfter4 = readCommandRows()
    assert.equal(rowsAfter4.length, 2, 'genuine second submission after first task entry MUST insert a new SQLite command row')
    assert.equal(rowsAfter4[0].data.id, firstCommandId)
    assert.notEqual(rowsAfter4[1].data.id, firstCommandId)

    const taskEntriesAfter4 = entries.filter(e => e.customType === 'pi-unitflow:task')
    assert.equal(taskEntriesAfter4.length, 2)
    assert.equal(taskEntriesAfter4[0].data.commandId, firstCommandId)
    assert.equal(taskEntriesAfter4[1].data.commandId, rowsAfter4[1].data.id)
  }

  // Part C: Submitting a DIFFERENT task text after failed reopen inserts a fresh row
  {
    const ws = createTempWorkspace('pi-r17-2c-')
    const server = await startMockSseServer(() => ({ text: 'Waiting for plan.' }))
    t.after(async () => { await server.close(); ws.cleanup() })

    const sid = 'sess-r17-2c'
    let failOnce = true
    const { hooks, commands, entries, ctx, pi } = createPiHarness({
      ws,
      server,
      sid,
      appendEntryOverride(customType, _data, proceed) {
        if (customType === 'pi-unitflow:task' && failOnce) {
          failOnce = false
          throw Object.assign(new Error('EIO: task append failed'), { code: 'EIO' })
        }
        return proceed()
      },
    })

    await install(
      pi,
      { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
      { config: { storageRoot: ws.storageRoot, storageFormat: 'files' } },
    )
    t.after(() => hooks.get('session_shutdown')?.({}, ctx))

    const workflowDir = path.join(ws.storageRoot, digest(ws.projectRoot), digest(sid))
    await assert.rejects(() => commands.get('task-graph').handler('Task Alpha', ctx), { code: 'EIO' })
    await hooks.get('session_shutdown')({}, ctx)
    await hooks.get('session_start')({}, ctx)
    await commands.get('task-graph').handler('Task Beta', ctx)

    const db = new DatabaseSync(path.join(workflowDir, 'pi-session.sqlite'), { readOnly: true })
    let rows
    try {
      rows = db.prepare("SELECT seq, data FROM records WHERE sid=? AND kind='command' ORDER BY seq")
        .all(sid)
        .map(r => ({ seq: r.seq, data: JSON.parse(r.data) }))
    } finally {
      db.close()
    }
    assert.equal(rows.length, 2)
    assert.equal(rows[0].data.args, 'Task Alpha')
    assert.equal(rows[1].data.args, 'Task Beta')
    assert.notEqual(rows[1].data.id, rows[0].data.id)

    const taskEntries = entries.filter(e => e.customType === 'pi-unitflow:task')
    assert.equal(taskEntries.length, 1)
    assert.equal(taskEntries[0].data.commandId, rows[1].data.id)
  }

  // Part D: A prior durable command superseded by a later lifecycle record (even if
  // pi-unitflow:task is missing from an ephemeral transcript) MUST NOT be reused
  {
    const ws = createTempWorkspace('pi-r17-2d-')
    const server = await startMockSseServer(() => ({ text: 'Waiting for plan.' }))
    t.after(async () => { await server.close(); ws.cleanup() })

    const sid = 'sess-r17-2d'
    const { hooks, commands, entries, ctx, pi } = createPiHarness({ ws, server, sid })

    const workflowDir = path.join(ws.storageRoot, digest(ws.projectRoot), digest(sid))
    fs.mkdirSync(workflowDir, { recursive: true, mode: 0o700 })
    const raw = new DatabaseSync(path.join(workflowDir, 'pi-session.sqlite'))
    raw.exec(`
      CREATE TABLE records(seq INTEGER PRIMARY KEY, sid TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL);
      CREATE INDEX session_kind ON records(sid, kind, seq);
    `)
    raw.prepare('INSERT INTO records(seq, sid, kind, data) VALUES(?,?,?,?)').run(
      1,
      sid,
      'command',
      JSON.stringify({ id: 'superseded-cmd-1', args: 'Build widget', timestamp: '2026-06-01T10:00:00.000Z' }),
    )
    raw.prepare('INSERT INTO records(seq, sid, kind, data) VALUES(?,?,?,?)').run(
      2,
      sid,
      LIFECYCLE_RECORD,
      JSON.stringify({
        version: 1,
        sessionId: sid,
        phase: 'PAUSED',
        afterPlanning: 'auto',
        at: '2026-06-01T10:00:01.000Z',
      }),
    )
    raw.close()

    await install(
      pi,
      { VERSION: '1.10.0', getAgentDir: () => ws.storageRoot },
      { config: { storageRoot: ws.storageRoot, storageFormat: 'files' } },
    )
    t.after(() => hooks.get('session_shutdown')?.({}, ctx))

    await commands.get('task-graph').handler('Build widget', ctx)

    const db = new DatabaseSync(path.join(workflowDir, 'pi-session.sqlite'), { readOnly: true })
    let rows
    try {
      rows = db.prepare("SELECT seq, data FROM records WHERE sid=? AND kind='command' ORDER BY seq")
        .all(sid)
        .map(r => ({ seq: r.seq, data: JSON.parse(r.data) }))
    } finally {
      db.close()
    }
    assert.equal(rows.length, 2, 'superseded command MUST NOT be reused')
    assert.equal(rows[0].data.id, 'superseded-cmd-1')
    assert.notEqual(rows[1].data.id, 'superseded-cmd-1')

    const taskEntries = entries.filter(e => e.customType === 'pi-unitflow:task')
    assert.equal(taskEntries.length, 1)
    assert.equal(taskEntries[0].data.commandId, rows[1].data.id)
  }
})

// =============================================================================
// 3. Pi R17 #3 (P2) — Read-only win32 connection keeps unchanged POSIX backslash
//    rows mapped across POSIX writer meta creation / unrelated row migration
// =============================================================================

test('Pi R17 #3 (P2): read-only win32 connection keeps Q1\\actual.txt -> Q1/actual.txt mapped after POSIX writer opens/creates main.meta OR migrates unrelated legacy\\draft, while still invalidating on win32 migration and preserving POSIX R15 #2', t => {
  // Part A: Markerless DB (no main.meta) with Q1\actual.txt -> POSIX writer merely opens & closes
  {
    const ws = createTempWorkspace('pi-r17-3a-nometa-')
    t.after(ws.cleanup)

    const seed = new WorkflowDatabase(ws.directory, 'fixture-r17-3a', { create: true, platform: 'linux' })
    seed.put('Q1\\actual.txt', 'original', { revision: 1 })
    seed.appendStream('Q1\\stream', 0, Buffer.from('stream-v1'))
    seed.tombstone('Q1\\dead.txt')
    seed.close()

    // Drop meta table to simulate a pre-meta SQLite DB
    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('DROP TABLE meta')
    raw.close()

    const roWin = new WorkflowDatabase(ws.directory, 'fixture-r17-3a', { readOnly: true, platform: 'win32' })
    let posixWriter = null
    try {
      // Before POSIX writer opens: win32 reader maps Q1\actual.txt -> Q1/actual.txt
      assert.equal(roWin.read('Q1/actual.txt').toString(), 'original')
      assert.deepEqual(roWin.list('Q1'), ['actual.txt'])
      assert.equal(roWin.readStream('Q1/stream').toString(), 'stream-v1')
      assert.equal(roWin.isTombstoned('Q1/dead.txt'), true)

      // POSIX writer merely opens & closes (creating main.meta WITHOUT migrating Q1\actual.txt!)
      posixWriter = new WorkflowDatabase(ws.directory, 'fixture-r17-3a', { readOnly: false, platform: 'linux' })
      posixWriter.close()
      posixWriter = null

      // Still-open win32 reader MUST STILL see Q1/actual.txt === 'original' and all mapped tables!
      assert.equal(roWin.read('Q1/actual.txt').toString(), 'original', 'win32 reader MUST NOT lose Q1/actual.txt after POSIX writer creates main.meta')
      assert.deepEqual(roWin.list('Q1'), ['actual.txt'])
      assert.equal(roWin.readStream('Q1/stream').toString(), 'stream-v1')
      assert.equal(roWin.isTombstoned('Q1/dead.txt'), true)
      assert.equal(roWin.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('Q1/actual.txt').n, 1)
    } finally {
      posixWriter?.close()
      roWin.close()
    }
  }

  // Part B: DB (both with AND without main.meta) has Q1\actual.txt (POSIX literal) AND
  // unrelated legacy\draft (legacy Windows row, parent='legacy') -> POSIX writer migrates
  // ONLY legacy\draft (bumping legacy_paths_migrated); win32 reader MUST keep Q1/actual.txt === 'original',
  // AND later auto-invalidate once a win32 writer actually migrates Q1\actual.txt!
  for (const dropMetaBeforeOpen of [true, false]) {
    const ws = createTempWorkspace(`pi-r17-3b-${dropMetaBeforeOpen ? 'nometa' : 'meta'}-`)
    t.after(ws.cleanup)

    const seed = new WorkflowDatabase(ws.directory, 'fixture-r17-3b', { create: true, platform: 'linux' })
    seed.put('Q1\\actual.txt', 'original', { revision: 1 })
    seed.put('legacy/draft', 'legacy-draft-bytes', { revision: 1 })
    seed.close()

    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare("UPDATE files SET name='legacy\\draft', parent='legacy' WHERE name='legacy/draft'").run()
    raw.prepare("UPDATE state_history SET series='legacy\\draft' WHERE series='legacy/draft'").run()
    if (dropMetaBeforeOpen) {
      raw.exec('DROP TABLE meta')
    }
    raw.close()

    const roWin = new WorkflowDatabase(ws.directory, 'fixture-r17-3b', { readOnly: true, platform: 'win32' })
    let posixWriter = null
    let winWriter = null
    let roWinAfter = null
    try {
      // Pre-open assertions
      assert.equal(roWin.read('Q1/actual.txt').toString(), 'original')
      assert.equal(roWin.read('legacy/draft').toString(), 'legacy-draft-bytes')

      // POSIX writer opens & migrates ONLY legacy\draft -> legacy/draft (bumping legacy_paths_migrated!)
      posixWriter = new WorkflowDatabase(ws.directory, 'fixture-r17-3b', { readOnly: false, platform: 'linux' })
      assert.equal(posixWriter.q("SELECT value FROM main.meta WHERE key='legacy_paths_migrated'").get()?.value, '1')
      assert.equal(posixWriter.read('legacy/draft').toString(), 'legacy-draft-bytes')
      assert.equal(posixWriter.read('Q1\\actual.txt').toString(), 'original')
      posixWriter.close()
      posixWriter = null

      // Still-open win32 reader MUST STILL see Q1/actual.txt === 'original' AND legacy/draft === 'legacy-draft-bytes'!
      assert.equal(
        roWin.read('Q1/actual.txt').toString(),
        'original',
        `win32 reader (dropMeta=${dropMetaBeforeOpen}) MUST keep Q1/actual.txt mapped after POSIX writer migrated unrelated legacy\\draft`,
      )
      assert.deepEqual(roWin.list('Q1'), ['actual.txt'])
      assert.equal(roWin.read('legacy/draft').toString(), 'legacy-draft-bytes')
      assert.equal(roWin.q('SELECT count(*) AS n FROM state_history WHERE series=?').get('Q1/actual.txt').n, 1)

      // Now a win32 writer migrates Q1\actual.txt -> Q1/actual.txt (bumping win32_paths_migrated='1'),
      // followed by a POSIX writer deleting Q1/actual.txt and creating a brand-new literal Q1\actual.txt!
      winWriter = new WorkflowDatabase(ws.directory, 'fixture-r17-3b', { readOnly: false, platform: 'win32' })
      assert.equal(winWriter.read('Q1/actual.txt').toString(), 'original')
      assert.equal(winWriter.q("SELECT value FROM main.meta WHERE key='win32_paths_migrated'").get()?.value, '1')
      winWriter.close()
      winWriter = null

      posixWriter = new WorkflowDatabase(ws.directory, 'fixture-r17-3b', { readOnly: false, platform: 'linux' })
      posixWriter.remove('Q1/actual.txt')
      posixWriter.put('Q1\\actual.txt', 'fresh-after-win32-migration')
      posixWriter.close()
      posixWriter = null

      // Still-open roWin auto-invalidates its stale key_map after the win32 migration!
      assert.equal(
        roWin.info('Q1/actual.txt'),
        undefined,
        `still-open win32 reader (dropMeta=${dropMetaBeforeOpen}) MUST auto-invalidate stale key_map after win32 migration`,
      )

      // Brand-new win32 read-only opener maps the newly written Q1\actual.txt -> Q1/actual.txt cleanly!
      roWinAfter = new WorkflowDatabase(ws.directory, 'fixture-r17-3b', { readOnly: true, platform: 'win32' })
      assert.equal(roWinAfter.read('Q1/actual.txt').toString(), 'fresh-after-win32-migration')
    } finally {
      roWinAfter?.close()
      winWriter?.close()
      posixWriter?.close()
      roWin.close()
    }
  }

  // Part C: Positive control — POSIX read-only reader STILL immediately stops remapping
  // case\entry.txt after a POSIX writer migrates & writes fresh literal case\entry.txt (Pi R15 #2)
  if (process.platform !== 'win32') {
    const ws = createTempWorkspace('pi-r17-3c-posix-')
    t.after(ws.cleanup)

    const seed = new WorkflowDatabase(ws.directory, 'fixture-r17-3c', { create: true, platform: 'linux' })
    seed.put('case/entry.txt', 'legacy-bytes', { revision: 1 })
    seed.close()

    const raw = new DatabaseSync(path.join(ws.directory, 'workflow.sqlite'))
    raw.exec('PRAGMA foreign_keys=OFF')
    raw.prepare("UPDATE files SET name='case\\entry.txt', parent='case' WHERE name='case/entry.txt'").run()
    raw.prepare("UPDATE state_history SET series='case\\entry.txt' WHERE series='case/entry.txt'").run()
    raw.close()

    const roPosix = new WorkflowDatabase(ws.directory, 'fixture-r17-3c', { readOnly: true, platform: 'linux' })
    let wPosix = null
    try {
      assert.equal(roPosix.read('case/entry.txt').toString(), 'legacy-bytes')
      wPosix = new WorkflowDatabase(ws.directory, 'fixture-r17-3c', { readOnly: false, platform: 'linux' })
      wPosix.remove('case/entry.txt')
      wPosix.put('case\\entry.txt', 'new-posix-literal', { revision: 1 })

      assert.equal(roPosix.info('case/entry.txt'), undefined)
      assert.equal(roPosix.read('case\\entry.txt').toString(), 'new-posix-literal')
    } finally {
      wPosix?.close()
      roPosix.close()
    }
  }
})
