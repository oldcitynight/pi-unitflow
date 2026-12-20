// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { openPrivateDatabase, storageError } from './workflow-database.mjs'
import { digest } from 'unitflow-core/graph'
import { installedGraphRelease } from 'unitflow-core/compatibility'
import { workflowScript } from 'unitflow-core/node-script-loader'
import manifest from '../package.json' with { type: 'json' }
import { appendEntry, historyRows, sessionBranch } from '../compat/pi-shims.mjs'

function extractMessageText(row) {
  if (typeof row?.text === 'string') return row.text
  if (typeof row?.content === 'string') return row.content
  if (Array.isArray(row?.content)) {
    return row.content
      .filter(part => part && part.type === 'text' && typeof part.text === 'string')
      .map(part => part.text)
      .join('\n')
  }
  return ''
}

function parseTimestampMs(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value === 'string' && value.trim()) {
    const asNumber = Number(value)
    if (Number.isFinite(asNumber)) return asNumber
    const parsed = Date.parse(value)
    if (Number.isFinite(parsed)) return parsed
  }
  return null
}

function rowTimestampMs(row) {
  if (!row || typeof row !== 'object') return null
  return parseTimestampMs(row.timestamp)
    ?? parseTimestampMs(row.data?.timestamp)
    ?? parseTimestampMs(row.createdAt)
    ?? parseTimestampMs(row.at)
    ?? parseTimestampMs(row.time)
}

export function createSessionPorts(config, services, options = {}) {
  const readOnly = Boolean(options?.readOnly ?? config?.readOnly ?? false)
  let db
  let closed = false
  const sessionFile = path.join(config.directory, 'pi-session.sqlite')
  const boundSessionId = typeof services?.sessionId === 'string' && services.sessionId.length > 0
    ? services.sessionId
    : null
  function activeSessionId() {
    const liveSid = typeof services?.context === 'function'
      ? services.context()?.sessionManager?.getSessionId?.()
      : undefined
    if (liveSid !== undefined) {
      if (boundSessionId !== null && liveSid !== boundSessionId) return null
      return liveSid
    }
    return boundSessionId
  }
  function isBoundSession(sid) {
    const activeSid = activeSessionId()
    if (activeSid === null) {
      return boundSessionId === null
    }
    if (sid === undefined) return true
    return sid === activeSid
  }
  function assertOpen() {
    if (closed) storageError('WORKFLOW_STORAGE_CLOSED')
  }
  function assertWritable() {
    assertOpen()
    if (readOnly) storageError('WORKFLOW_STORAGE_READ_ONLY')
  }
  function hasRecordsTable(conn) {
    return Boolean(
      conn.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='records'").get()
    )
  }
  function records() {
    assertOpen()
    if (db) return db
    if (readOnly) {
      let opened
      try {
        opened = openPrivateDatabase(sessionFile, { unsafe: 'SESSION_STORE_UNSAFE', readOnly: true })
      } catch (error) {
        if (error?.code === 'ENOENT') return null
        throw error
      }
      db = opened
      return db
    }
    const opened = openPrivateDatabase(sessionFile, { unsafe: 'SESSION_STORE_UNSAFE' })
    try {
      opened.exec(`PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS records(seq INTEGER PRIMARY KEY,sid TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS session_kind ON records(sid,kind,seq)`)
    } catch (error) { opened.close(); throw error }
    db = opened
    return db
  }
  const session = {
    listRecords(sid, kind) {
      const conn = records()
      if (!conn || (readOnly && !hasRecordsTable(conn))) return []
      return conn.prepare('SELECT seq,data FROM records WHERE sid=? AND kind=? ORDER BY seq').all(sid, kind)
        .map(({ seq, data }) => ({ seq, data: JSON.parse(data) }))
    },
    appendRecord(sid, kind, data) {
      assertWritable()
      const { lastInsertRowid } = records().prepare('INSERT INTO records(sid,kind,data) VALUES (?,?,?)').run(sid, kind, JSON.stringify(data))
      // SQLite is the durable authority even for ephemeral Pi sessions. Pi's
      // transcript receives a reference without copying private workflow data,
      // strictly when `sid` matches the active bound Pi session.
      if (isBoundSession(sid)) {
        try { services.appendReceipt?.({ sessionId: sid, kind, seq: Number(lastInsertRowid) }) }
        catch (error) { services.notify?.({ type: 'Pi transcript receipt unavailable: ' + error.message }) }
      }
    },
    recordGuidanceAlias(sid, data) {
      assertWritable()
      records().prepare('INSERT INTO records(sid,kind,data) VALUES (?,?,?)').run(sid, 'pi-guidance-alias', JSON.stringify(data))
    },
    history(sid, commandIdOrOptions = undefined) {
      assertOpen()
      const commandId = typeof commandIdOrOptions === 'string'
        ? commandIdOrOptions
        : (typeof commandIdOrOptions?.commandId === 'string' ? commandIdOrOptions.commandId : undefined)
      const matchesActive = isBoundSession(sid)
      const aliases = matchesActive && (db || fs.existsSync(sessionFile))
        ? session.listRecords(sid, 'pi-guidance-alias').map(row => row.data)
        : []
      const rows = matchesActive
        ? structuredClone(services.history?.(sid, aliases) ?? [])
        : []
      let combined
      if (!services.transcriptCommands) {
        combined = rows
      } else {
        // Ephemeral Pi sessions can lose transcript entries before their first
        // assistant message. Preserve a slash command without reviving a task
        // from an existing but unselected branch.
        const known = matchesActive ? services.transcriptCommands(sid) : new Set()
        const receiptAnchors = (() => {
          const byCommandId = new Map()
          const byBranchSeq = new Map()
          const entryPosById = new Map()
          const manager = typeof services.context === 'function' ? services.context()?.sessionManager : null
          const activeBranch = typeof services.branch === 'function'
            ? (services.branch() ?? null)
            : (services.branch !== undefined
                ? (services.branch ?? null)
                : (config?.branch !== undefined
                    ? (config.branch ?? null)
                    : (manager ? (sessionBranch(manager, sid) ?? null) : null)))
          if (!matchesActive) return { byCommandId, byBranchSeq, entryPosById, activeBranch }
          const branchSeqKey = (branchValue, seqValue) => JSON.stringify([branchValue ?? null, seqValue])
          const recordAnchor = (pos, data) => {
            if (!Number.isInteger(pos) || pos < 1 || !data || typeof data !== 'object') return
            if (data.sessionId !== undefined && data.sessionId !== null && data.sessionId !== sid) return
            const receiptBranch = data.branch ?? null
            if (receiptBranch !== activeBranch) return
            if (typeof data.commandId === 'string' && data.commandId.length > 0 && !byCommandId.has(data.commandId)) {
              byCommandId.set(data.commandId, pos)
            }
            if (data.kind === 'command' && Number.isSafeInteger(data.seq)) {
              const key = branchSeqKey(receiptBranch, data.seq)
              if (!byBranchSeq.has(key)) {
                byBranchSeq.set(key, pos)
              }
            }
          }
          const entries = manager ? (manager.getBranch?.() ?? manager.getEntries?.() ?? []) : []
          for (let i = 0; i < entries.length; i++) {
            const entry = entries[i]
            if (entry?.id !== undefined && entry?.id !== null && !entryPosById.has(entry.id)) {
              entryPosById.set(entry.id, i + 1)
            }
            if (entry?.type === 'custom' && entry.customType === 'pi-unitflow:receipt') {
              recordAnchor(i + 1, entry.data)
            }
          }
          if (typeof services.transcriptReceipts === 'function') {
            for (const item of services.transcriptReceipts(sid) ?? []) {
              recordAnchor(item?.position ?? item?.seqPosition ?? item?.transcriptIndex, item?.data ?? item)
            }
          }
          return { byCommandId, byBranchSeq, entryPosById, activeBranch }
        })()
        const recovered = (db || fs.existsSync(sessionFile))
          ? session.listRecords(sid, 'command').filter(row => !known.has(row.data.id)).map(({ seq: recordSeq, data }) => {
              const text = typeof data.args === 'string' ? data.args : ''
              const hasCommandId = typeof data.id === 'string' && data.id.length > 0
              const timestamp = data.timestamp ?? data.createdAt ?? data.at ?? data.time
              const anchorPos = (hasCommandId ? receiptAnchors.byCommandId.get(data.id) : undefined)
                ?? receiptAnchors.byBranchSeq.get(JSON.stringify([receiptAnchors.activeBranch, recordSeq]))
                ?? null
              return {
                recordSeq,
                anchorPos,
                ts: parseTimestampMs(timestamp),
                row: {
                  id: data.id,
                  ...(hasCommandId
                    ? {
                        commandId: data.id,
                        type: 'command/run',
                        data: {
                          commandId: data.id,
                          args: text,
                          text,
                          ...(timestamp !== undefined ? { timestamp } : {}),
                        },
                      }
                    : {}),
                  ...(timestamp !== undefined ? { timestamp } : {}),
                  role: 'user',
                  kind: 'user',
                  source: { kind: 'user' },
                  text,
                  content: [{ type: 'text', text }],
                },
              }
            })
          : []
        if (recovered.length === 0) {
          combined = rows.map((row, index) => ({ ...row, seq: index + 1 }))
        } else {
          // Merge recovered SQLite command records with surviving transcript rows:
          // 1. If a surviving transcript receipt references the command (by commandId
          //    or SQLite record seq), insert immediately BEFORE that receipt.
          // 2. Otherwise merge chronologically by timestamp, ordering surviving
          //    transcript entries BEFORE recovered commands on identical-ms ties.
          // 3. Fall back to prepending when neither receipt anchors nor timestamps exist.
          const rowTs = rows.map(rowTimestampMs)
          const hasAnyRowTs = rowTs.some(t => t !== null)
          const buckets = Array.from({ length: rows.length + 1 }, () => [])
          for (const item of recovered) {
            let slot = 0
            if (item.anchorPos !== null) {
              for (let i = 0; i < rows.length; i++) {
                const rSeq = Number.isInteger(rows[i]?.seq)
                  ? rows[i].seq
                  : receiptAnchors.entryPosById.get(rows[i]?.id)
                if (Number.isInteger(rSeq) && rSeq < item.anchorPos) {
                  slot = i + 1
                } else if (Number.isInteger(rSeq) && rSeq >= item.anchorPos) {
                  break
                }
              }
            } else if (item.ts !== null && hasAnyRowTs) {
              for (let i = 0; i < rows.length; i++) {
                const ts = rowTs[i]
                if (ts === null) continue
                if (ts <= item.ts) {
                  slot = i + 1
                } else if (ts > item.ts) {
                  break
                }
              }
            }
            buckets[slot].push(item)
          }
          const merged = []
          for (let i = 0; i <= rows.length; i++) {
            if (buckets[i].length > 1) {
              buckets[i].sort((a, b) => {
                if (a.anchorPos !== null && b.anchorPos !== null && a.anchorPos !== b.anchorPos) {
                  return a.anchorPos - b.anchorPos
                }
                if (a.ts !== null && b.ts !== null && a.ts !== b.ts) return a.ts - b.ts
                return a.recordSeq - b.recordSeq
              })
            }
            for (const item of buckets[i]) merged.push(item.row)
            if (i < rows.length) merged.push(rows[i])
          }
          combined = merged.map((row, index) => ({ ...row, seq: index + 1 }))
        }
      }
      if (typeof commandId === 'string' && commandId.length > 0) {
        const cutoffIndex = combined.findIndex(row =>
          (row?.type === 'command/run' && row.data?.commandId === commandId)
          || row?.commandId === commandId
          || row?.data?.commandId === commandId
        )
        if (cutoffIndex >= 0) {
          return combined.slice(0, cutoffIndex)
        }
      }
      return combined
    },
    userMessages: sid => session.history(sid)
      .filter(row => row.kind === 'user')
      .map(row => (typeof row.text === 'string' ? row : { ...row, text: extractMessageText(row) })),
    commandArgs: (sid, id) => {
      const found = session.listRecords(sid, 'command').findLast(row => row.data?.id === id)
      return typeof found?.data?.args === 'string' ? found.data.args : null
    },
    authority: typeof services.authority === 'function'
      ? (sid, ...rest) => {
          assertOpen()
          if (!isBoundSession(sid)) return null
          return services.authority(sid, ...rest)
        }
      : undefined,
    authorityHash: sid => {
      assertOpen()
      return digest(session.authority?.(sid) ?? null)
    },
    isController: sid => {
      assertOpen()
      if (!isBoundSession(sid)) return false
      const auth = session.authority?.(sid)
      return Boolean(auth && sid === services.sessionId && !auth.parentID)
    },
    cancelActive: typeof services.cancelActive === 'function'
      ? (sid, ...rest) => {
          assertOpen()
          if (!isBoundSession(sid)) return false
          const result = services.cancelActive(sid, ...rest)
          return result === undefined ? true : Boolean(result)
        }
      : undefined,
    isPlanOnly: sid => {
      assertOpen()
      if (!isBoundSession(sid)) return false
      return session.authority?.(sid)?.planMode === true
    },
    async flush() { assertOpen(); return true }, // Every INSERT commits synchronously with FULL durability.
    ...(typeof services.askUser === 'function' && {
      askUser: async (sid, ...rest) => {
        assertOpen()
        if (!isBoundSession(sid)) return null
        return services.askUser(sid, ...rest)
      },
    }),
  }
  return {
    session,
    close() {
      if (closed) return
      const current = db
      db = undefined
      if (current) current.close()
      closed = true
    },
    env: {
      installedRelease() {
        const core = installedGraphRelease()
        return { ...core, pluginVersions: { ...core.pluginVersions, [manifest.name]: manifest.version } }
      },
      loadScript: (file, expected, recovery, signal) => typeof file === 'string' ? workflowScript(file, expected, recovery, signal)
        : workflowScript(file.file, file.expected ?? expected, file.recovery ?? recovery, file.signal ?? signal),
      readScriptArchive: (file, signal) => fs.promises.readFile(file, { signal }),
      readPolicyFile: file => fs.readFileSync(file, 'utf8'),
    },
    ui: {
      notify: typeof services.notify === 'function'
        ? (...args) => { assertOpen(); return services.notify(...args) }
        : undefined,
      async publishText(sid, text, meta) {
        session.appendRecord(sid, 'publication', { text, meta })
        if (isBoundSession(sid)) {
          await services.publish?.(sid, text, meta)
        }
      },
    },
  }
}

async function ask(ctx, q, signal) {
  if (!ctx.hasUI) return null
  const opts = { signal }
  if (!q.options?.length) return await ctx.ui.input(q.question, '', opts) ?? null
  const label = o => typeof o === 'string' ? o : o.label ?? o.mode
  const value = o => o?.mode ?? label(o)
  if (q.options.length === 2 && q.options[0].mode === 'approve' && q.options[1].mode === 'wait') {
    return value(q.options[await ctx.ui.confirm(q.header ?? 'UnitFlow', q.question, opts) ? 0 : 1])
  }
  const labels = q.options.map(o => label(o) + (o.description ? ' — ' + o.description : ''))
  const index = labels.indexOf(await ctx.ui.select(q.question, labels, opts))
  return index < 0 ? null : value(q.options[index])
}

export function piSessionServices(pi, sdk, getContext, options = {}) {
  const sessionId = getContext().sessionManager.getSessionId()
  const projectRoot = fs.realpathSync(getContext().cwd)
  const active = () => pi.getActiveTools?.()
  function matchesSession(sid) {
    const liveSid = getContext()?.sessionManager?.getSessionId?.()
    if (liveSid !== undefined && liveSid !== sessionId) return false
    if (sid === undefined) return true
    return sid === sessionId
  }
  function selectModel(provider, id) {
    const { model, modelRegistry, modelRuntime } = getContext()
    const registry = modelRegistry ?? modelRuntime
    if ((!provider || provider === 'default' || provider === model?.provider) &&
        (!id || id === 'default' || id === model?.id)) return model
    const resolvedProvider = !provider || provider === 'default' ? model?.provider : provider
    return registry?.find?.(resolvedProvider, id)
  }
  return {
    sdk, sessionId, context: getContext, sandbox: options.sandbox, directClient: options.directClient,
    observation(base = {}) {
      const model = selectModel(base.provider, base.model)
      return model && { model: model.id, api: model.api, provider: model.provider, baseURL: model.baseUrl,
        contextWindow: model.contextWindow, maxOutputTokens: model.maxTokens }
    },
    async resolveAuth(observed) {
      const { modelRegistry, modelRuntime } = getContext()
      const registry = modelRegistry ?? modelRuntime
      const model = selectModel(observed?.provider, observed?.model)
      if (!model || !observed?.baseURL || model.provider !== observed.provider || model.id !== observed.model ||
          model.api !== observed.api || model.baseUrl !== observed.baseURL) {
        throw Error('PI_PROVIDER_ROUTE_CHANGED')
      }
      if (observed.endpoint && new URL(observed.endpoint).origin !== new URL(model.baseUrl).origin) {
        throw Error('PI_PROVIDER_ROUTE_CHANGED')
      }
      if (registry?.getApiKeyAndHeaders) {
        const result = await registry.getApiKeyAndHeaders(model)
        if (!result.ok) throw Error('PI_AUTH_RESOLUTION_FAILED')
        return result
      }
      return { apiKey: await registry.authStorage.getApiKey(model.provider) }
    },
    history: (sid, aliases) => {
      if (!matchesSession(sid)) return []
      const manager = getContext().sessionManager
      const entries = manager.getBranch?.() ?? manager.getEntries()
      return historyRows(manager, aliases).map(row => {
        const entry = Number.isInteger(row.seq) && row.seq >= 1 ? entries[row.seq - 1] : null
        const ts = row.timestamp ?? entry?.timestamp ?? entry?.message?.timestamp ?? entry?.data?.timestamp
        return ts !== undefined ? { ...row, timestamp: ts } : row
      })
    },
    transcriptCommands: sid => (
      matchesSession(sid)
        ? new Set(getContext().sessionManager.getEntries()
            .filter(e => e.type === 'custom' && e.customType === 'pi-unitflow:task').map(e => e.data.commandId))
        : new Set()
    ),
    authority(sid) {
      if (!matchesSession(sid)) return null
      const tools = active()
      return { sessionId, projectRoot, ...(tools && { activeTools: tools.slice().sort() }),
        planMode: options.isPlanOnly?.(getContext()) === true }
    },
    async authorize(sid, name, args) {
      if (!matchesSession(sid)) throw Error('PI_SESSION_MISMATCH')
      if (active()?.includes(name) === false) throw Error('PI_TOOL_DISABLED: ' + name)
      await options.authorize?.(getContext(), name, args)
    },
    cancelActive: sid => {
      if (!matchesSession(sid)) return false
      getContext().abort()
      return true
    },
    appendReceipt(receipt) {
      if (!receipt || typeof receipt !== 'object') return undefined
      const receiptSid = receipt.sessionId
      if (receiptSid !== undefined && receiptSid !== sessionId) return undefined
      const ctx = getContext()
      const liveSid = ctx?.sessionManager?.getSessionId?.()
      if (liveSid !== sessionId) return undefined
      return appendEntry(pi, ctx.sessionManager, 'pi-unitflow:receipt', { ...receipt, sessionId })
    },
    askUser: (sid, q, signal) => (matchesSession(sid) ? ask(getContext(), q, signal) : Promise.resolve(null)),
    notify: event => getContext().ui?.notify?.(event.type ?? String(event), 'info'),
    publish: (sid, text) => (
      matchesSession(sid)
        ? pi.sendMessage({ customType: 'pi-unitflow:report', content: text, display: true })
        : undefined
    ),
  }
}
