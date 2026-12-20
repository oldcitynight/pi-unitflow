// SPDX-License-Identifier: GPL-3.0-only
import path from 'node:path'
import fs from 'node:fs'
import { pathContains } from '../platform/fs.mjs'
import { bindHost, HOST_PROTOCOL } from 'unitflow-core/protocol'
import { createPiStorageAdapter } from './storage-adapter.mjs'
import { createWorkspace } from './workspace.mjs'
import { attachSweWorkspaceAuditSnapshot } from './swe-unitflow.mjs'
import { createLlm } from './llm-adapter.mjs'
import { createTools } from './tools-adapter.mjs'
import { createSessionPorts } from './session-adapter.mjs'

const RETRYABLE_CLOSE_CODES = new Set([
  'FLOW_TRANSACTION_LIFECYCLE_FORBIDDEN',
  'FLOW_ASYNC_TRANSACTION',
  'WORKFLOW_STORAGE_TRANSACTION_LIFECYCLE_FORBIDDEN',
  'WORKFLOW_STORAGE_ASYNC_TRANSACTION',
])

function isRetryableCloseError(err, seen = new Set()) {
  if (!err || typeof err !== 'object' || seen.has(err)) return false
  seen.add(err)
  if (typeof err.code === 'string' && RETRYABLE_CLOSE_CODES.has(err.code)) return true
  if (err instanceof AggregateError && Array.isArray(err.errors) && err.errors.length > 0) {
    return err.errors.some(sub => isRetryableCloseError(sub, seen))
  }
  return false
}

export function createPiHost(config, services = {}) {
  const platform = config.platform ?? process.platform
  config = { ...config, projectRoot: fs.realpathSync(config.projectRoot),
    storageRoot: path.resolve(config.storageRoot ?? config.projectRoot), directory: path.resolve(config.directory) }
  const sessionId = services.sessionId ?? 'controller'
  services = { sessionId, authority: () => ({ sessionId, planMode: false }), ...services }
  if (pathContains(config.directory, config.projectRoot, platform)) throw new Error('PRIVATE_STORE_CONTAINS_WORKSPACE')
  const workspace = createWorkspace(config)
  if (services.sweUnitFlow === true || services.codeAudit === true) {
    attachSweWorkspaceAuditSnapshot(workspace, config)
  }
  const tools = createTools(config, workspace, services)
  const llm = createLlm(config, services)
  const storage = createPiStorageAdapter(config, { workspace })
  let ports
  try {
    const effectiveReadOnly = Boolean(config.readOnly || storage._storage?.readOnly || storage._storage?.db?.readOnly)
    ports = createSessionPorts(
      { ...config, readOnly: effectiveReadOnly },
      services,
      { readOnly: effectiveReadOnly },
    )
    const close = storage.close.bind(storage)
    let closingPromise = null
    let portsClosed = false
    storage.close = () => {
      if (closingPromise) return closingPromise
      let clearCache = false
      let promise
      promise = (async () => {
        const errors = []
        try {
          await close()
        } catch (error) {
          errors.push(error)
        }
        const hasUnclosedResources = Boolean(storage._hasUnclosedResources?.())
        const retryableTxError = hasUnclosedResources
          || (errors.length > 0 && errors.some(e => isRetryableCloseError(e)))
        if (!portsClosed && !retryableTxError) {
          try {
            const portClose = ports.close()
            if (portClose && typeof portClose.then === 'function') await portClose
            portsClosed = true
          } catch (error) {
            errors.push(error)
          }
        }
        if (errors.length === 0) return
        clearCache = true
        if (promise !== undefined && closingPromise === promise) closingPromise = null
        if (errors.length === 1) throw errors[0]
        throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
      })()
      if (!clearCache) {
        closingPromise = promise
      }
      return promise
    }
    return bindHost({ id: 'pi-unitflow', protocol: HOST_PROTOCOL, platform: process.platform,
      storage, workspace, tools, llm,
      session: ports.session, env: ports.env, ui: ports.ui,
      capabilities: { durableLease: true, backupAtBoundary: Boolean(storage._storage), processIsolation: 'partial',
        nativeCompaction: false, visualEvidence: false, nativePreplanner: false, childSessionRecovery: false } })
  } catch (error) {
    try {
      const portClose = ports?.close?.()
      if (portClose && typeof portClose.then === 'function') portClose.catch(() => {})
    } catch {}
    try {
      if (storage._storage) storage._storage.close()
      else {
        const storageClose = storage.close?.()
        if (storageClose && typeof storageClose.then === 'function') storageClose.catch(() => {})
      }
    } catch {}
    throw error
  }
}

export { openPiSession } from '../compat/pi-shims.mjs'
