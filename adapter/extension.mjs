// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { randomUUID } from 'node:crypto'
import { UnitFlowEngine, UnitFlowOrchestrator, createControlToolSpecs, digest } from 'unitflow-core'
import { graphPresentation } from 'unitflow-core/view-model-browser'
import { createReferenceHost } from 'unitflow-core/testing/reference-host'
import { LIFECYCLE_RECORD, MANAGED_GUIDANCE } from 'unitflow-core/engine/runtime/orchestrator.mjs'
import { GRAPH_COMMIT_RECORD } from 'unitflow-core/engine/graph-presence.mjs'
import { PLANNING_HISTORY_RECORD } from 'unitflow-core/engine/runtime/planning-history.mjs'
import { PLANNER_PROMPT_RECORD } from 'unitflow-core/engine/runtime/preplanning-core.mjs'
import { GUIDANCE_RECORD } from 'unitflow-core/engine/execution/checkpoints.mjs'
import { appendEntry, compatibility, inputMessageId, piParameters, registerEvents, sessionBranch, sessionEntries } from '../compat/pi-shims.mjs'
import manifest from '../package.json' with { type: 'json' }
import { createTools } from './tools-adapter.mjs'
import { piSessionServices } from './session-adapter.mjs'
import { createPiHost } from './pi-host.mjs'
import { registerSweUnitFlowTools } from './swe-unitflow.mjs'

const marker = 'pi-managed.json'
const taskType = 'pi-unitflow:task'
const actions = ['status', 'start', 'pause', 'continue', 'approve']
const SUPERSEDING_RECORD_KINDS = [
  LIFECYCLE_RECORD,
  GRAPH_COMMIT_RECORD,
  PLANNING_HISTORY_RECORD,
  PLANNER_PROMPT_RECORD,
  GUIDANCE_RECORD,
  'publication',
]

function findReusablePendingCommand(entry, task) {
  const session = entry.engine.host.session
  const commands = session.listRecords(entry.sid, 'command')
  const latest = commands.at(-1)
  if (!latest || typeof latest.data?.id !== 'string' || !latest.data.id.length) return null
  if (latest.data.args !== task) return null
  const branchEntries = sessionEntries(entry.ctx.sessionManager)
  const hasTaskEntry = branchEntries.some(e =>
    e?.type === 'custom' && e.customType === taskType && e.data?.commandId === latest.data.id
  )
  if (hasTaskEntry) return null
  const activeBranch = entry.branch ?? null
  const hasLaterReceipt = branchEntries.some(e =>
    e?.type === 'custom' && e.customType === 'pi-unitflow:receipt'
    && (e.data?.sessionId === undefined || e.data.sessionId === null || e.data.sessionId === entry.sid)
    && (e.data?.branch ?? null) === activeBranch
    && Number.isSafeInteger(e.data?.seq) && e.data.seq > latest.seq
  )
  if (hasLaterReceipt) return null
  if (Number.isSafeInteger(latest.seq)) {
    const hasLaterDurableRecord = SUPERSEDING_RECORD_KINDS.some(kind => {
      const tail = session.listRecords(entry.sid, kind).at(-1)
      return Boolean(tail && Number.isSafeInteger(tail.seq) && tail.seq > latest.seq)
    })
    if (hasLaterDurableRecord) return null
  }
  const command = latest.data
  const payload = {
    commandId: command.id,
    timestamp: command.timestamp,
    content: [{ type: 'text', text: task }],
  }
  return { command, task, payload }
}

async function recover(engine, { signal }, sourceAgent) {
  const plan = engine.graphPresence()
  if (!plan.recoveryRequired || !plan.canRestore) return plan
  const answer = await engine.host.session.askUser(sourceAgent, {
    question: 'Restore the verified graph at revision ' + plan.restoreRevision + ' and leave execution paused?',
    options: [{ mode: 'approve', label: 'Restore' }, { mode: 'wait', label: 'Wait' }],
  }, signal)
  if (answer !== 'approve') return plan
  return engine.restoreGraphs({ sourceAgent, expectedWitnessChecksum: plan.expectedWitnessChecksum, signal })
}

function adopted(entry) {
  return Boolean(entry.orchestrator.record(entry.sid)?.afterPlanning ||
    entry.engine.graphPresence().state !== 'NEVER_CREATED')
}

function activeAdoption(entry) {
  if (entry.orchestrator.record(entry.sid)?.phase === 'COMPLETE') return false
  return adopted(entry)
}

function busy(entry) {
  return entry.pending.size || entry.engine.busy || entry.orchestrator.running.has(entry.sid)
}

function render(entry) {
  const { ctx, engine, sid, orchestrator } = entry
  const phase = orchestrator.status(sid).phase
  const graph = engine.status().taskGraph
  let lines
  if (graph?.nodes && graph.edges && graph.legalNext) {
    const { progress, active } = graphPresentation(graph)
    lines = [progress.complete + ' / ' + progress.total + ' units complete']
    if (active) lines.push(active.label)
  }
  ctx.ui?.setStatus?.('unitflow', 'UnitFlow · ' + phase)
  ctx.ui?.setWidget?.('unitflow', lines)
}

export async function install(pi, sdk, options) {
  const line = compatibility(sdk.VERSION, manifest.piSlot)
  const agentDir = sdk.getAgentDir()
  const storageRoot = path.resolve(options.config?.storageRoot ?? path.join(agentDir, 'unitflow'))
  const catalog = createTools({}, null, {}).catalog()
  const base = {
    model: 'default', provider: 'default', allowedTools: catalog.nativeTools.map(tool => tool.name),
    maxRequestsPerTask: 32, timeoutMs: 300000, maxOutputTokens: 8192, supervision: true,
    revision: { policy: { objective: 'Complete the task recorded in this Pi session.',
      requirements: [{ id: 'user_task', text: 'Verify the requested deliverables.' }] } },
    ...options.config, direct: { durable: true, runtime: { modules: ['filesystem', 'shell', 'state'] }, ...options.config?.direct },
  }
  const version = base.supervision ? 2 : undefined
  // Pi needs definitions before it supplies a session context. Ask the same
  // Core for a read-only, in-memory template and discard it after registration.
  const template = new UnitFlowEngine({ host: createReferenceHost(catalog).host, config: base, template: true, unitWorkflowVersion: version })
  let definitions
  try { definitions = createControlToolSpecs(template, new UnitFlowOrchestrator(template), { recover }) }
  finally { await template.close() }
  const names = new Set(definitions.map(spec => spec.name))
  const pendingCleanups = new Set()
  const pendingCleanupEntries = new Set()
  const cleanupSymbol = Symbol('pi-unitflow:open-cleanup')
  let current

  function settleCleanup(promise, notify) {
    if (!promise || typeof promise.then !== 'function') return
    const settled = Promise.resolve(promise).catch(closeError => {
      try { notify?.({ type: 'UnitFlow cleanup failed: ' + (closeError?.message ?? String(closeError)) }) } catch {}
    })
    pendingCleanups.add(settled)
    settled.finally(() => pendingCleanups.delete(settled))
    return settled
  }

  function hasUnclosedCleanupTarget(target) {
    const storage = target.engine?.host?.storage ?? target.host?.storage
    if (typeof storage?._hasUnclosedResources === 'function') {
      return Boolean(storage._hasUnclosedResources())
    }
    return true
  }

  function closeCleanupTarget(target) {
    if (target.cleanupInFlight) return target.cleanupInFlight
    let closePromise
    try {
      if (target.engine) {
        if (!target.engineCloseAttempted || !target.engine.closing) {
          target.engineCloseAttempted = true
          closePromise = target.engine.close()
        } else {
          closePromise = target.engine.host.storage.close?.()
        }
      } else {
        closePromise = target.host?.storage?.close?.()
      }
    } catch (error) {
      if (hasUnclosedCleanupTarget(target)) pendingCleanupEntries.add(target)
      closePromise = Promise.reject(error)
    }
    const run = Promise.resolve(closePromise).then(
      () => {
        pendingCleanupEntries.delete(target)
      },
      error => {
        if (hasUnclosedCleanupTarget(target)) {
          pendingCleanupEntries.add(target)
        } else {
          pendingCleanupEntries.delete(target)
        }
        throw error
      },
    ).finally(() => {
      if (target.cleanupInFlight === run) target.cleanupInFlight = undefined
    })
    target.cleanupInFlight = run
    return run
  }

  async function drainPendingCleanups(exclude = null) {
    if (!exclude && pendingCleanups.size > 0) {
      await Promise.allSettled([...pendingCleanups])
    }
    const errors = []
    for (const target of [...pendingCleanupEntries]) {
      if (exclude && target === exclude) continue
      try {
        await closeCleanupTarget(target)
      } catch (error) {
        errors.push(error)
      }
    }
    if (errors.length === 1) throw errors[0]
    if (errors.length > 1) {
      throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
    }
  }

  const directoryFor = (project, id, branch) => path.join(storageRoot, digest(project), digest(branch ? [id, branch] : id))
  function open(ctx) {
    const sid = ctx.sessionManager.getSessionId()
    if (!sid) throw Error('PI_SESSION_REQUIRED')
    const projectRoot = fs.realpathSync(ctx.cwd)
    if (current) {
      if (current.sid !== sid || current.projectRoot !== projectRoot) throw Error('PI_SESSION_REPLACEMENT_IN_PROGRESS')
      if (current.closing || current.closeFailed || current.closed.signal.aborted) throw Error('PI_SESSION_CLOSED')
      current.ctx = ctx
      return current
    }
    if (pendingCleanupEntries.size > 0) {
      const cleanup = settleCleanup(
        drainPendingCleanups(),
        ctx?.ui?.notify ? msg => ctx.ui.notify(msg.type ?? String(msg), 'info') : undefined,
      )
      const error = Error('PI_SESSION_CLOSED')
      if (cleanup) {
        try { Object.defineProperty(error, cleanupSymbol, { value: cleanup, enumerable: false, configurable: true }) } catch {}
      }
      throw error
    }
    const branch = sessionBranch(ctx.sessionManager)
    const directory = directoryFor(projectRoot, sid, branch)
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 })
    const entry = { sid, branch, projectRoot, ctx, pending: new Set(), closed: new AbortController() }
    const config = { ...base, storageRoot, directory, projectRoot }
    const credentials = { ...options.credentials, homes: [agentDir, ...(options.credentials?.homes ?? [])] }
    let pinned
    const services = piSessionServices(pi, sdk, () => entry.ctx, options)
    const appendReceipt = receipt => services.appendReceipt({ ...receipt, branch })
    const observation = baseConfig => {
      const live = services.observation()
      if (pinned && (pinned.model !== live?.model || pinned.provider !== live.provider || pinned.baseURL !== live.baseURL || pinned.api !== live.api)) {
        throw Error('PI_PROVIDER_ROUTE_CHANGED')
      }
      return baseConfig ? services.observation(baseConfig) : live
    }
    async function askUser(sid, question, signal) {
      const route = services.observation()
      const answer = await services.askUser(sid, question, signal)
      signal?.throwIfAborted()
      if (answer && question.id === 'dynamic-context-execution' &&
          digest(route ?? null) !== digest(services.observation() ?? null)) throw Error('PI_PROVIDER_ROUTE_CHANGED')
      if (answer && question.id === 'dynamic-context-execution') entry.commitPendingTask?.()
      return answer
    }
    const codeAuditEnabled = Boolean(options.sweUnitFlow || options.codeAudit)
    const host = createPiHost({ ...config, credentials }, { ...services, branch, observation, appendReceipt, askUser, sweUnitFlow: codeAuditEnabled })
    entry.host = host
    entry.liveRoute = () => services.observation()
    try {
      const routes = host.storage.blobs, routeKey = 'pi-model-route.json'
      if (!base.direct.endpoint && !base.direct.baseUrl) {
        if (routes.exists(routeKey)) pinned = routes.readJson(routeKey)
        entry.pinRoute = route => {
          if (!route || pinned) return
          if (route.baseURL) {
            const url = new URL(route.baseURL)
            if (url.username || url.password || url.search || url.hash) throw Error('DIRECT_ENDPOINT_INVALID')
          }
          try { routes.writeJson(routeKey, route, { exclusive: true }) }
          catch (e) { if (e.code !== 'EEXIST') throw e }
          pinned = routes.readJson(routeKey)
          observation()
        }
      }
      const model = pinned ?? services.observation()
      entry.openedRoute = model
      if (model) {
        if (config.model === 'default') config.model = model.model
        if (config.provider === 'default') config.provider = model.provider
        if (options.config?.maxOutputTokens === undefined && model.maxOutputTokens) {
          config.maxOutputTokens = Math.min(config.maxOutputTokens, model.maxOutputTokens)
        }
      }
      const resolveSessionId = target => (typeof target === 'string' ? target : (target?.session?.id ?? target?.id ?? null))
      const resolveActivationCommandId = target => {
        const targetSid = resolveSessionId(target)
        if (!targetSid || targetSid !== sid) return undefined
        if (entry.activationCommandId) return entry.activationCommandId
        const lifecycleCmdId = entry.orchestrator?.record?.(targetSid)?.commandId
        if (typeof lifecycleCmdId === 'string' && lifecycleCmdId.length > 0) return lifecycleCmdId
        const cmdRow = host.session.listRecords(targetSid, 'command')
          .findLast(row => typeof row?.data?.id === 'string' && row.data.id.length > 0)
        if (cmdRow) return cmdRow.data.id
        const taskEntry = sessionEntries(entry.ctx.sessionManager)
          .findLast(e => e?.type === 'custom' && e.customType === taskType && typeof e.data?.commandId === 'string' && e.data.commandId.length > 0)
        return taskEntry?.data?.commandId
      }
      const interaction = {
        mode: target => (resolveSessionId(target) === sid ? 'full' : undefined),
        record: target => {
          const targetSid = resolveSessionId(target)
          if (!targetSid || targetSid !== sid) return undefined
          const commandId = resolveActivationCommandId(targetSid)
          return {
            sessionId: targetSid,
            mode: 'full',
            ...(version !== undefined ? { unitWorkflowVersion: version } : {}),
            ...(commandId ? { evidence: { commandId } } : {}),
          }
        },
      }
      entry.engine = new UnitFlowEngine({ host, config, unitWorkflowVersion: version })
      if (codeAuditEnabled) {
        registerSweUnitFlowTools(entry.engine, { workspace: host.workspace, config })
      }
      entry.engine.controller = sid
      entry.engine.interaction = interaction
      entry.orchestrator = new UnitFlowOrchestrator({ engine: entry.engine, interaction })
      interaction.orchestrator = entry.orchestrator
      entry.specs = new Map(createControlToolSpecs(entry.engine, entry.orchestrator, { recover }).map(spec => [spec.name, spec]))
      entry.managed = host.storage.blobs.exists(marker) && host.storage.blobs.readJson(marker) === true
      // Repair pre-admission markers left by older adapters, and restore the
      // managed marker if a crash occurred after Core durably adopted the session.
      if ((entry.managed || pinned) && !adopted(entry)) {
        manage(entry, false)
        if (pinned) routes.delete(routeKey)
        pinned = undefined
      } else if (activeAdoption(entry) && !entry.managed) {
        manage(entry, true)
      } else if (!activeAdoption(entry) && entry.managed) {
        manage(entry, false)
      }
      current = entry
      return entry
    } catch (error) {
      let cleanup
      try { cleanup = settleCleanup(closeCleanupTarget(entry), services.notify) } catch {}
      if (cleanup && error && typeof error === 'object') {
        try { Object.defineProperty(error, cleanupSymbol, { value: cleanup, enumerable: false, configurable: true }) } catch {}
      }
      throw error
    }
  }

  function manage(entry, value) {
    if (entry.managed === value) return
    entry.engine.host.storage.blobs.writeJson(marker, value)
    entry.managed = value
  }
  function close() {
    const entry = current
    if (!entry) {
      if (pendingCleanupEntries.size === 0 && pendingCleanups.size === 0) return undefined
      return drainPendingCleanups()
    }
    if (!entry.closing) {
      const closingPromise = Promise.resolve().then(async () => {
        entry.closed.abort(Error('PI_SESSION_CLOSED'))
        entry.orchestrator.cancel(entry.sid)
        await Promise.allSettled([...entry.pending, ...pendingCleanups])
        const errors = []
        try {
          await drainPendingCleanups(entry)
        } catch (error) {
          errors.push(error)
        }
        try {
          await closeCleanupTarget(entry)
          if (current === entry) current = undefined
          entry.closeFailed = false
          entry.ctx.ui?.setWidget?.('unitflow', undefined)
          entry.ctx.ui?.setStatus?.('unitflow', undefined)
        } catch (error) {
          entry.closeFailed = true
          errors.push(error)
        }
        if (errors.length === 1) throw errors[0]
        if (errors.length > 1) {
          throw new AggregateError(errors, errors.map(error => error?.message ?? String(error)).join('; '))
        }
      }).catch(error => {
        if (entry.closing === closingPromise) entry.closing = undefined
        throw error
      })
      entry.closing = closingPromise
    }
    return entry.closing
  }
  async function commandEntry(ctx) {
    if (current?.closeFailed) {
      await close()
    }
    if (pendingCleanupEntries.size > 0) {
      await drainPendingCleanups()
    }
    const openOrDrain = () => {
      try { return open(ctx) }
      catch (error) {
        const cleanup = error?.[cleanupSymbol]
        if (cleanup) return cleanup.then(() => { throw error })
        throw error
      }
    }
    const entry = await openOrDrain()
    if (!entry.managed && !busy(entry) && digest(entry.openedRoute ?? null) !== digest(entry.liveRoute() ?? null)) {
      await close()
      return await openOrDrain()
    }
    return entry
  }
  function invoke(entry, name, args, signal, task, { human = false } = {}) {
    const { orchestrator, sid, specs } = entry
    if (entry.closing || entry.closeFailed || entry.closed.signal.aborted) throw Error('PI_SESSION_CLOSED')
    const control = name === 'dynamic_context_workflow'
    if (busy(entry) && !(control && ['status','pause'].includes(args.action)) && name !== 'dynamic_context_status') {
      throw Error('PI_WORKFLOW_BUSY')
    }
    const signals = [signal, entry.closed.signal].filter(Boolean)
    const combined = AbortSignal.any(signals)
    const run = async () => {
      combined.throwIfAborted()
      const mutating = control ? ['start', 'continue', 'approve'].includes(args.action) : !specs.get(name).projectPlanCapability
      const route = mutating ? entry.engine.host.llm.validateAdmission(entry.engine.config) : undefined
      let taskCommitted = false
      const commitTask = () => {
        if (!task || taskCommitted) return
        let pending = entry.pendingTranscriptCommand
        if (!pending || pending.task !== task) {
          pending = findReusablePendingCommand(entry, task)
          if (pending) {
            entry.pendingTranscriptCommand = pending
          } else {
            const command = { id: randomUUID(), args: task, timestamp: new Date().toISOString() }
            const payload = {
              commandId: command.id,
              timestamp: command.timestamp,
              content: [{ type: 'text', text: task }],
            }
            entry.engine.host.session.appendRecord(sid, 'command', command)
            pending = { command, task, payload }
            entry.pendingTranscriptCommand = pending
          }
        }
        entry.activationCommandId = pending.command.id
        appendEntry(pi, entry.ctx.sessionManager, taskType, pending.payload)
        entry.pendingTranscriptCommand = undefined
        taskCommitted = true
      }
      if (task) entry.commitPendingTask = commitTask
      let result
      try {
        result = control && human
          ? await orchestrator.control(sid, args.action, combined, { humanResume: args.action === 'continue' })
          : await specs.get(name).execute(args, { sourceAgent: sid, sessionId: sid, signal: combined })
      } finally {
        if (task && entry.commitPendingTask === commitTask) entry.commitPendingTask = undefined
      }
      if (!task && result?.afterPlanning) {
        entry.pendingTranscriptCommand = undefined
      }
      if (task && !taskCommitted && result?.afterPlanning &&
          !['NEEDS_EXECUTION_CHOICE', 'RECOVERY_REQUIRED', 'BLOCKED_TOOL_ERROR'].includes(result.phase)) {
        commitTask()
      }
      if (mutating && (control ? result?.afterPlanning : entry.engine.graphPresence().state === 'READY')) {
        entry.pinRoute?.(route)
        manage(entry, true)
      }
      if (control && ['start','continue','approve'].includes(args.action) && orchestrator.queued.has(sid)) {
        await orchestrator.drive(sid, combined)
        result = orchestrator.status(sid)
      }
      if (result?.phase === 'COMPLETE') manage(entry, false)
      render(entry)
      return result
    }
    const work = run()
    entry.pending.add(work)
    return work.finally(() => entry.pending.delete(work))
  }
  for (const spec of definitions) {
    pi.registerTool({ name: spec.name, label: spec.name, description: spec.description,
      parameters: piParameters(spec.parameters), ...(line.executionMode && { executionMode: 'sequential' }),
      async execute(_id, args, signal, _update, ctx) {
        const value = await invoke(await commandEntry(ctx), spec.name, args, signal)
        return { content: [{ type: 'text', text: JSON.stringify(value) }], details: value }
      },
    })
  }
  pi.registerCommand('task-graph', { description: 'Start a task graph or inspect, pause, approve or continue it.',
    getArgumentCompletions: prefix => actions.filter(x => x.startsWith(prefix)).map(value => ({ value, label: value })),
    async handler(raw, ctx) {
      const entry = await commandEntry(ctx), argument = raw.trim() || 'status'
      const task = actions.includes(argument) ? undefined : argument
      const result = await invoke(entry, 'dynamic_context_workflow', { action: task ? 'start' : argument }, ctx.signal, task, { human: true })
      ctx.ui?.notify?.(result.phase, 'info')
    },
  })

  function managed(ctx) {
    if (!current) {
      const manager = ctx.sessionManager
      if (!fs.existsSync(directoryFor(fs.realpathSync(ctx.cwd), manager.getSessionId(), sessionBranch(manager)))) return null
    }
    const entry = open(ctx)
    return entry.managed ? entry : null
  }
  function draw(_event, ctx) { const e = managed(ctx); if (e) render(e) }
  registerEvents(pi, line, {
    async session_start(_event, ctx) {
      if (current && (current.closeFailed || current.sid !== ctx.sessionManager.getSessionId() || current.projectRoot !== fs.realpathSync(ctx.cwd))) await close()
      if (pendingCleanupEntries.size > 0) await drainPendingCleanups()
      draw(_event, ctx)
    },
    session_shutdown: close,
    session_before_tree() {
      if (current && (current.closing || current.closeFailed || busy(current))) return { cancel: true }
    },
    async session_tree(event, ctx) {
      await close()
      draw(event, ctx)
    },
    async model_select() {
      if (current && (current.closeFailed || (!current.managed && !current.pending.size))) await close()
      else if (!current && pendingCleanupEntries.size > 0) await drainPendingCleanups()
    },
    before_agent_start(event, ctx) {
      if (managed(ctx)) return { systemPrompt: [event.systemPrompt, MANAGED_GUIDANCE].filter(Boolean).join('\n\n') }
    },
    agent_start: draw, agent_end: draw, turn_end: draw, session_compact: draw,
    async turn_start(_event, ctx) {
      if (!current && pendingCleanupEntries.size > 0) await drainPendingCleanups()
      const entry = managed(ctx)
      if (entry?.orchestrator.onControllerPreStep(entry.sid).shouldDrive && !entry.pending.size) {
        const job = entry.orchestrator.drive(entry.sid, AbortSignal.any([entry.closed.signal, ctx.signal].filter(Boolean)))
        entry.pending.add(job)
        try { await job } finally { entry.pending.delete(job) }
        if (entry.orchestrator.status(entry.sid).phase === 'COMPLETE') manage(entry, false)
        render(entry)
      }
    },
    context(event, ctx) {
      if (managed(ctx)) return { messages: event.messages.filter(m => m.customType !== 'pi-unitflow:receipt') }
    },
    before_provider_request(_event, ctx) {
      const entry = managed(ctx)
      if (entry?.orchestrator.onControllerPreStep(entry.sid).hold) ctx.abort()
    },
    tool_call(event, ctx) {
      try {
        if (managed(ctx) && !names.has(event.toolName)) return { block: true, reason: 'Use the bound UnitFlow execution scope.' }
      } catch (error) { return { block: true, reason: error.message } }
    },
    async tool_result(event, ctx) {
      if (!current && pendingCleanupEntries.size > 0) await drainPendingCleanups()
      const entry = managed(ctx)
      if (entry) await entry.orchestrator.onControllerToolResult(entry.sid, { name: event.toolName, callId: event.toolCallId,
        result: { content: event.content, value: event.details, isError: event.isError } })
    },
    user_bash(_event, ctx) {
      // Pi catches hook failures and falls back to the unconfined local shell.
      // Return a result even when durable state cannot be opened.
      try { if (!managed(ctx)) return } catch {}
      return { result: { output: 'Use a bound UnitFlow bash tool while this session is managed.',
        exitCode: 126, cancelled: false, truncated: false } }
    },
    session_before_compact(_event, ctx) {
      const entry = managed(ctx)
      if (entry?.pending.size) return { cancel: true }
    },
    input(event, ctx) {
      const entry = managed(ctx)
      if (entry && event.source !== 'extension') {
        const anchor = sessionEntries(ctx.sessionManager).findLast(e => e.type === 'message' && e.message)?.id ?? null
        const id = inputMessageId(event, ctx.sessionManager)
        const needsAlias = !event.entryId && !event.id
        const hasGuidance = () => entry.orchestrator.guidance?.records?.(entry.sid, entry.engine)
          ?.some(row => row.message?.id === id) ?? false
        const hadGuidance = needsAlias && hasGuidance()
        const queued = entry.orchestrator.onUserMessage(entry.sid, { id,
          source: { kind: 'user' }, role: 'user', content: [{ type: 'text', text: event.text }] })
        if (needsAlias && (queued || (!hadGuidance && hasGuidance()))) {
          entry.engine.host.session.recordGuidanceAlias?.(entry.sid, { id, anchor, text: event.text })
        }
      }
      return { action: 'continue' }
    },
  })
}
