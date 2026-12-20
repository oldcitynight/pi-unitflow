// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { z } from 'zod'
import { digest } from 'unitflow-core/graph'
import { resolveSandbox } from '../platform/sandbox.mjs'
import { cleanupStagedPayloadFile, retainPendingStagedPayloadCleanup, stageWindowsCancelSignal } from '../platform/native/windows.mjs'
import { workspacePrivacy } from './privacy.mjs'
import { createWorkspace } from './workspace.mjs'
import { credentialNames } from '../platform/credentials.mjs'
import { openNoFollow } from '../platform/fs.mjs'
import { terminalEnvironment } from '../platform/terminal.mjs'
import { spawnProcess, terminateTree } from '../platform/process.mjs'
import { bashOperations, piOperations } from './pi-operations.mjs'
import defaults from '../policies/pi-native-tool-defaults.json' with { type: 'json' }
import errors from '../policies/tool-errors.json' with { type: 'json' }

const file = z.string().min(1)
const limit = z.number().int().positive().max(10000).optional()
const inputs = {
  read: z.strictObject({ path: file, offset: z.number().int().positive().optional(), limit }),
  write: z.strictObject({ path: file, content: z.string() }),
  edit: z.strictObject({ path: file, edits: z.array(z.strictObject({ oldText: z.string(), newText: z.string() })).min(1) }),
  ls: z.strictObject({ path: file.optional(), limit }),
  find: z.strictObject({ pattern: file, path: file.optional(), limit }),
  grep: z.strictObject({ pattern: file, path: file.optional(), glob: file.optional(), ignoreCase: z.boolean().optional(),
    literal: z.boolean().optional(), context: z.number().int().min(0).max(1000).optional(), limit }),
  bash: z.strictObject({ command: file, timeout: z.number().positive().max(600).optional() }),
}
const descriptions = { read: 'Read a public UTF-8 workspace file.', write: 'Write a workspace file.',
  edit: 'Apply exact text replacements.', ls: 'List public directory entries.', find: 'Find public files by glob.',
  grep: 'Search workspace text with ripgrep.', bash: 'Run a confined shell command. Timeout in seconds.' }
const nativeTools = Object.entries(inputs).map(([name, schema]) => ({
  name, description: descriptions[name], parameters: z.toJSONSchema(schema), origin: 'native',
}))
const controlErrors = new Set(['DIRECT_PERMISSION_CHANGED', 'DIRECT_TOOL_REGISTRY_CHANGED', 'DIRECT_TOOL_ERROR_BLOCKED',
  'DYNAMIC_CONTEXT_OWNER_DISPOSED', 'WORKFLOW_GUIDANCE_REQUESTED', 'WORKFLOW_PAUSE_REQUESTED', 'SCOPE_CLOSED'])
const denied = code => Object.assign(new Error(code), { code })

function toolFailure(code, message, details) {
  return { content: message || code, isError: true, error: { code }, value: { ...details, errorCode: code } }
}

function truncateReadText(text, firstLineIndex, maxBytes) {
  if (!Number.isFinite(maxBytes) || maxBytes <= 0 || Buffer.byteLength(text, 'utf8') <= maxBytes) return text
  const lines = text.split('\n')
  const kept = []
  let used = 0
  for (let i = 0; i < lines.length; i++) {
    const lineBytes = Buffer.byteLength(lines[i], 'utf8') + (i > 0 ? 1 : 0)
    if (kept.length > 0 && used + lineBytes > maxBytes) {
      const lastLineNum = firstLineIndex + kept.length
      kept.push(`[... read output truncated at ~${maxBytes} bytes (line ${lastLineNum} of ${firstLineIndex + lines.length}); call read with offset=${lastLineNum + 1} to inspect more ...]`)
      return kept.join('\n')
    }
    if (kept.length === 0 && lineBytes > maxBytes) {
      kept.push(Buffer.from(lines[i], 'utf8').subarray(0, maxBytes).toString('utf8') + `\n[... single line exceeded ${maxBytes} bytes and was truncated ...]`)
      return kept.join('\n')
    }
    kept.push(lines[i])
    used += lineBytes
  }
  return kept.join('\n')
}

// Write via an exclusive sibling and rename. Never truncate an existing hard
// link or follow a destination symlink in the parent Node process.
const writeProgram = `
const fs = require('node:fs'), path = require('node:path')
const target = process.argv[1], dir = path.dirname(target)
const bytes = fs.readFileSync(0)
if (require('node:crypto').createHash('sha256').update(bytes).digest('hex') !== process.argv[2]) throw Error('PI_WRITE_INPUT_INCOMPLETE')
fs.mkdirSync(dir, {recursive:true})
const existing = fs.lstatSync(target, {throwIfNoEntry:false})
if (existing && existing.isSymbolicLink()) throw Object.assign(Error('PROJECT_SYMLINK_REJECTED'), {code:'PROJECT_SYMLINK_REJECTED'})
const mode = existing && existing.isFile() ? existing.mode & 0o7777 : 0o600
const tmp = path.join(dir, '.unitflow-' + require('node:crypto').randomUUID())
let fd
if (process.platform !== 'win32') {
  const prevUmask = process.umask(0)
  try { fd = fs.openSync(tmp, 'wx', mode & 0o777) }
  finally { process.umask(prevUmask) }
} else {
  fd = fs.openSync(tmp, 'wx', 0o600)
}
try {
  try {
    fs.writeFileSync(fd, bytes)
    if (process.platform !== 'win32' && (fs.fstatSync(fd).mode & 0o7777) !== mode) fs.fchmodSync(fd, mode)
    fs.fsyncSync(fd)
  } finally { fs.closeSync(fd) }
  fs.renameSync(tmp, target)
} finally { fs.rmSync(tmp, {force:true}) }
`

function classifyGrepLine(rawLine, withFilename) {
  const stripped = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine
  if (stripped === '--') return { kind: 'separator', line: rawLine, file: null }
  if (withFilename) {
    const nul = rawLine.indexOf('\0')
    if (nul !== -1) {
      const file = rawLine.slice(0, nul)
      const rest = rawLine.slice(nul + 1)
      const sep = rest.match(/^\d+([:-])/)?.[1]
      if (sep === ':') return { kind: 'match', line: file + ':' + rest, file }
      if (sep === '-') return { kind: 'context', line: file + '-' + rest, file }
    }
    const matchHit = rawLine.match(/^(.+):(\d+):/)
    if (matchHit) return { kind: 'match', line: rawLine, file: matchHit[1] }
    const ctxHit = rawLine.match(/^(.+)-(\d+)-/)
    if (ctxHit) return { kind: 'context', line: rawLine, file: ctxHit[1] }
    return { kind: 'other', line: rawLine, file: null }
  }
  if (/^\d+:/.test(rawLine)) return { kind: 'match', line: rawLine, file: null }
  if (/^\d+-/.test(rawLine)) return { kind: 'context', line: rawLine, file: null }
  return { kind: 'other', line: rawLine, file: null }
}

async function run(argv, data, policy, signal, timeout, hostSandbox, onData, check, options = {}) {
  signal?.throwIfAborted()
  const isNode = argv[0] === process.execPath
  policy = {
    ...policy,
    requireStdin: data !== undefined,
    readPaths: policy.readPaths ?? [],
    executablePath: isNode ? process.execPath : undefined,
    ...(policy.platform === 'win32' && isNode ? { windowsProbeRuntime: 'node' } : {}),
  }
  const backend = await resolveSandbox(policy, { host: hostSandbox })
  try {
    return await runConfined(backend, argv, data, policy, signal, timeout, onData, check, options)
  } finally { backend.close?.() }
}

export async function runConfined(backend, argv, data, policy, signal, timeout, onData, check, { maxLines, grepLimit, winCancelGraceMs } = {}) {
  signal?.throwIfAborted()
  check()
  const useWindowsGracefulCancel =
    policy.platform === 'win32' &&
    (backend.tier === 'appcontainer-lpac-job' || backend.tier === 'restricted-token-acl-job') &&
    typeof policy.probeRoot === 'string' &&
    policy.probeRoot.length > 0
  const graceMs = Number.isInteger(winCancelGraceMs) && winCancelGraceMs >= 50 ? winCancelGraceMs : 10000
  const winCancel = useWindowsGracefulCancel
    ? {
        stateDirectory: policy.probeRoot,
        cancelId: randomUUID(),
        nonce: randomBytes(32).toString('hex'),
        graceMs,
      }
    : null
  const spawnEnv = terminalEnvironment(process.env, policy.excluded)
  if (winCancel) {
    spawnEnv.UNITFLOW_WIN_CANCEL_FILE = path.join(
      winCancel.stateDirectory,
      '.unitflow-launcher-cache',
      'cancel-' + winCancel.cancelId + '.sig',
    )
    spawnEnv.UNITFLOW_WIN_CANCEL_NONCE = winCancel.nonce
  }
  const child = spawnProcess(backend.wrap(argv, policy), {
    cwd: policy.workspace, env: spawnEnv, stdio: ['pipe', 'pipe', 'pipe'],
  })
  let failure, size = 0, capped = false
  let terminationRequested = false
  let forcedHardKill = false
  let graceTimer = null
  let stagedCancel = null
  const maxOutputBytes = Number.isInteger(policy.maxToolOutputBytes) && policy.maxToolOutputBytes >= 1024
    ? policy.maxToolOutputBytes
    : null
  const hardLimit = maxOutputBytes ? 32 * 1024 * 1024 : 1024 * 1024
  const headBudget = maxOutputBytes ? Math.floor(maxOutputBytes * 0.45) : 0
  const tailBudget = maxOutputBytes ? Math.floor(maxOutputBytes * 0.45) : 0
  const chunks = []
  const headChunks = []
  let headSize = 0
  let tailBuf = Buffer.alloc(0)
  let truncated = false
  const requestTermination = () => {
    if (terminationRequested) return
    terminationRequested = true
    if (child.exitCode != null || child.signalCode != null) return
    if (winCancel) {
      try {
        let cancelIdentity = null
        const written = stageWindowsCancelSignal({
          stateDirectory: winCancel.stateDirectory,
          cancelId: winCancel.cancelId,
          nonce: winCancel.nonce,
          onStaged: (_file, identity) => { cancelIdentity = identity },
        })
        if (written && cancelIdentity) {
          stagedCancel = { file: written, identity: cancelIdentity }
        }
        graceTimer = setTimeout(() => {
          forcedHardKill = true
          terminateTree(child, 'SIGKILL')
        }, winCancel.graceMs)
        graceTimer.unref?.()
        return
      } catch {
        forcedHardKill = true
      }
    }
    terminateTree(child, 'SIGKILL')
  }
  const stop = reason => { if (capped) return; failure ??= reason; requestTermination() }
  const cap = () => {
    capped = true
    clearTimeout(timer)
    requestTermination()
  }
  const abort = () => stop(signal.reason)
  const timer = setTimeout(() => stop(denied('TOOL_TIMEOUT')), timeout)
  signal?.addEventListener('abort', abort, { once: true })
  child.stdin.on('error', () => {})
  const grepSpec = grepLimit && Number.isInteger(grepLimit.maxMatches) && grepLimit.maxMatches > 0
    ? {
        maxMatches: grepLimit.maxMatches,
        trailingContext: Number.isInteger(grepLimit.trailingContext) && grepLimit.trailingContext > 0 ? grepLimit.trailingContext : 0,
        withFilename: Boolean(grepLimit.withFilename),
      }
    : null
  const lineLimit = !grepSpec && Number.isInteger(maxLines) && maxLines > 0 ? maxLines : null
  const lineMode = grepSpec !== null || lineLimit !== null
  const outLines = [], errChunks = [], capErrChunks = []
  let capErrSize = 0
  let linePartial = '', decoder
  let matchCount = 0, trailingRemaining = 0, lastMatchFile = null
  const pushBounded = line => {
    size += Buffer.byteLength(line) + 1
    if (size > 1024 * 1024) {
      stop(denied('TOOL_OUTPUT_LIMIT'))
      return false
    }
    outLines.push(line)
    return true
  }
  const handleLine = rawLine => {
    if (grepSpec) {
      const { kind, line, file } = classifyGrepLine(rawLine, grepSpec.withFilename)
      if (matchCount >= grepSpec.maxMatches) {
        if (kind !== 'context' || trailingRemaining <= 0 || (grepSpec.withFilename && file !== lastMatchFile)) {
          cap()
          return true
        }
        if (!pushBounded(line)) return true
        trailingRemaining--
        if (trailingRemaining <= 0) {
          cap()
          return true
        }
        return false
      }
      if (!pushBounded(line)) return true
      if (kind === 'match') {
        matchCount++
        lastMatchFile = file
        if (matchCount >= grepSpec.maxMatches) {
          trailingRemaining = grepSpec.trailingContext
          if (trailingRemaining <= 0) {
            cap()
            return true
          }
        }
      }
      return false
    }
    if (!pushBounded(rawLine)) return true
    if (outLines.length >= lineLimit) {
      cap()
      return true
    }
    return false
  }
  const drainGrepNulRecords = () => {
    let offset = 0
    while (offset < linePartial.length) {
      if (linePartial.startsWith('--\n', offset)) {
        offset += 3
        if (handleLine('--')) { linePartial = linePartial.slice(offset); return true }
        continue
      }
      if (linePartial.startsWith('--\r\n', offset)) {
        offset += 4
        if (handleLine('--\r')) { linePartial = linePartial.slice(offset); return true }
        continue
      }
      const nul = linePartial.indexOf('\0', offset)
      if (nul === -1) break
      const nl = linePartial.indexOf('\n', nul + 1)
      if (nl === -1) break
      const record = linePartial.slice(offset, nl)
      offset = nl + 1
      if (handleLine(record)) { linePartial = linePartial.slice(offset); return true }
    }
    if (offset > 0) linePartial = linePartial.slice(offset)
    return false
  }
  if (lineMode) {
    decoder = new TextDecoder('utf-8')
    child.stdout.on('data', chunk => {
      if (capped || failure) return
      linePartial += decoder.decode(chunk, { stream: true })
      if (grepSpec?.withFilename) {
        if (drainGrepNulRecords()) return
      } else {
        const parts = linePartial.split('\n')
        linePartial = parts.pop()
        for (const line of parts) {
          if (handleLine(line)) return
        }
      }
      if (size + Buffer.byteLength(linePartial) > 1024 * 1024) return stop(denied('TOOL_OUTPUT_LIMIT'))
    })
    child.stderr.on('data', chunk => {
      if (failure) return
      if (capped) {
        if (capErrSize < 65536) {
          const take = chunk.subarray(0, 65536 - capErrSize)
          capErrChunks.push(take)
          capErrSize += take.length
        }
        return
      }
      size += chunk.length
      if (size > 1024 * 1024) return stop(denied('TOOL_OUTPUT_LIMIT'))
      errChunks.push(chunk)
    })
  } else {
    for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => {
      size += chunk.length
      if (!maxOutputBytes) {
        if (size > hardLimit) return stop(denied('TOOL_OUTPUT_LIMIT'))
        chunks.push(chunk)
        try { onData?.(chunk) } catch (error) { stop(error) }
        return
      }
      if (size > hardLimit) return stop(denied('TOOL_OUTPUT_LIMIT'))
      if (!truncated && size <= maxOutputBytes) {
        chunks.push(chunk)
        try { onData?.(chunk) } catch (error) { stop(error) }
        return
      }
      if (!truncated) {
        truncated = true
        const combined = Buffer.concat([...chunks, chunk])
        chunks.length = 0
        headChunks.push(combined.subarray(0, headBudget))
        headSize = headChunks[0].length
        tailBuf = combined.length > tailBudget ? Buffer.from(combined.subarray(combined.length - tailBudget)) : Buffer.from(combined)
      } else {
        if (headSize < headBudget) {
          const take = chunk.subarray(0, headBudget - headSize)
          headChunks.push(take)
          headSize += take.length
        }
        if (chunk.length >= tailBudget) {
          tailBuf = Buffer.from(chunk.subarray(chunk.length - tailBudget))
        } else {
          const merged = Buffer.concat([tailBuf, chunk])
          tailBuf = merged.length > tailBudget ? merged.subarray(merged.length - tailBudget) : merged
        }
      }
      try { onData?.(chunk) } catch (error) { stop(error) }
    })
  }
  try {
    const exit = new Promise((resolve, reject) => { child.once('error', reject); child.once('close', resolve) })
    child.stdin.end(data)
    const code = await exit
    clearTimeout(graceTimer)
    if (failure) throw failure
    if (lineMode) {
      const cappedResult = () => {
        if (code === 125 || (winCancel && (forcedHardKill || code === null))) {
          const detail = Buffer.concat([...errChunks, ...capErrChunks]).toString('utf8').trim()
          const reason = forcedHardKill
            ? 'Windows sandbox launcher required forced termination after output cap'
            : code === null
              ? 'Windows sandbox launcher terminated abnormally after output cap'
              : 'Sandbox launcher cleanup failed after output cap (exit 125)'
          throw Object.assign(
            Error(detail ? `${reason}: ${detail}` : reason),
            { code: 'SANDBOX_CLEANUP_FAILED' },
          )
        }
        if (winCancel && code !== 0) {
          const stdoutText = outLines.join('\n')
          const stderrText = Buffer.concat([...errChunks, ...capErrChunks]).toString('utf8').trim()
          const content = stderrText ? (stdoutText ? stdoutText + '\n' + stderrText : stderrText) : stdoutText
          return { content, isError: true, value: { exitCode: code, backend: backend.tier, capped: true } }
        }
        return { content: outLines.join('\n'), isError: false, value: { exitCode: 0, backend: backend.tier } }
      }
      if (capped) return cappedResult()
      linePartial += decoder.decode()
      if (grepSpec?.withFilename) {
        if (drainGrepNulRecords()) {
          if (failure) throw failure
          return cappedResult()
        }
        if (linePartial.length > 0) {
          if (linePartial.includes('\0') || linePartial === '--' || linePartial === '--\r') {
            handleLine(linePartial)
          } else {
            for (const line of linePartial.split('\n')) {
              if (!line.length) continue
              if (handleLine(line)) break
            }
          }
          if (failure) throw failure
          if (capped) return cappedResult()
        }
      } else if (linePartial.length > 0) {
        handleLine(linePartial)
        if (failure) throw failure
        if (capped) return cappedResult()
      }
      const stdoutText = outLines.join('\n')
      const stderrText = Buffer.concat(errChunks).toString('utf8')
      const content = stderrText ? (stdoutText ? stdoutText + '\n' + stderrText : stderrText) : stdoutText
      return { content, isError: code !== 0, value: { exitCode: code, backend: backend.tier } }
    }
    let content
    if (!truncated) {
      content = Buffer.concat(chunks).toString('utf8')
    } else {
      const headText = Buffer.concat(headChunks).toString('utf8')
      const tailText = tailBuf.toString('utf8')
      const omitted = Math.max(0, size - headSize - tailBuf.length)
      content = `${headText}\n\n[... output truncated: omitted ${omitted} bytes of ${size} total bytes; narrow command or filter output if needed ...]\n\n${tailText}`
    }
    return { content, isError: code !== 0, value: { exitCode: code, backend: backend.tier } }
  } finally {
    clearTimeout(timer)
    clearTimeout(graceTimer)
    signal?.removeEventListener('abort', abort)
    if (stagedCancel) {
      const outcome = cleanupStagedPayloadFile(stagedCancel.file, stagedCancel.identity, { kind: 'cancel' })
      if (outcome.status === 'retry') {
        retainPendingStagedPayloadCleanup(stagedCancel.file, stagedCancel.identity, 'cancel')
      }
    }
  }
}

const sandboxModes = new Set(['read-only', 'workspace-write', 'danger-full-access'])

export function createTools(config, workspace, services) {
  const catalog = { nativeTools, nativeRoleDefaults: { roles: defaults.nativeRoleDefaults, catalog: defaults.nativeTools },
    defaultToolErrorRules: errors.rules, toolAliases: {}, nativeLeafImageAvailable: false,
    validateArgs: (schema, value) => ({ valid: z.fromJSONSchema(schema).safeParse(value).success }) }
  return {
    catalog() {
      const active = services.authority?.(services.sessionId)?.activeTools
      return active ? { ...catalog, nativeTools: nativeTools.filter(tool => active.includes(tool.name)) } : catalog
    },
    async createExecutionScope(spec) {
      const allowed = new Set(spec.allowedTools)
      const core = new Map((spec.coreTools ?? []).map(tool => [tool.name, tool]))
      const baseRuntime = config.direct?.runtime ?? {}
      const specRuntime = spec.config?.direct?.runtime ?? {}
      const runtime = {
        ...baseRuntime,
        ...specRuntime,
        privateReadRoots: [...(baseRuntime.privateReadRoots ?? []), ...(specRuntime.privateReadRoots ?? [])],
      }
      if (runtime.sandboxMode !== undefined && !sandboxModes.has(runtime.sandboxMode)) {
        throw denied('DIRECT_SANDBOX_MODE_INVALID')
      }
      const scopedConfig = { ...config, direct: { ...config.direct, ...spec.config?.direct, runtime } }
      workspace.resolvePublicPath(runtime.cwd ?? '.')
      const scopedWorkspace = workspace.withRuntime ? workspace.withRuntime(runtime) : createWorkspace(scopedConfig)
      const root = fs.realpathSync(scopedWorkspace.resolvePublicPath(runtime.cwd ?? '.'))
      const session = spec.sourceSessionId ?? spec.ownerSessionId ?? services.sessionId
      const authority = () => services.authority(session)
      const pin = structuredClone(authority())
      const readOnly = pin.planMode || runtime.sandboxMode === 'read-only' || spec.role === 'preplanning'
      const sandboxMode = readOnly ? 'read-only' : (runtime.sandboxMode ?? 'workspace-write')
      const active = nativeTools.filter(({ name }) =>
        (!pin.activeTools || pin.activeTools.includes(name)) && !(readOnly && ['write', 'edit'].includes(name)))
      const tools = new Map([...active.map(tool => [tool.name, tool]), ...core])
      const controller = new AbortController()
      const change = () => digest(authority()) === digest(pin) ? null : { code: 'DIRECT_PERMISSION_CHANGED' }
      const assertCurrent = () => { if (change()) throw denied('DIRECT_PERMISSION_CHANGED'); controller.signal.throwIfAborted() }
      async function executeNative(call, signal) {
        const args = inputs[call.name].parse(call.args)
        await services.authorize?.(session, call.name, args)
        assertCurrent()
        const launch = (argv, data, ms = 60000, onData, opts) => {
          const { privateFiles, directories, declaredDirectories, absentDirectories, locations } = workspacePrivacy(scopedConfig, { runtime, subprocess: true })
          const mask = path.join(config.directory, '.empty-mask')
          if (privateFiles.length) {
            const fd = openNoFollow(mask, fs.constants.O_CREAT | fs.constants.O_RDONLY)
            try {
              const stat = fs.fstatSync(fd)
              if (!stat.isFile() || stat.size || stat.nlink !== 1) throw denied('DIRECT_MASK_UNSAFE')
            } finally { fs.closeSync(fd) }
          }
          const excluded = [...credentialNames(process.env, spec.credentialEnvironment?.() ?? [])]
          const policy = {
            platform: process.platform, workspace: root, mode: sandboxMode,
            protect: true, directories, declaredDirectories, absentDirectories, locations, privateFiles,
            maskFile: mask, credentialParents: [], excluded, probeRoot: config.directory,
            ...(Number.isInteger(runtime.maxToolOutputBytes) && runtime.maxToolOutputBytes >= 1024
              ? { maxToolOutputBytes: runtime.maxToolOutputBytes }
              : {}),
          }
          if (directories.includes(root) || declaredDirectories.includes(root)) throw denied('DIRECT_PRIVATE_PATH_OVERLAP')
          return run(argv, data, policy, signal, ms, services.sandbox, onData, assertCurrent, opts)
        }
        const write = async (target, content) => {
          const checksum = createHash('sha256').update(content).digest('hex')
          const result = await launch([process.execPath, '-e', writeProgram, target, checksum], content)
          if (result.isError) throw Error(result.content || 'PI_WRITE_FAILED')
        }
        const ops = piOperations(scopedWorkspace, root, write, signal)
        if (call.name === 'bash') {
          const { content, ...value } = await bashOperations(root, launch).exec(args.command, root, {
            signal, timeout: args.timeout, onData: services.onShellData,
          })
          return { content, value, isError: value.exitCode !== 0 }
        }
        // Pi GrepOperations has no process-spawn override. Launch rg inside
        // the same OS boundary as bash, using a literal argument vector.
        if (call.name === 'grep') {
          const target = ops.resolve(args.path ?? '.')
          const maxMatches = args.limit ?? 100
          const trailingContext = args.context ?? 0
          const withFilename = fs.statSync(target, { throwIfNoEntry: false })?.isDirectory() ?? false
          const argv = ['rg', '--no-config', '--color', 'never', '-n', ...(withFilename ? ['-0'] : []),
            '--max-count', String(maxMatches),
            ...(args.glob ? ['--glob', args.glob] : []), ...(args.ignoreCase ? ['-i'] : []),
            ...(args.literal ? ['-F'] : []), ...(trailingContext ? ['-C', String(trailingContext)] : []),
            '--', args.pattern, target]
          const result = await launch(argv, undefined, 60000, undefined, { grepLimit: { maxMatches, trailingContext, withFilename } })
          if (result.value.exitCode === 1 && !result.value.capped) result.isError = false
          return result
        }
        const sdk = services.sdk
        const factory = sdk?.['create' + call.name[0].toUpperCase() + call.name.slice(1) + 'ToolDefinition']
        if (factory) {
          const tool = factory(root, { operations: ops, autoResizeImages: false })
          const result = await tool.execute(call.id ?? randomUUID(), args, signal, undefined, services.context?.())
          return { content: result.content.map(part => part.text).join('\n'), value: result.details, isError: Boolean(result.isError) }
        }
        // Headless Host Protocol clients use the same scope-bound I/O primitives
        // across read, write, edit, find and ls so filenames resolve identically.
        const maxReadBytes = Number.isInteger(runtime.maxToolOutputBytes) && runtime.maxToolOutputBytes >= 1024
          ? runtime.maxToolOutputBytes
          : null
        const target = ops.resolve(args.path ?? '.')
        let content
        if (call.name === 'read') {
          const first = (args.offset ?? 1) - 1
          const sliced = (await ops.readFile(target)).toString().split('\n').slice(first, first + (args.limit ?? 2000)).join('\n')
          content = maxReadBytes ? truncateReadText(sliced, first, maxReadBytes) : sliced
        } else if (call.name === 'write') {
          await ops.writeFile(target, args.content)
          content = 'Wrote ' + args.path
        } else if (call.name === 'find') content = (await ops.glob(args.pattern, target, { limit: args.limit ?? 1000 })).join('\n')
        else if (call.name === 'ls') content = ops.readdir(target).slice(0, args.limit ?? 500).join('\n')
        else {
          let text = (await ops.readFile(target)).toString('utf8')
          for (const { oldText, newText } of args.edits) {
            if (!oldText.length) throw Error('oldText must not be empty')
            const index = text.indexOf(oldText)
            if (index === -1) throw Error('oldText was not found')
            if (text.indexOf(oldText, index + 1) !== -1) throw Error('oldText matched multiple locations')
            text = text.slice(0, index) + newText + text.slice(index + oldText.length)
          }
          await ops.writeFile(target, text)
          content = 'Edited ' + args.path
        }
        return { content, isError: false }
      }
      return {
        scopeId: spec.sessionId ?? randomUUID(), permissionsSnapshot: pin,
        toolSchemas: [...allowed].filter(name => tools.has(name)).map(name => {
          const { description, parameters } = tools.get(name); return { name, description, parameters }
        }),
        checkPermissionsChanged: change,
        async executeTool(call, ctx = {}) {
          assertCurrent()
          if (!allowed.has(call.name) || !tools.has(call.name)) throw denied('TOOL_OUTSIDE_SCOPE')
          const signals = [controller.signal, spec.control?.signal, spec.signal, ctx.signal].filter(Boolean)
          const signal = AbortSignal.any(signals)
          signal.throwIfAborted()
          if (core.has(call.name)) {
            const value = await core.get(call.name).execute(call.args, { ...ctx, signal })
            signal.throwIfAborted()
            return { content: typeof value === 'string' ? value : JSON.stringify(value), value, isError: false }
          }
          try {
            const result = await executeNative(call, signal)
            signal.throwIfAborted()
            assertCurrent()
            if (!result.isError) return result
            const code = result.value?.errorCode ?? result.value?.error?.code ?? 'PI_TOOL_FAILED'
            return toolFailure(code, result.content, result.value)
          } catch (error) {
            signal.throwIfAborted()
            assertCurrent()
            const message = error?.message ?? String(error)
            if (error?.name === 'AbortError' || error?.code === 'ABORT_ERR' || error?.fatal ||
                controlErrors.has(error?.code ?? message)) throw error
            const code = error?.code ?? (/^[A-Z][A-Z0-9_]+$/.test(message) ? message : 'PI_TOOL_FAILED')
            return toolFailure(code, message)
          }
        },
        dispose() { controller.abort(denied('SCOPE_CLOSED')) },
      }
    },
  }
}
