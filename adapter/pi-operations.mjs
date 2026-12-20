// SPDX-License-Identifier: GPL-3.0-only
import path from 'node:path'
import { withinWorkspace } from '../platform/fs.mjs'
import { resolveWindowsPowerShell } from '../platform/native/windows.mjs'
import { shellTool } from '../platform/terminal.mjs'

export function resolveShellArgv(command, {
  platform = process.platform,
  env = process.env,
  exists,
} = {}) {
  if (shellTool('bash', platform) !== 'pwsh') {
    return ['/bin/bash', '--noprofile', '--norc', '-c', command]
  }
  const executable = resolveWindowsPowerShell(env, exists ? { exists } : undefined)
  return [executable, '-NoProfile', '-NonInteractive', '-Command', command]
}

export function bashOperations(root, launch, shellOptions) {
  return {
    async exec(command, cwd, { onData, signal, timeout }) {
      signal?.throwIfAborted()
      if (path.resolve(cwd) !== root) throw Error('PI_SHELL_CWD_CHANGED')
      const argv = resolveShellArgv(command, shellOptions)
      const result = await launch(argv, undefined, (timeout ?? 60) * 1000, onData)
      return { exitCode: result.value.exitCode, backend: result.value.backend, content: result.content }
    },
  }
}

// Pi's find, ls, read, write and edit factories accept these I/O primitives.
// Never pass a partial operations object that delegates an operation to local fs.
export function piOperations(workspace, root, write, signal) {
  const resolve = name => {
    const file = workspace.resolvePublicPath(path.resolve(root, name))
    if (!withinWorkspace(root, file)) throw Error('WORKSPACE_PATH_OUTSIDE_SCOPE')
    return file
  }
  const list = name => workspace.listDirectory(resolve(name)).entries
  function stat(name) {
    const file = resolve(name)
    if (file === root) return { isDirectory: () => true, isFile: () => false, isSymbolicLink: () => false }
    const row = list(path.dirname(file)).find(row => row.name === path.basename(file))
    if (!row) throw Object.assign(Error('File not found'), { code: 'ENOENT' })
    return { isDirectory: () => row.kind === 'directory', isFile: () => row.kind === 'file',
      isSymbolicLink: () => row.kind === 'symlink-not-followed' }
  }
  const operations = {
    resolve,
    access(name) { stat(name) },
    exists(name) { try { stat(name); return true } catch (e) { if (e.code === 'ENOENT') return false; throw e } },
    stat, readdir: name => list(name).map(entry => entry.name),
    readFile: async name => workspace.readPublicTextBytes(resolve(name), signal), detectImageMimeType: async () => null,
    // The confined writer creates parents and publishes the file in one subprocess.
    mkdir: async name => { resolve(name) }, writeFile: (name, content) => write(resolve(name), content),
    async glob(pattern, cwd, { limit = 1000, ignore = [] } = {}) {
      const matches = [], base = resolve(cwd), pending = [base]
      while (pending.length && matches.length < limit) {
        signal.throwIfAborted()
        const folder = pending.pop()
        for (const item of list(folder)) {
          const file = path.join(folder, item.name), rel = path.relative(base, file).split(path.sep).join('/')
          if (ignore.some(glob => path.matchesGlob(rel, glob))) continue
          if (item.kind === 'directory') pending.push(file)
          if (item.kind === 'file' && (path.matchesGlob(rel, pattern) || !pattern.includes('/') && path.matchesGlob(item.name, pattern))) {
            matches.push(rel)
            if (matches.length === limit) break
          }
        }
      }
      return matches
    },
  }
  return operations
}
