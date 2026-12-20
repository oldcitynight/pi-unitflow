// SPDX-License-Identifier: GPL-3.0-only
import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
import { createRequire } from 'node:module'

const nativeRequire = createRequire(import.meta.url)
const PI_SDK_PACKAGES = ['@earendil-works/pi-coding-agent', '@mariozechner/pi-coding-agent']

async function runningSdk() {
  // A globally installed Pi CLI can load a local extension with no adjacent
  // peer. Resolve the CLI's own package before looking beside the extension.
  if (process.argv[1] && fs.existsSync(process.argv[1])) {
    let dir = path.dirname(fs.realpathSync(process.argv[1]))
    while (dir !== path.dirname(dir)) {
      const file = path.join(dir, 'package.json')
      if (fs.existsSync(file)) {
        const pkg = JSON.parse(fs.readFileSync(file, 'utf8'))
        if (PI_SDK_PACKAGES.includes(pkg.name)) return import(pathToFileURL(path.resolve(dir, pkg.main)).href)
        break
      }
      dir = path.dirname(dir)
    }
  }
  let firstError = null
  for (const specifier of PI_SDK_PACKAGES) {
    try {
      return await import(specifier)
    } catch (error) {
      firstError ??= error
    }
  }
  throw firstError
}

export { createPiWebUiCompanion } from './adapter/web-ui-companion.mjs'

export async function unitFlowExtension(pi, options = {}) {
  const sdk = options.sdk ?? await runningSdk()
  // The native loader preserves SQLite, worker entry URLs and Core identity
  // across Pi's jiti loaders on both sides of the SDK transition.
  const { install } = nativeRequire('./adapter/extension.mjs')
  await install(pi, sdk, options)
}
export default unitFlowExtension
