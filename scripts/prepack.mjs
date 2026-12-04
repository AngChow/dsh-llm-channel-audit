#!/usr/bin/env node
/**
 * Prepack gate: load every shipped module once.
 *
 * There is no build step for this plugin (plain ESM, no dependencies), so the
 * package that `npm pack` produces is exactly the source. The only thing that
 * can silently break a release is a module that does not parse or resolves an
 * import that is not shipped, so that is what this checks.
 */

import { readdir } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const modules = ['index.js']
for (const name of (await readdir(path.join(root, 'lib'))).sort()) {
  if (name.endsWith('.js')) modules.push(path.join('lib', name))
}

for (const relative of modules) {
  await import(pathToFileURL(path.join(root, relative)).href)
}

console.log(`prepack: ${modules.length} modules load cleanly`)