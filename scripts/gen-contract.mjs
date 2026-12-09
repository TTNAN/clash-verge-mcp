import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const ROOT = path.resolve(import.meta.dirname, '..')
const BINDINGS = path.join(ROOT, 'src/services/bindings.ts')
const args = process.argv.slice(2)
if (args.length > 1 || (args.length === 1 && args[0] !== '--check')) {
  console.error('usage: gen-contract.mjs [--check]')
  process.exit(2)
}
const check = args[0] === '--check'
const temporary = check
  ? fs.mkdtempSync(path.join(os.tmpdir(), 'verge-contract-'))
  : null
const output = temporary ? path.join(temporary, 'bindings.ts') : BINDINGS
try {
  execFileSync(
    'cargo',
    [
      'run',
      '-p',
      'clash-verge',
      '--example',
      'frontend-contract',
      '--locked',
      '-q',
      ...(check ? ['--', output] : []),
    ],
    { cwd: ROOT, stdio: 'inherit' },
  )
  // bindings.ts is excluded from biome.json (generated; repo-wide biome runs
  // must never touch it), so pass the project's formatting options explicitly
  // instead of relying on the config file.
  const formatted = execFileSync(
    process.execPath,
    [
      path.join(ROOT, 'node_modules/@biomejs/biome/bin/biome'),
      'format',
      // bindings.ts itself is excluded in biome.json; the stdin path only
      // picks language/config, so use a sibling path that is not excluded.
      '--stdin-file-path',
      path.join(ROOT, 'src/services/contract-output.ts'),
      '--indent-style=space',
      '--indent-width=2',
      '--line-width=80',
      '--line-ending=auto',
      '--javascript-formatter-quote-style=single',
      '--quote-properties=as-needed',
      '--trailing-commas=all',
      '--semicolons=as-needed',
    ],
    { cwd: ROOT, input: fs.readFileSync(output) },
  )
  if (check) {
    if (!formatted.equals(fs.readFileSync(BINDINGS))) {
      const a = fs.readFileSync(BINDINGS, 'utf8').split('\n')
      const b = formatted.toString('utf8').split('\n')
      console.error('--- committed (src/services/bindings.ts)')
      console.error('+++ generated')
      const max = Math.max(a.length, b.length)
      let shown = 0
      for (let i = 0; i < max && shown < 60; i++) {
        if (a[i] !== b[i]) {
          if (a[i] !== undefined) console.error(`- ${a[i]}`)
          if (b[i] !== undefined) console.error(`+ ${b[i]}`)
          shown++
        }
      }
      console.error(
        'IPC bindings are out of date. Run pnpm gen:contract and commit the generated file.',
      )
      process.exitCode = 1
    }
  } else {
    fs.writeFileSync(BINDINGS, formatted)
  }
} finally {
  if (temporary) fs.rmSync(temporary, { recursive: true, force: true })
}
