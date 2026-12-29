// Puts keys-of-life/src together into one file, keys-of-life/Keys-of-Life.html.
//   cd packages/sdk && npm ci && cd ../..      (the two signing-family parts it uses)
//   npx esbuild@0.28.2 --version               (or set ESBUILD to an esbuild you already have)
//   node keys-of-life/build.mjs            write the file
//   node keys-of-life/build.mjs --check    say whether the file here is exactly what the source makes
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { shell } from './src/shell.mjs'

const here = import.meta.dirname
const out = path.join(here, 'Keys-of-Life.html')
const args = [path.join(here, 'src/main.js'), '--bundle', '--minify', '--format=iife', '--charset=ascii', '--target=es2020', '--legal-comments=inline',
  '--alias:crypto=' + path.join(here, 'src/shim-crypto.mjs'), ...['child_process', 'fs', 'path'].map((m) => `--alias:${m}=` + path.join(here, 'src/shim-crypto.mjs')), '--inject:' + path.join(here, 'src/shim-crypto.mjs')]
const env = { ...process.env, NODE_PATH: path.join(here, '../packages/sdk/node_modules') }
const [cmd, first] = process.env.ESBUILD ? [process.env.ESBUILD, []] : ['npx', ['--yes', 'esbuild@0.28.2']]
const js = execFileSync(cmd, [...first, ...args], { env, encoding: 'utf8', cwd: path.join(here, 'src') }).trimEnd()
if (/<\/script|<!--/i.test(js)) throw new Error('the program holds text that would end its own script tag')
const html = shell(fs.readFileSync(path.join(here, 'src/style.css'), 'utf8'), js, 'null')
if (process.argv.includes('--check')) {
  const same = fs.readFileSync(out, 'utf8') === html
  console.log(same ? 'ok: Keys-of-Life.html is exactly what the source makes' : 'DIFFERENT: Keys-of-Life.html does not match the source')
  process.exit(same ? 0 : 1)
}
fs.writeFileSync(out, html)
console.log(`wrote ${out} (${html.length} characters)`)
