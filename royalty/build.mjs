// Puts royalty/src together into one file, royalty/AT1C-Royalty-practice.html.
//   cd packages/sdk && npm ci && cd ../..      (the signing and encryption parts it uses)
//   npx esbuild@0.28.2 --version               (or set ESBUILD to an esbuild you already have)
//   node royalty/build.mjs            write the file
//   node royalty/build.mjs --check    say whether the file here is exactly what the source makes
//   node royalty/build.mjs --test     run the engine's tests
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const here = import.meta.dirname, out = path.join(here, 'AT1C-Royalty-practice.html'), shim = path.join(here, '../keys-of-life/src/shim-crypto.mjs')
const env = { ...process.env, NODE_PATH: path.join(here, '../packages/sdk/node_modules') }
const [cmd, first] = process.env.ESBUILD ? [process.env.ESBUILD, []] : ['npx', ['--yes', 'esbuild@0.28.2']]
const bundle = (entry, ...more) => execFileSync(cmd, [...first, entry, '--bundle', ...['crypto', 'child_process', 'fs', 'path'].map((m) => `--alias:${m}=${shim}`), '--inject:' + shim, ...more], { env, encoding: 'utf8', cwd: path.join(here, 'src'), maxBuffer: 2 ** 26 })
if (process.argv.includes('--test')) {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'royalty-')), 'test.mjs')
  fs.writeFileSync(f, bundle(path.join(here, 'test/deal.test.mjs'), '--platform=node', '--format=esm'))
  try { execFileSync('node', [f], { stdio: 'inherit' }) } catch { process.exit(1) }
  process.exit(0)
}
const js = bundle(path.join(here, 'src/app.js'), '--minify', '--format=iife', '--charset=ascii', '--target=es2022', '--legal-comments=inline', '--define:PRACTICE=true').trimEnd()
if (/<\/script|<!--/i.test(js)) throw new Error('the program holds text that would end its own script tag')
const css = fs.readFileSync(path.join(here, '../keys-of-life/src/style.css'), 'utf8') + fs.readFileSync(path.join(here, 'src/extra.css'), 'utf8')
const html = `<!DOCTYPE html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex">
<title>AT1C Royalty practice</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>${css}</style>
</head>
<body>
<header class="top"><div><span class="brand"><i class="logo" style="font-style:normal" aria-hidden="true">AT1C</i><b>AT1C Royalty</b></span><span class="mark">Practice</span></div></header>
<main id="main" tabindex="-1" style="outline:0"></main>
<noscript><p style="padding:20px">AT1C Royalty needs JavaScript.</p></noscript>
<script>${js}</script>
</body>
</html>
`
if (process.argv.includes('--check')) {
  const same = fs.readFileSync(out, 'utf8') === html
  console.log(same ? 'ok: AT1C-Royalty-practice.html is exactly what the source makes' : 'DIFFERENT: AT1C-Royalty-practice.html does not match the source')
  process.exit(same ? 0 : 1)
}
fs.writeFileSync(out, html)
console.log(`wrote ${out} (${html.length} characters)`)
