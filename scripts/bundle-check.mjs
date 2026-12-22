#!/usr/bin/env node
// Browser bundle check: esbuild each entry with --platform=browser, assert
// no `node:` import survives the bundle, and check a size budget (minified,
// and gzip). See EXTRACTION.md for the extraction this check belongs to.
//
// Run after `npm run build` (needs dist/ to exist).
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import * as esbuild from 'esbuild'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..')
const distIndex = join(root, 'dist', 'index.js')
const distLane = join(root, 'dist', 'lane.js')
const distMls = join(root, 'dist', 'mls-admission.js')
const distEvidence = join(root, 'dist', 'persistent-invitation-evidence.js')
const distNode = join(root, 'dist', 'node-room.js')
const distMigration = join(root, 'dist', 'node-migration.js')

if (!existsSync(distIndex) || !existsSync(distLane) || !existsSync(distMls) || !existsSync(distEvidence) || !existsSync(distNode) || !existsSync(distMigration)) {
  console.error('bundle-check: dist/ is missing - run `npm run build` first')
  process.exit(1)
}

// 0.11's account proof and bounded signer/request lifecycle add 2,725 bytes
// minified / 729 bytes gzip over 0.10, without adding a dependency. Measured
// index: 65.4 KiB / 19.2 KiB gzip; lane: 0.9 KiB / 0.5 KiB. Keep a small
// margin for ordinary growth while catching a bundled peer or dependency.
// Quiet automatic replies (reply delays, the refusal limiter and the
// coordinated invitation responder) add 2,242 bytes minified / 845 bytes
// gzip, without a dependency: index measured at 69.6 KiB / 20.4 KiB gzip.
// Room storage nodes (the node URL grammar and list rule, with operator
// messages) add 3.8 KiB minified / 1.4 KiB gzip to index and 1.7 KiB / 0.6 KiB
// to evidence, without a dependency: index measured at 74.3 KiB / 22.2 KiB
// gzip, evidence at 16.4 KiB / 6.0 KiB gzip.
// The evidence query's separate delivery and signature bounds, and the
// over-limit check, add 0.6 KiB / 0.3 KiB gzip to evidence: measured at
// 17.0 KiB / 6.3 KiB gzip.
const BUDGETS_KB = {
  // Explicit Tor link parsing and v3 onion relay validation add no dependency.
  // With the existing exports, index measures 80.9 KiB / 24.5 KiB gzip.
  // The owner-approved grant's keeper desk and passed epochs, with their
  // checks, add 1.5 KiB / 0.4 KiB gzip without a dependency: index measured
  // at 82.4 KiB / 24.9 KiB gzip.
  // Verified zero-dep FIPS 203 ML-KEM-768 (17 KiB inline WASM + constant-time pure TS),
  // pq1 hybrid sealing, and kind-1466 split rekey encoding measure 128.1 KB / 42.6 KB gzip.
  index: { minified: 130.0, gzip: 44.0 },
  lane: { minified: 1.2, gzip: 0.7 },
  // Separate opt-in v4 codec measured at 12.8 KiB / 5.1 KiB gzip.
  // Existing index/lane budgets stay unchanged.
  mls: { minified: 14, gzip: 6 },
  // Optional evidence entry measured at 13.8 KiB / 5.2 KiB gzip.
  // Existing entry budgets remain unchanged.
  evidence: { minified: 18, gzip: 7 },
  // Existing-room profile parsing measures 18.3 KiB / 6.5 KiB gzip.
  // Version 7 short links (pack, unpack and rebuild) and link state
  // inspection add 4.0 KiB / 1.4 KiB gzip without a dependency: measured at
  // 22.3 KiB / 7.9 KiB gzip. Keep a small measured margin.
  node: { minified: 23.5, gzip: 8.5 },
  // Opt-in migration evidence, signed original policy and bounded framing: 15.8 KiB / 5.8 KiB gzip.
  migration: { minified: 16.5, gzip: 6 },
}

let failed = false

for (const [name, entry] of [['index', distIndex], ['lane', distLane], ['mls', distMls], ['evidence', distEvidence], ['node', distNode], ['migration', distMigration]]) {
  const result = esbuild.buildSync({
    entryPoints: [entry],
    bundle: true,
    minify: true,
    platform: 'browser',
    format: 'esm',
    write: false,
    // These are the peer dependencies; a real consumer supplies its own
    // copy (see README "Peer dependencies"), so they are not bundled here -
    // this check is about the kit's OWN code plus its one direct dependency
    // (@scure/base), not the whole dependency graph.
    external: ['nostr-tools', 'nostr-tools/*', '@noble/hashes/*', '@noble/curves/*'],
    logLevel: 'silent',
  })
  const code = result.outputFiles[0].text
  const minifiedKB = Buffer.byteLength(code, 'utf8') / 1024
  const gzipKB = gzipSync(code).length / 1024

  const nodeImports = [...code.matchAll(/from\s*["']node:[a-z/]+["']/g)].map((m) => m[0])
  if (nodeImports.length > 0) {
    failed = true
    console.error(`FAIL: ${name} bundle carries a node: import: ${nodeImports.join(', ')}`)
  }

  const budget = BUDGETS_KB[name]
  const overMinified = minifiedKB > budget.minified
  const overGzip = gzipKB > budget.gzip
  if (overMinified || overGzip) failed = true
  console.log(
    `${overMinified || overGzip ? 'FAIL' : 'ok  '} ${name}: minified ${minifiedKB.toFixed(1)} KB (budget ${budget.minified} KB), gzip ${gzipKB.toFixed(1)} KB (budget ${budget.gzip} KB)`,
  )
}

if (failed) {
  console.error('\nbundle-check: failed')
  process.exit(1)
}
console.log('\nbundle-check: no node: imports, all entries within budget')
