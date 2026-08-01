/**
 * ForeXAI UI smoke test.
 *
 * Drives the running dev server with the locally installed Chrome and reports,
 * per route: console errors, uncaught exceptions, failed requests, and whether
 * the expected content actually rendered. Screenshots land in scripts/shots/.
 *
 *   node scripts/smoke.mjs [baseUrl] [--shots]
 */
import { chromium } from 'playwright-core'
import { mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const BASE = process.argv[2]?.startsWith('http') ? process.argv[2] : 'http://localhost:5173'
const SHOTS = process.argv.includes('--shots')
const OUT = join(dirname(fileURLToPath(import.meta.url)), 'shots')

const ROUTES = [
  { path: '/', name: 'dashboard', expect: 'Detection activity' },
  { path: '/detection', name: 'detection', expect: 'All monitored accounts' },
  { path: '/user-risk', name: 'user-risk', expect: 'Steps to protect this account' },
  { path: '/report', name: 'report', expect: 'History' },
]

/** Chrome noise that says nothing about our app. */
const IGNORE = [
  /favicon/i,
  /Download the React DevTools/i,
  /React Router Future Flag/i,
]

if (SHOTS) mkdirSync(OUT, { recursive: true })

const browser = await chromium.launch({ channel: 'chrome', headless: true })
const results = []

for (const route of ROUTES) {
  const ctx = await browser.newContext({ viewport: { width: 1500, height: 1000 } })
  const page = await ctx.newPage()
  const errors = []
  const failed = []

  page.on('console', (m) => {
    if (m.type() !== 'error') return
    const t = m.text()
    if (!IGNORE.some((re) => re.test(t))) errors.push(t)
  })
  page.on('pageerror', (e) => errors.push(`UNCAUGHT: ${e.message}`))
  page.on('requestfailed', (r) => {
    const u = r.url()
    if (!IGNORE.some((re) => re.test(u))) failed.push(`${u} — ${r.failure()?.errorText}`)
  })

  let rendered = false
  let visibleText = ''
  try {
    await page.goto(BASE + route.path, { waitUntil: 'networkidle', timeout: 45000 })
    // Charts animate in; give recharts a beat to lay out.
    await page.waitForTimeout(1600)
    visibleText = await page.evaluate(() => document.body.innerText)
    rendered = visibleText.includes(route.expect)

    if (SHOTS) {
      await page.screenshot({ path: join(OUT, `${route.name}.png`), fullPage: true })
    }
  } catch (e) {
    errors.push(`NAV: ${e.message}`)
  }

  // An empty shell means React mounted nothing.
  const svgCount = await page.evaluate(() => document.querySelectorAll('svg').length).catch(() => 0)

  results.push({ ...route, errors, failed, rendered, svgCount, chars: visibleText.length })
  await ctx.close()
}

await browser.close()

let bad = 0
console.log(`\nForeXAI UI smoke — ${BASE}\n${'='.repeat(72)}`)
for (const r of results) {
  const ok = r.rendered && r.errors.length === 0 && r.failed.length === 0
  if (!ok) bad++
  console.log(
    `${ok ? 'PASS' : 'FAIL'}  ${r.path.padEnd(20)} ` +
    `rendered=${String(r.rendered).padEnd(5)} svg=${String(r.svgCount).padEnd(3)} ` +
    `text=${String(r.chars).padEnd(6)} errors=${r.errors.length} failedReq=${r.failed.length}`)
  for (const e of r.errors.slice(0, 6)) console.log(`        ! ${e.slice(0, 260)}`)
  for (const f of r.failed.slice(0, 4)) console.log(`        ~ ${f.slice(0, 200)}`)
}
console.log('='.repeat(72))
console.log(bad === 0 ? `All ${results.length} routes clean.\n` : `${bad} of ${results.length} routes have problems.\n`)
process.exit(bad === 0 ? 0 : 1)
