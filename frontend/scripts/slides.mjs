/**
 * Render docs/phase1-review.html to a 4:3 PDF deck (10in x 7.5in per slide).
 *
 *   node scripts/slides.mjs
 */
import { chromium } from 'playwright-core'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const SRC = join(ROOT, 'docs', 'phase1-review.html')
const OUT = join(ROOT, 'docs', 'ForeXAI_Project_Phase1.pdf')

const browser = await chromium.launch({ channel: 'chrome', headless: true })
const page = await browser.newPage()
await page.goto(pathToFileURL(SRC).href, { waitUntil: 'networkidle' })
await page.emulateMedia({ media: 'print' })

// Flag any slide whose content spilled past the fixed 720px frame.
const overflow = await page.evaluate(() =>
  [...document.querySelectorAll('.slide')]
    .map((s, i) => ({ n: i + 1, over: s.scrollHeight - s.clientHeight }))
    .filter((s) => s.over > 1))
if (overflow.length) console.log('OVERFLOW:', overflow)
else console.log('all slides fit')

await page.pdf({ path: OUT, preferCSSPageSize: true, printBackground: true })
await browser.close()
console.log(`wrote ${OUT}`)
