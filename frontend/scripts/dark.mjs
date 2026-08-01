/** Capture a couple of routes with the dark theme stamped on <html>. */
import { chromium } from 'playwright-core'
import { mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const BASE = 'http://localhost:5173'
const OUT = join(dirname(fileURLToPath(import.meta.url)), 'shots')
mkdirSync(OUT, { recursive: true })

const browser = await chromium.launch({ channel: 'chrome', headless: true })
const ctx = await browser.newContext({
  viewport: { width: 1500, height: 1000 },
  colorScheme: 'dark',
})
const page = await ctx.newPage()
// Pre-seed the toggle so the app boots dark, matching a real viewer preference.
await page.addInitScript(() => localStorage.setItem('forexai-theme', 'dark'))

// The dashboard also exercises the notification panel — the one surface that
// stacks a raised layer on top of the page background.
for (const [path, name, openBell] of [
  ['/', 'dark-dashboard', true],
  ['/user-risk', 'dark-user-risk', false],
]) {
  await page.goto(BASE + path, { waitUntil: 'networkidle', timeout: 45000 })
  await page.waitForTimeout(1600)
  if (openBell) {
    await page.getByRole('button', { name: /Notifications/ }).click()
    await page.waitForTimeout(500)
  }
  const theme = await page.evaluate(() => document.documentElement.getAttribute('data-theme'))
  const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor)
  await page.screenshot({ path: join(OUT, `${name}.png`) })
  console.log(`${name}: data-theme=${theme} body-bg=${bg}`)
}

await browser.close()
