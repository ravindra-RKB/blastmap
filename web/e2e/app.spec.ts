import { type Page, expect, test } from '@playwright/test'

// Everything in these tests runs against the fake GitHub with made-up data.

async function login(page: Page, user: string) {
  await page.goto('/')
  await page.getByRole('link', { name: 'Sign in with GitHub' }).click()
  await page.getByRole('link', { name: user, exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Findings' })).toBeVisible()
}

// The browser must not report blocked styles, failed scripts or exceptions.
test.beforeEach(({ page }) => {
  page.on('pageerror', (e) => {
    throw e
  })
  page.on('console', (m) => {
    // The fake GitHub has no icon. Only our own pages count.
    if (m.type() === 'error' && m.location().url.startsWith(process.env.E2E_URL ?? '') && !m.text().includes('401')) throw new Error(m.text())
  })
})

const sdk = 'cool-actions/publish-helper@v3 runs in a job that receives NPM_TOKEN'

test('a finding shows the path from the action to the other repository', async ({ page }) => {
  await login(page, 'olivia')
  await page.getByRole('button', { name: sdk }).click()
  const path = page.getByRole('list', { name: 'Attack path' })
  for (const stop of ['cool-actions/publish-helper@v3', 'NPM_TOKEN', '@acme/sdk', 'acme/web', 'production']) await expect(path).toContainText(stop)
  await expect(path.getByText('inferred', { exact: true })).toHaveCount(1)
  await page.getByRole('link', { name: /Show everything that/ }).click()
  await expect(page.getByRole('heading', { name: /can reach 8 nodes/ })).toBeVisible()
  await page.getByRole('list', { name: 'Nodes' }).getByRole('button', { name: /CLOUD_KEY/ }).click()
  await expect(page.getByRole('list', { name: 'Attack path' })).toContainText('First seen')
})

test('the explorer answers who can reach a secret', async ({ page }) => {
  await login(page, 'olivia')
  await page.getByRole('link', { name: 'Explore' }).click()
  await page.getByRole('searchbox', { name: 'Search the graph' }).fill('cloud_key')
  await page.getByRole('list', { name: 'Search results' }).getByRole('button', { name: /CLOUD_KEY/ }).click()
  await page.getByRole('button', { name: 'Who can reach it?' }).click()
  await expect(page.getByRole('heading', { name: /CLOUD_KEY can be reached from \d+ nodes/ })).toBeVisible()
  await page.getByRole('list', { name: 'Nodes' }).getByRole('button', { name: /publish-helper/ }).click()
  await expect(page.getByRole('list', { name: 'Attack path' })).toContainText('acme/web package.json:5')
})

test('a member sees only what GitHub lets them see', async ({ page }) => {
  await login(page, 'intern-kit')
  await page.getByRole('button', { name: sdk }).click()
  await expect(page.getByRole('list', { name: 'Attack path' })).toContainText('@acme/sdk')
  await expect(page.getByText('acme/web')).toHaveCount(0)
  await page.getByRole('link', { name: 'Coverage' }).click()
  await expect(page.getByRole('cell', { name: 'acme/docs' })).toBeVisible()
  await expect(page.getByRole('cell', { name: /acme\/(web|infra)/ })).toHaveCount(0)
})

test('ignoring a finding needs a reason and can be undone', async ({ page }) => {
  await login(page, 'dev-amir')
  await page.getByRole('button', { name: sdk }).click()
  await page.getByLabel('Reason').fill('The helper is reviewed on every release')
  await page.getByRole('button', { name: 'Ignore finding' }).click()
  await expect(page.getByRole('button', { name: sdk })).toHaveCount(0)
  await page.getByLabel(/Show ignored \(1\)/).check()
  await expect(page.getByText(/The helper is reviewed on every release \(until .*, by dev-amir\)/)).toBeVisible()
  await page.getByRole('button', { name: 'Stop ignoring' }).click()
  await expect(page.getByLabel(/Show ignored \(0\)/)).toBeVisible()
})

test('the playground runs a rule and explains errors', async ({ page }) => {
  await login(page, 'olivia')
  await page.getByRole('link', { name: 'Rule playground' }).click()
  await page.getByRole('button', { name: 'Run' }).click()
  await expect(page.getByRole('heading', { name: /1 result in/ })).toBeVisible()
  const source = page.getByLabel('Rule source')
  await source.fill((await source.inputValue()).replace('edge.kind == "publishes"', 'http.send({"url": "http://127.0.0.1", "method": "get"})'))
  await page.getByRole('button', { name: 'Run' }).click()
  await expect(page.getByText(/undefined function http.send/)).toBeVisible()
})

test('a push that pins the action removes the finding', async ({ page, request }) => {
  await login(page, 'olivia')
  await expect(page.getByRole('button', { name: sdk })).toBeVisible()
  await request.post(`${process.env.E2E_GITHUB}/_demo/pin`)
  await expect(async () => {
    await page.reload()
    await expect(page.getByRole('button', { name: /critical/ }).first()).toBeVisible()
    await expect(page.getByRole('button', { name: sdk })).toHaveCount(0, { timeout: 500 })
  }).toPass({ timeout: 15_000 })
  await request.post(`${process.env.E2E_GITHUB}/_demo/unpin`)
  await expect(async () => {
    await page.reload()
    await expect(page.getByRole('button', { name: sdk })).toBeVisible({ timeout: 500 })
  }).toPass({ timeout: 15_000 })
})

test('a fix is opened only after the diff was approved', async ({ page, request }) => {
  await login(page, 'dev-amir')
  await page.getByRole('button', { name: sdk }).click()
  await page.getByRole('link', { name: 'Prepare a fix for acme/sdk' }).click()
  await page.getByRole('button', { name: 'Show the change' }).click()
  await expect(page.getByLabel('Diff')).toContainText(/\+ {6}- uses: cool-actions\/publish-helper@[0-9a-f]{40} # v3\.1\.0/)
  const first = `${process.env.E2E_GITHUB}/acme/sdk/pull/`
  const before = await page.getByText(/approved by/).count()
  expect(before).toBe(0)
  await page.getByRole('button', { name: 'Approve and open pull request' }).click()
  const link = page.getByRole('status').getByRole('link')
  await expect(link).toHaveText(/acme\/sdk#\d+/)
  const url = (await link.getAttribute('href')) ?? ''
  expect(url.startsWith(first)).toBe(true)
  const text = await (await request.get(url)).text()
  expect(text).toContain('into main')
  expect(text).toContain('blastmap/fix-')
  await expect(page.getByText(/1 line, approved by dev-amir/)).toBeVisible()
})

test('the review queue starts with the pull request that adds the most risk', async ({ page, request }) => {
  await login(page, 'dev-amir')
  await page.getByRole('link', { name: 'Reviews' }).click()
  const rows = page.getByRole('list', { name: 'Pull requests' }).getByRole('button')
  // Six from the demo org and one from the test before.
  await expect(async () => {
    await page.reload()
    await expect(rows).toHaveCount(7, { timeout: 500 })
  }).toPass({ timeout: 15_000 })
  await expect(rows.first()).toContainText('Notify Slack after a deploy')
  await expect(rows.first()).toContainText('Waiting for reviewer (dev-bea)')
  await rows.first().click()
  await expect(page.getByText('random-dev/slack-notify@main runs in a job that receives CLOUD_KEY')).toBeVisible()
  await expect(page.getByRole('list', { name: 'Attack path' })).toContainText('production')

  await request.post(`${process.env.E2E_GITHUB}/_demo/stranger`)
  await expect(async () => {
    await page.reload()
    await expect(rows.first()).toContainText('Build a preview of each pull request', { timeout: 500 })
  }).toPass({ timeout: 15_000 })
  // Not critical: since December 2026 GitHub blocks this event by default, so the path is inferred.
  await expect(rows.first()).toContainText('high64')
  await rows.first().click()
  await expect(page.getByText('From the fork eve/docs.')).toBeVisible()
  await expect(page.getByRole('list', { name: 'Attack path' })).toContainText('SLACK_TOKEN')
  await page.getByRole('button', { name: /^CI 1/ }).click()
  await expect(rows).toHaveCount(1)
  // The queue says nothing about the default branch, so nothing changes there.
  await page.getByRole('link', { name: 'Findings' }).click()
  await expect(page.getByText('preview.yml')).toHaveCount(0)
})

test('it works on a phone', async ({ page }) => {
  // 320 is the narrowest width that WCAG asks for. It also leaves room for the wider fonts of other systems.
  await page.setViewportSize({ width: 320, height: 700 })
  await login(page, 'olivia')
  const pages = { Findings: 'Findings', Explore: 'Explore', Reviews: 'Review queue', Fixes: 'Fixes', Coverage: 'Coverage', 'Rule playground': 'Rule playground' }
  for (const [link, heading] of Object.entries(pages)) {
    await page.getByRole('link', { name: link }).click()
    // Without the name this also matches the page before, and an empty page is never too wide.
    await expect(page.getByRole('heading', { level: 1, name: heading, exact: true })).toBeVisible()
    await page.waitForLoadState('networkidle')
    await expect(page.getByRole('status')).toHaveCount(0)
    const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
    expect.soft(wide, `${link} scrolls sideways`).toBeLessThanOrEqual(0)
  }
})
