import { test, expect, type Page } from '@playwright/test';

async function stubApp(page: Page, options: { providerFailure?: boolean; historyOutage?: () => boolean } = {}) {
  const state = { vtCalls: 0, historyWrites: 0 };
  await page.route('**/api/**', async route => {
    const request = route.request();
    const url = new URL(request.url());
    let status = 200;
    let body: unknown;
    switch (url.pathname) {
      case '/api/auth/me': body = { ok: true, role: 'l1', username: 'local-test', teamAccess: [], assignedTeam: null, allowedTeams: [], canSwitchTeam: false }; break;
      case '/api/user-prefs': body = { hidden_tabs: [], nav_tutorial_dismissed: true }; break;
      case '/api/scan-history':
        if (request.method() === 'POST') {
          state.historyWrites++;
          if (options.historyOutage?.()) { status = 503; body = { error: 'Simulated outage' }; }
          else body = { entry: { ...request.postDataJSON(), id: `history-${state.historyWrites}`, created_at: new Date().toISOString() } };
        } else body = { entries: [] };
        break;
      case '/api/vt':
        if (url.searchParams.get('health') === '1') body = { availableKeys: 100 };
        else {
          state.vtCalls++;
          if (options.providerFailure) { status = 503; body = { error: { code: 'VT_CREDENTIALS_INVALID', message: 'Provider credentials unavailable' } }; }
          else body = { data: { attributes: { last_analysis_stats: { harmless: 80, malicious: state.vtCalls > 1 ? 8 : 0, undetected: 10 } } } };
        }
        break;
      case '/api/correlate': body = { confidence: null, sources: [] }; break;
      default: throw new Error(`Unexpected API request ${request.method()} ${url.pathname}`);
    }
    await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
  });
  return state;
}

async function scan(page: Page) {
  await page.getByRole('button', { name: /^(IoC Scan|IOC Review)$/ }).click();
  await page.getByLabel(/IOC — one per line/i).fill('8.8.8.8');
  await page.getByRole('button', { name: 'Scan 1', exact: true }).click();
  await expect(page.getByText(/Scan complete/)).toBeVisible();
}

test('provider credential errors keep the analyst signed in', async ({ page }) => {
  await stubApp(page, { providerFailure: true });
  await page.goto('/');
  await scan(page);
  await expect(page.getByRole('button', { name: 'Logout', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Expand scan result', exact: true }).click();
  await expect(page.getByText('Provider credentials unavailable')).toBeVisible();
});

test('a second scan replaces the previous VT result with current server evidence', async ({ page }) => {
  const state = await stubApp(page);
  await page.goto('/');
  await scan(page);
  await expect(page.locator('.verdict', { hasText: 'MALICIOUS' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Scan 1', exact: true }).click();
  await expect.poll(() => state.vtCalls).toBe(2);
  await expect(page.locator('.verdict', { hasText: 'MALICIOUS' })).toBeVisible();
});

test('an offline history entry survives a failed import and retries after reload', async ({ page }) => {
  let outage = true;
  const state = await stubApp(page, { historyOutage: () => outage });
  await page.addInitScript(() => {
    if (localStorage.getItem('regression-history-seeded')) return;
    localStorage.setItem('regression-history-seeded', '1');
    localStorage.setItem('socToolboxScanHistory', JSON.stringify([{ id: 'offline-entry', ts: new Date().toISOString(), input: 'offline.example.com', count: 0, items: [] }]));
  });
  await page.goto('/');
  await page.getByRole('button', { name: 'History', exact: true }).click();
  await expect.poll(() => state.historyWrites).toBeGreaterThan(0);
  expect(await page.evaluate(() => localStorage.getItem('socToolboxScanHistory'))).toContain('offline.example.com');
  outage = false;
  await page.reload();
  await page.getByRole('button', { name: 'History', exact: true }).click();
  await expect.poll(() => page.evaluate(() => localStorage.getItem('socToolboxScanHistory'))).toBeNull();
  expect(await page.evaluate(() => localStorage.getItem('socToolboxScanHistoryImported'))).toBe('1');
});
