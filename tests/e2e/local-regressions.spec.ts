import { test, expect, type Page } from '@playwright/test';

async function stubApp(page: Page, options: { providerFailure?: boolean; historyOutage?: () => boolean; abuseScore?: number } = {}) {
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
      case '/api/correlate': {
        const score = options.abuseScore;
        body = score === undefined ? { confidence: null, sources: [] } : {
          confidence: score >= 50 ? 70 : score >= 35 ? 40 : score > 15 ? 15 : 0,
          sources: [{ source: 'AbuseIPDB', score, verdict: score >= 50 ? 'malicious' : score >= 35 ? 'suspicious' : score > 15 ? 'lowrisk' : 'clean' }],
        };
        break;
      }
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

for (const [score, label, chip] of [[0, 'CLEAN', 'Clean'], [15, 'CLEAN', 'Clean'], [16, 'LOW RISK', 'Low Risk'], [35, 'SUSPICIOUS', 'Suspicious'], [50, 'MALICIOUS', 'Malicious']] as const) {
  test(`AbuseIPDB ${score}% displays ${label} and follows its verdict filter during a VT outage`, async ({ page }) => {
    await stubApp(page, { providerFailure: true, abuseScore: score });
    await page.goto('/');
    await scan(page);
    await expect(page.locator('.verdict', { hasText: label })).toBeVisible();
    await page.getByRole('button', { name: 'Expand scan result', exact: true }).click();
    await expect(page.locator('.source-verdict', { hasText: label })).toBeVisible();
    await page.getByRole('button', { name: chip, exact: true }).click();
    await expect(page.locator('.vt-ioc-val', { hasText: '8.8.8.8' })).toHaveCount(0);
  });

  test(`saved result details accept current scoring and display AbuseIPDB ${score}% as ${label}`, async ({ page }) => {
    await stubApp(page);
    await page.route('**/api/ip-cache/by-id?*', route => route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ item: {
        ip: '8.8.8.8', ioc_type: 'ip', vt_stats: {}, vt_payload: {},
        corr_confidence: score >= 50 ? 70 : score >= 35 ? 40 : score > 15 ? 15 : 0,
        corr_payload: {
          verdict: label, scoring: { version: 7 },
          sources: [{ source: 'AbuseIPDB', score, verdict: score >= 50 ? 'malicious' : score >= 35 ? 'suspicious' : score > 15 ? 'lowrisk' : 'clean' }],
        },
        first_scanned_at: new Date().toISOString(),
      } }),
    }));
    await page.goto('/result/current-policy');
    await expect(page.locator('.vt-card-header .verdict')).toHaveText(`● ${label}`);
    await expect(page.getByText(/Stale scoring methodology/)).toHaveCount(0);
  });
}

test('saved result details require a rescan for the previous scoring policy', async ({ page }) => {
  await stubApp(page);
  await page.route('**/api/ip-cache/by-id?*', route => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify({ item: {
      ip: '8.8.8.8', ioc_type: 'ip', vt_stats: {}, vt_payload: {}, corr_confidence: 15,
      corr_payload: { confidence: 15, verdict: 'LOW RISK', scoring: { version: 6 }, sources: [{ source: 'AbuseIPDB', score: 15, verdict: 'lowrisk' }] },
      first_scanned_at: new Date().toISOString(),
    } }),
  }));
  await page.goto('/result/previous-policy');
  await expect(page.locator('.vt-card-header .verdict')).toHaveText('● UNKNOWN');
  await expect(page.getByText(/Stale scoring methodology/)).toBeVisible();
});
