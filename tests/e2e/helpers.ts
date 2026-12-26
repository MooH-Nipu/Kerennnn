import { test as base, expect, type BrowserContext, type Page } from '@playwright/test';

// A full browser suite shares one source IP. Respect the application's request
// budget so fast navigation checks do not turn into unrelated login failures.
export const test = base.extend<{ serverRequestBudget: void }>({
  serverRequestBudget: [async ({ request }, use) => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const response = await request.get('/api/health');
      const headers = response.headers();
      const reset = Number(headers['x-ratelimit-reset']);
      const remaining = Number(headers['x-ratelimit-remaining']);
      if (!Number.isFinite(reset) || reset <= 0 || !Number.isFinite(remaining) || remaining >= 25) break;
      const delay = Math.max(0, reset * 1000 - Date.now()) + 1000;
      if (delay > 65_000) throw new Error('Server returned an invalid request-budget reset time.');
      console.log(`Waiting ${Math.ceil(delay / 1000)}s for the server request budget.`);
      await new Promise(resolve => setTimeout(resolve, delay));
    }
    await use();
  }, { auto: true, timeout: 90_000 }],
});

export async function login(page: Page, username: string, password: string) {
  await page.goto('/');
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('button', { name: 'Logout' })).toBeVisible();
}

export async function installSession(context: BrowserContext, baseURL: string, token: string) {
  await context.addCookies([{ name: 'soc_session', value: token, url: baseURL, httpOnly: true, sameSite: 'Lax' }]);
}

export async function installEnvSession(context: BrowserContext, baseURL: string, role: string) {
  await installSession(context, baseURL, requiredEnv(`E2E_AUTO_${role.toUpperCase()}_SESSION_TOKEN`));
}

export async function expectNoHorizontalOverflow(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
}

export async function dismissUpdateToast(page: Page) {
  const button = page.getByRole('button', { name: 'Got it', exact: true });
  if (await button.waitFor({ state: 'visible', timeout: 1500 }).then(() => true).catch(() => false)) await button.click();
}

export async function stubTeamFilterReads(
  page: Page,
  onRequest?: (headers: Record<string, string>) => void,
) {
  await page.route('**/api/v1/team-filter*', async route => {
    const request = route.request();
    if (request.method() !== 'GET') return route.fallback();
    const headers = request.headers();
    onRequest?.(headers);
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({
        success: true,
        team_context: headers['x-team-context'],
        client_context: headers['x-client-context'] || null,
        items: [],
        total_records: 0,
        request_id: 'e2e-read-stub',
      }),
    });
  });
}

export function requiredEnv(name: string) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required. Run the matching npm E2E script.`);
  return value;
}
