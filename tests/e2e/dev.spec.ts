import { test, expect } from '@playwright/test';
import { expectNoHorizontalOverflow, installEnvSession, installSession, login, requiredEnv, stubTeamFilterReads } from './helpers';

const password = () => requiredEnv('E2E_AUTO_PASSWORD');

test('L1 receives global utilities without admin or team access', async ({ page }) => {
  await login(page, requiredEnv('E2E_AUTO_L1_USERNAME'), password());
  for (const name of ['Formatter', 'Merger', 'JSON', 'Daily EOD', 'CVE Lookup', 'ATT&CK']) {
    await expect(page.getByRole('button', { name, exact: true })).toBeVisible();
  }
  await expect(page.getByRole('button', { name: 'Dashboard', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Users', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Team Filter', exact: true })).toHaveCount(0);
});

test('synthetic dual-team L1 can switch PAC and CHARLIE', async ({ page, context, baseURL }) => {
  await stubTeamFilterReads(page);
  await installEnvSession(context, baseURL!, 'dual');
  await page.goto('/');
  await page.getByLabel('Settings').click();
  const team = page.getByLabel('Active Team Filter context');
  await expect(team.locator('option')).toHaveText(['PAC', 'CHARLIE']);
  await team.selectOption('CHARLIE');
  await page.getByRole('button', { name: 'Team Filter', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'CHARLIE Filter' })).toBeVisible();
});

test('Charlie uses named client scope and never GENERAL / Legacy List', async ({ page, context, baseURL }) => {
  const requests: Array<{ team?: string; client?: string }> = [];
  await stubTeamFilterReads(page, headers => requests.push({
    team: headers['x-team-context'],
    client: headers['x-client-context'],
  }));
  await installEnvSession(context, baseURL!, 'admin');
  await page.goto('/');
  await page.getByLabel('Settings').click();
  await page.getByLabel('Active Team Filter context').selectOption('CHARLIE');
  await page.getByRole('button', { name: 'Team Filter', exact: true }).click();
  const clients = page.getByLabel('Charlie client filter');
  await expect(clients).toBeVisible();
  const labels = await clients.locator('option').allTextContents();
  expect(labels.some(label => /general|legacy/i.test(label))).toBe(false);
  const selected = await clients.inputValue();
  expect(selected).not.toBe('');
  await expect.poll(() => requests.some(request => request.team === 'CHARLIE' && request.client === selected)).toBe(true);
  expect(requests.some(request => request.team === 'CHARLIE' && !request.client)).toBe(false);
  await expectNoHorizontalOverflow(page);
});

test('a 401 on a data request returns the user to the login screen', async ({ page, context, baseURL }) => {
  await installEnvSession(context, baseURL!, 'admin');
  // The session check itself still succeeds; only the dashboard's data request
  // is rejected, so this exercises the apiFetch 401 hook rather than checkAuth.
  await page.route('**/api/admin/usage*', route => route.fulfill({
    status: 401,
    contentType: 'application/json',
    body: JSON.stringify({ error: 'Session expired. Please sign in again.', reason: 'expired' }),
  }));
  await page.goto('/');
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible({ timeout: 15000 });
  await expect(page.getByText(/session ended automatically/i)).toBeVisible({ timeout: 15000 });
});

test('a revoked cookie on load lands on the login screen with the expiry notice', async ({ page, context, baseURL }) => {
  await installSession(context, baseURL!, 'revoked.session.token');
  await page.goto('/');
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible({ timeout: 15000 });
  await expect(page.getByText(/session ended automatically/i)).toBeVisible({ timeout: 15000 });
});

test('a cold visit with no session is not told its session ended', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
  await expect(page.getByText(/session ended automatically/i)).toHaveCount(0);
});

test('a rejected login stays on the form and is not reported as an expiry', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Username').fill(requiredEnv('E2E_AUTO_L1_USERNAME'));
  await page.getByLabel('Password').fill('wrong-password-for-e2e');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.locator('.login-error')).toBeVisible();
  await expect(page.getByText(/session ended automatically/i)).toHaveCount(0);
});
