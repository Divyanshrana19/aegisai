import { expect, test } from '@playwright/test';

// Requires local stack running at E2E_BASE_URL (default http://127.0.0.1:5173)
// and E2E_ADMIN_USER / E2E_ADMIN_PASSWORD configured via environment (never hardcoded secrets).
const ADMIN_USER = process.env.E2E_ADMIN_USER || 'secadmin';
const ADMIN_PASS = process.env.E2E_ADMIN_PASSWORD || '';

test.describe('AegisAI / Protectial E2E workflows', () => {
  test.skip(!ADMIN_PASS, 'Set E2E_ADMIN_PASSWORD in environment to run authenticated Playwright E2E checks.');

  test('health, login, workspace mock mask/block, RAG, policy, audit, canary', async ({ page, request }) => {
    const health = await request.get('/health/ready');
    expect(health.status()).toBe(200);
    expect((await health.json()).status).toBe('ready');

    await page.goto('/');
    await expect(page.getByText(/Argon2id/i)).toBeVisible();

    // Invalid login
    await page.getByLabel(/Username/i).fill(ADMIN_USER);
    await page.getByLabel(/Password/i).fill('wrong-password-check');
    await page.getByRole('button', { name: /Sign in/i }).click();
    await expect(page.getByText(/Invalid username or password/i)).toBeVisible();

    // Valid admin login
    await page.getByLabel(/Password/i).fill(ADMIN_PASS);
    await page.getByRole('button', { name: /Sign in/i }).click();
    await expect(page.getByRole('heading', { name: /Canary leakage lab/i })).toBeVisible();

    // Run all 8 canary scenarios
    await page.getByRole('button', { name: /Run all 8 scenarios/i }).click();
    await expect(page.getByText('8 / 8 passed')).toBeVisible({ timeout: 15_000 });

    // AI Workspace MASK & BLOCK (verify MOCK label & zero calls on BLOCK)
    await page.getByRole('button', { name: /AI workspace/i }).click();
    await page.getByRole('button', { name: /Send via gateway/i }).click();
    await expect(page.getByText(/EGRESS_VERIFIED_CLEAN/)).toBeVisible();
    await expect(page.getByText(/MOCK_LLM · MOCK/)).toBeVisible();

    await page.getByRole('button', { name: /API credential/i }).click();
    await page.getByRole('button', { name: /Send via gateway/i }).click();
    await expect(page.getByText(/Provider skipped \(0 calls\)/)).toBeVisible();

    // Knowledge base (RAG) ingest & delete
    await page.getByRole('button', { name: /Knowledge base/i }).click();
    await page.getByPlaceholder('Title').fill('PW E2E Doc');
    await page.getByPlaceholder(/Paste TXT or Markdown/).fill('Playwright test doc contact pw@example.in');
    await page.getByRole('button', { name: /Scan & ingest/i }).click();
    await expect(page.getByText(/Ingested "PW E2E Doc"/)).toBeVisible();
    await page.getByRole('button', { name: /Delete/i }).first().click();

    // Audit Explorer metadata check
    await page.getByRole('button', { name: /Audit explorer/i }).click();
    await expect(page.getByText('Zero plaintext stored')).toBeVisible();
    await expect(page.locator('body')).not.toContainText('4912 3456 7893');

    // Policy Manager live render
    await page.getByRole('button', { name: /Policy manager/i }).click();
    await expect(page.getByText(/Entity-category rules \(18\)/)).toBeVisible();

    // Sign out
    await page.getByRole('button', { name: /Sign out/i }).click();
    await expect(page.getByRole('heading', { name: /Sign in/i })).toBeVisible();
  });
});
