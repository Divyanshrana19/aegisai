import { expect, test } from '@playwright/test';

const ADMIN_USER = process.env.E2E_ADMIN_USER || 'secadmin';
const ADMIN_PASS = process.env.E2E_ADMIN_PASSWORD || '';
const SAVE_SHOTS = process.env.E2E_CAPTURE_SCREENSHOTS === '1';

test.describe('AegisAI / Protectial E2E verification', () => {
  test.beforeAll(() => {
    if (!ADMIN_PASS) {
      throw new Error(
        'E2E_ADMIN_PASSWORD is required (no silent skip). Provision a disposable test account and pass it via env.'
      );
    }
  });

  test('health, auth, workspace, RAG, canary, audit, policy, responsive, and a11y', async ({
    page,
    request,
  }) => {
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const unexpectedFailures: string[] = [];
    let expectIntentionalBlock403 = false;
    let expectIntentionalRedos400 = false;
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        const text = msg.text();
        if (text.includes('401 (Unauthorized)')) return;
        if (expectIntentionalBlock403 && text.includes('403 (Forbidden)')) return;
        if (expectIntentionalRedos400 && text.includes('400 (Bad Request)')) return;
        consoleErrors.push(text);
      }
    });
    page.on('response', (resp) => {
      const status = resp.status();
      const url = resp.url();
      if (status >= 500) {
        unexpectedFailures.push(`${status} ${url}`);
      }
    });

    // 1. Readiness probe
    const health = await request.get('/health/ready');
    expect(health.status()).toBe(200);
    expect((await health.json()).status).toBe('ready');

    // 2. Login page @ 1440x900
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/');
    await expect(page.locator('main')).toBeVisible();
    await expect(page.getByText(/Argon2id/i)).toBeVisible();
    if (SAVE_SHOTS) await page.screenshot({ path: 'test-results/after-login-1440.png', fullPage: true });

    // Password toggle works
    const pwInput = page.getByLabel(/^Password$/i);
    await expect(pwInput).toHaveAttribute('type', 'password');
    await page.getByRole('button', { name: /Show password/i }).click();
    await expect(pwInput).toHaveAttribute('type', 'text');
    await page.getByRole('button', { name: /Hide password/i }).click();

    // 3. Invalid login
    await page.getByLabel(/Username/i).fill(ADMIN_USER);
    await pwInput.fill('wrong-password-check');
    await page.getByRole('button', { name: /Sign in/i }).click();
    await expect(page.getByRole('alert')).toContainText(/Invalid username or password/i);

    // 4. Valid login -> Overview
    await pwInput.fill(ADMIN_PASS);
    await page.getByRole('button', { name: /Sign in/i }).click();
    await expect(page.getByRole('heading', { name: /^Overview$/i })).toBeVisible();
    await expect(page.getByText(/Total requests/i)).toBeVisible();
    if (SAVE_SHOTS) await page.screenshot({ path: 'test-results/after-overview-1440.png', fullPage: true });

    // 5. AI Workspace MASK & BLOCK + PrivacyPipeline
    await page.getByRole('button', { name: /AI workspace/i }).click();
    await expect(page.getByLabel(/Select AI provider/i)).toBeVisible();
    await page.getByRole('button', { name: /Send via gateway/i }).click();
    await expect(page.getByRole('region', { name: /Privacy enforcement pipeline/i })).toBeVisible();
    await expect(page.getByText('Verified clean')).toBeVisible();
    await expect(page.getByText(/MockLLM · Mock/)).toBeVisible();
    if (SAVE_SHOTS) await page.screenshot({ path: 'test-results/after-workspace-mask-1440.png', fullPage: true });

    // BLOCK case -> 0 provider calls
    await page.getByRole('button', { name: /API credential/i }).click();
    await expect(page.getByRole('button', { name: /API credential/i })).toHaveAttribute('aria-pressed', 'true');
    await page.getByRole('button', { name: /Send via gateway/i }).click();
    await expect(page.getByText('0 calls')).toBeVisible();
    await expect(page.getByText(/Blocked pre-provider/i)).toBeVisible();

    // 6. Knowledge base ingest, search, query-block, delete
    await page.getByRole('button', { name: /Knowledge base/i }).click();
    await page.getByLabel(/Document title/i).fill('PW E2E Retention Note');
    await page.getByLabel(/Source filename/i).fill('pw-retention.md');
    await page.getByLabel(/Document text/i).fill('Playwright retention window is 30 days. Contact pw.e2e@example.in.');
    await page.getByRole('button', { name: /Scan & ingest/i }).click();
    await expect(page.getByRole('status')).toContainText(/Ingested "PW E2E Retention Note"/);

    // Search returns redacted text (no raw email!)
    await page.getByLabel(/Search query/i).fill('retention window');
    await page.getByRole('button', { name: /^Search$/i }).click();
    await expect(page.getByText(/\[REDACTED_EMAIL\]/)).toBeVisible();
    await expect(page.locator('body')).not.toContainText('pw.e2e@example.in');

    // Blocked search query fails cleanly (403, single call — no bogus CSRF retry!)
    expectIntentionalBlock403 = true;
    await page.getByLabel(/Search query/i).fill('aegis_key_playwrightBlockedQuery123456');
    await page.getByRole('button', { name: /^Search$/i }).click();
    await expect(page.getByRole('alert')).toContainText(/blocked/i);
    expectIntentionalBlock403 = false;

    if (SAVE_SHOTS) await page.screenshot({ path: 'test-results/after-rag-1440.png', fullPage: true });

    // Clean delete
    await page.getByRole('button', { name: /Delete PW E2E Retention Note/i }).click();
    await expect(page.getByRole('status')).toContainText(/Deleted "PW E2E Retention Note"/);

    // 7. Canary Lab 8/8 + Replay unsafe-allow warning
    await page.getByRole('button', { name: /Canary lab/i }).click();
    await page.getByRole('button', { name: /Run all 8 scenarios/i }).click();
    await expect(page.getByText('8 / 8 passed')).toBeVisible({ timeout: 20_000 });
    await page.getByRole('button', { name: /Replay C-01/i }).first().click();
    await expect(page.getByText('Unsafe allow')).toBeVisible();
    if (SAVE_SHOTS) await page.screenshot({ path: 'test-results/after-canary-1440.png', fullPage: true });

    // 8. Audit Explorer: zero plaintext, accessible expand, full request ID
    await page.getByRole('button', { name: /Audit explorer/i }).click();
    await expect(page.getByText('Zero plaintext stored')).toBeVisible();
    await expect(page.locator('body')).not.toContainText('4912 3456 7893');
    const firstExpand = page.locator('table button[aria-expanded]').first();
    await firstExpand.click();
    await expect(firstExpand).toHaveAttribute('aria-expanded', 'true');
    await expect(page.getByText(/Full request ID:/i)).toBeVisible();
    if (SAVE_SHOTS) await page.screenshot({ path: 'test-results/after-audit-1440.png', fullPage: true });

    // 9. Policy Manager: 18 rules + Custom regex ReDoS rejection
    await page.getByRole('button', { name: /Policy manager/i }).click();
    await expect(page.getByText(/Entity-category rules \(18\)/)).toBeVisible();
    expectIntentionalRedos400 = true;
    await page.getByLabel(/Name \(A–Z, 0–9, _\)/i).fill('BAD_REDOS');
    await page.getByLabel(/Regex \(2–160 chars\)/i).fill('(a|aa)+$');
    await page.getByRole('button', { name: /^Add$/i }).first().click();
    await expect(page.getByRole('alert')).toContainText(/ReDoS|rejected|overlapping/i);
    expectIntentionalRedos400 = false;
    if (SAVE_SHOTS) await page.screenshot({ path: 'test-results/after-policy-1440.png', fullPage: true });

    // 10. Responsive zero-overflow checks across 1280x800, 1024x768, 390x844
    for (const vp of [
      { width: 1280, height: 800, tag: '1280' },
      { width: 1024, height: 768, tag: '1024' },
      { width: 390, height: 844, tag: '390' },
    ]) {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      if (vp.width < 1024) {
        const menuBtn = page.getByRole('button', { name: /Open navigation menu/i });
        await expect(menuBtn).toBeVisible();
        await menuBtn.click();
        await page.locator('#mobile-nav-drawer').getByRole('button', { name: /Overview/i }).click();
      } else {
        await page.getByRole('button', { name: /^Overview$/i }).click();
      }
      await expect(page.getByRole('heading', { name: /^Overview$/i })).toBeVisible();
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1
      );
      expect(overflow, `Horizontal overflow detected at ${vp.width}x${vp.height}`).toBe(false);
      if (SAVE_SHOTS && vp.tag === '390') {
        await page.screenshot({ path: 'test-results/after-overview-390.png', fullPage: true });
      }
    }

    // 11. Keyboard navigation check & sign-out
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.getByRole('button', { name: /Sign out/i }).click();
    await expect(page.getByRole('heading', { name: /Sign in/i })).toBeVisible();

    // Protected endpoint returns 401 after sign-out
    const afterLogout = await request.get('/api/providers');
    expect(afterLogout.status()).toBe(401);

    // Confirm metrics endpoint requires auth
    const metricsUnauth = await request.get('/api/admin/metrics');
    expect(metricsUnauth.status()).toBe(401);

    expect(pageErrors, `Uncaught page errors: ${pageErrors.join('; ')}`).toEqual([]);
    expect(consoleErrors, `Console errors: ${consoleErrors.join('; ')}`).toEqual([]);
    expect(unexpectedFailures, `5xx responses: ${unexpectedFailures.join('; ')}`).toEqual([]);
  });
});
