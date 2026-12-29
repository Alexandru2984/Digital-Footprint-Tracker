import { expect, test } from '@playwright/test';
import { mockAPI } from './fixtures.mjs';

/** With its button where there is one, otherwise with the shortcut. */
async function openCommandPalette(page) {
    const button = page.locator('#cmd-palette-open-btn');
    if (await button.isVisible()) await button.click();
    else await page.keyboard.press('Control+k');
}

test('skip navigation and keyboard-help dialog preserve keyboard focus', async ({ page }) => {
    await mockAPI(page);
    await page.goto('/', { waitUntil: 'networkidle' });

    await page.keyboard.press('Tab');
    const skipLink = page.getByRole('link', { name: 'Skip to main content' });
    await expect(skipLink).toBeFocused();
    await expect(skipLink).toBeVisible();
    await page.keyboard.press('Enter');
    await expect(page.locator('#main-content')).toBeFocused();

    const trigger = page.locator('#kbd-help-trigger');
    // Phones have no button for it; the shortcut works everywhere.
    const hasButton = await trigger.isVisible();
    if (hasButton) await trigger.focus();
    await page.keyboard.press(hasButton ? 'Enter' : '?');
    const dialog = page.getByRole('dialog', { name: 'Keyboard Shortcuts' });
    await expect(dialog).toBeVisible();
    await expect(page.locator('#kbd-help-close')).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(page.locator('#kbd-help-close')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(dialog).toBeHidden();
    if (hasButton) await expect(trigger).toBeFocused();
});

test('mobile menu has accurate expanded state and Escape behavior', async ({ page }, testInfo) => {
    test.skip((testInfo.project.use.viewport?.width || 1000) >= 768, 'mobile menu only');
    await mockAPI(page);
    await page.goto('/', { waitUntil: 'networkidle' });

    const button = page.locator('#hamburger-btn');
    await expect(button).toBeVisible();
    await expect(button).toHaveAttribute('aria-expanded', 'false');
    await button.focus();
    await page.keyboard.press('Enter');
    await expect(button).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('#auth-widget')).toHaveClass(/mobile-open/);
    await page.keyboard.press('Escape');
    await expect(button).toHaveAttribute('aria-expanded', 'false');
});

test('production CSP permits tracked scripts and blocks injected inline code', async ({ page }) => {
    await page.addInitScript(() => {
        window.__cspViolations = [];
        document.addEventListener('securitypolicyviolation', event => {
            window.__cspViolations.push({ directive: event.effectiveDirective, blockedURI: event.blockedURI });
        });
    });
    await mockAPI(page);
    const response = await page.goto('/', { waitUntil: 'networkidle' });
    const csp = (await response.allHeaders())['content-security-policy'];
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain("script-src 'self' 'unsafe-inline'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(await page.evaluate(() => window.__cspViolations)).toEqual([]);

    const executed = await page.evaluate(() => {
        const script = document.createElement('script');
        script.textContent = 'window.__unapprovedInlineScript = true';
        document.head.appendChild(script);
        return Boolean(window.__unapprovedInlineScript);
    });
    expect(executed).toBe(false);
    await expect.poll(() => page.evaluate(() => window.__cspViolations.length)).toBeGreaterThan(0);
    expect(await page.evaluate(() => window.__cspViolations.some(item => item.directive.startsWith('script-src')))).toBe(true);
});

test('reduced-motion users receive effectively static transitions and animations', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await mockAPI(page);
    await page.goto('/', { waitUntil: 'networkidle' });

    const motion = await page.evaluate(() => {
        const body = getComputedStyle(document.body);
        const scanLine = getComputedStyle(document.querySelector('.scan-line'));
        return {
            bodyTransitionMs: parseFloat(body.transitionDuration) * 1000,
            scanAnimationMs: parseFloat(scanLine.animationDuration) * 1000,
            scrollBehavior: getComputedStyle(document.documentElement).scrollBehavior,
        };
    });
    expect(motion.bodyTransitionMs).toBeLessThanOrEqual(1);
    expect(motion.scanAnimationMs).toBeLessThanOrEqual(1);
    expect(motion.scrollBehavior).toBe('auto');
});

test('admin audit and notification payloads render as text, never markup', async ({ page }) => {
    const fixture = await mockAPI(page, { authenticated: true, admin: true });
    await page.goto('/admin.html', { waitUntil: 'networkidle' });
    await page.locator('#load-audit-btn').click();
    await expect(page.locator('#audit-log-container')).toContainText(fixture.malicious);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);

    await page.goto('/', { waitUntil: 'networkidle' });
    await expect(page.locator('#notif-list')).toContainText(fixture.malicious);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);
});

test('admin exposes signed audit verification without leaking ledger payloads', async ({ page }) => {
    await mockAPI(page, { authenticated: true, admin: true });
    await page.goto('/admin.html', { waitUntil: 'networkidle' });
    const status = page.locator('#audit-integrity-status');
    await expect(status).toContainText('Valid signed ledger');
    await expect(status).toContainText('12 events');
    await expect(status).toContainText('browser-test');
    await expect(status).not.toContainText('headHash');
});

test('admin shows plugin health and top plugins as text, and a populated chart does not stop the page', async ({ page }) => {
    const fixture = await mockAPI(page, { authenticated: true, admin: true });
    const errors = [];
    page.on('pageerror', error => errors.push(String(error)));
    await page.goto('/admin.html', { waitUntil: 'networkidle' });

    await expect(page.locator('#plugin-health-summary')).toHaveText('1 failing · 0 degraded · 1 healthy · 1 not run since restart · 1 canary failing · 1 not configured (missing API key)');
    const rows = page.locator('#plugin-health-container tbody tr:not(.js-plugin-note)');
    await expect(rows).toHaveCount(3);
    const note = page.locator('#plugin-health-container .js-plugin-note');
    await expect(note).toHaveCount(1);
    await expect(note).toHaveText(`Site audit: 1 of 400 sites cannot find their known account, left out of the sweep: ${fixture.malicious}`);
    await expect(rows.nth(0)).toContainText(fixture.malicious);
    await expect(rows.nth(0)).toContainText('3 / 3');
    await expect(rows.nth(0)).toContainText('failing · 2 skipped · next probe');
    await expect(rows.nth(1)).not.toContainText('skipped');
    await expect(rows.nth(0)).toContainText('FAILED (');
    await expect(rows.nth(1)).toContainText('passed ·');
    await expect(rows.nth(2)).toContainText('not configured');
    await expect(rows.nth(1)).toContainText('healthy');
    await expect(page.locator('#top-plugins-chart svg text').first()).toHaveText(/^<img data-browser-/);
    await expect(page.locator('#audit-integrity-status')).toContainText('Valid signed ledger');
    await expect(page.locator('#third-party-total')).toHaveText('31 scans of unproven targets in the last 24 hours');
    const leaders = page.locator('#third-party-container .js-third-party-row');
    await expect(leaders).toHaveCount(2);
    await expect(leaders.nth(0)).toContainText(fixture.malicious);
    await expect(leaders.nth(0).locator('td').nth(1)).toHaveClass(/text-red-400/);
    await expect(leaders.nth(1).locator('td').nth(1)).not.toHaveClass(/text-red-400/);

    expect(errors).toEqual([]);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);
});

test('a shared report shows its results and names the sources that were not checked', async ({ page }) => {
    const fixture = await mockAPI(page);
    const requested = [];
    page.on('request', request => requested.push(new URL(request.url()).pathname));
    await page.goto('/share#' + 'A'.repeat(32), { waitUntil: 'networkidle' });

    await expect(page.locator('#results-grid > *')).toHaveCount(2);
    await expect(page.locator('#results-grid')).toContainText('GitHub account found.');
    const note = page.locator('#unavailable-sources-note');
    await expect(note).toBeVisible();
    await expect(note).toContainText('Not checked — source temporarily unavailable: Reddit');
    await expect(note).toContainText(fixture.malicious);

    expect(requested.some(path => path.includes('undefined')), requested.join('\n')).toBe(false);
    const history = await page.evaluate(() => localStorage.getItem('dft_history'));
    expect(history || '').not.toContain('00000000-0000-4000-8000-0000000000aa');
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);
});

test('the graph tab draws how identifiers connect, coloured by strength', async ({ page }) => {
    const fixture = await mockAPI(page);
    await page.goto('/?scan=00000000-0000-4000-8000-0000000000bb', { waitUntil: 'networkidle' });
    await page.locator('#tab-graph').click();

    const svg = page.locator('#social-graph-svg');
    await expect(svg.locator('.js-node')).toHaveCount(6);
    await expect(svg.locator('.js-link-verified')).toHaveCount(2);
    await expect(svg.locator('.js-link-inferred')).toHaveCount(1);
    await expect(svg.locator('.js-link-declared')).toHaveCount(1);
    await expect(page.locator('#graph-legend')).toContainText('verified');

    await svg.locator('.js-node', { hasText: 'github: alice' }).click();
    const detail = page.locator('#graph-detail-body');
    await expect(detail).toContainText('Belongs to the target: 98%');
    await expect(detail).toContainText('Via: alice@example.com → github: alice');
    await expect(detail).toContainText('VERIFIED · alice@example.com');
    await expect(detail).toContainText('signs in through GitHub (crates.io)');

    const chips = page.locator('#identity-panel .js-attributions');
    await expect(chips).toContainText('github: alice 98%');
    await expect(chips).toContainText('steam: alice 22%');
    await expect(chips).toContainText(`twitter: ${fixture.malicious} 90%`);

    await page.locator('#graph-mode [data-graph-mode="sources"]').click();
    await expect(page.locator('#graph-legend')).toContainText('Source');
    await expect(svg.locator('.js-node')).toHaveCount(0);
    await page.locator('#graph-mode [data-graph-mode="connections"]').click();
    await expect(svg.locator('.js-node')).toHaveCount(6);

    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);
});

test('timeline evidence is responsive, filterable and rendered only as text', async ({ page }) => {
    const fixture = await mockAPI(page);
    await page.goto('/', { waitUntil: 'networkidle' });
    await page.evaluate(({ malicious }) => {
        document.querySelector('#results-panel').classList.remove('hidden');
        const events = Array.from({ length: 13 }, (_, index) => ({
            date: `20${String(index + 10).padStart(2, '0')}`,
            label: `${malicious} event ${index}`,
            category: index % 2 ? 'account' : 'breach',
            precision: 'year',
            sources: [malicious, 'fixture-source'],
            confidence: 0.85,
            evidenceCount: 2,
            conflicting: index === 0,
            conflictDates: index === 0 ? ['2010', malicious] : [],
        }));
        window.renderIdentity(document.querySelector('#identity-panel'), {
            likelyName: null,
            emails: [], handles: [], confirmedAccounts: [], breaches: [], phones: [],
            exposedIPs: [], exposedServices: [], vulnerabilities: [], exposedDataClasses: [],
            timeline: events,
            timelineSummary: {
                totalEventCount: 13,
                breachRecurrenceCount: 6,
                conflictGroups: 1,
            },
            riskScore: 25,
            riskLevel: 'Low',
            riskFactors: [
                { category: 'breach', label: malicious, points: 20, findings: 1 },
                { category: 'account', label: 'Online accounts', points: 5, findings: 3 },
            ],
            links: [
                { from: 'alice@example.com', to: 'github: alice', kind: 'verified', source: 'GitHub', reason: 'verified email' },
                { from: malicious, to: 'steam: alice', kind: 'inferred', source: malicious, reason: malicious },
            ],
            dossier: {
                headline: `${malicious} — 1 confirmed account; in 215 breaches`,
                confirmed: [{ label: 'github: alice', score: 98 }],
                probable: [{ label: malicious, score: 60 }],
                unconfirmedCount: 4, sites: [], breachCount: 215, latestBreach: '2026',
                sensitiveData: ['Passwords', malicious],
            },
        });
    }, fixture);

    const panel = page.locator('#identity-panel');
    await expect(panel).toBeVisible();
    await expect(panel).toContainText(fixture.malicious);
    const connections = panel.locator('.js-identity-links');
    await expect(connections).toContainText('How these are connected · 1 confirmed, 1 unconfirmed');
    await expect(connections).toContainText('alice@example.com → github: alice verified');
    await expect(connections).toContainText(`${fixture.malicious} → steam: alice inferred`);
    await expect(panel.locator('.js-risk-factors')).toHaveText(
        `Risk made of: ${fixture.malicious} 20 (1 finding) · Online accounts 5 (3 findings)`);
    const dossier = panel.locator('.js-dossier');
    await expect(dossier).toContainText(`${fixture.malicious} — 1 confirmed account; in 215 breaches`);
    await expect(dossier.locator('.js-dossier-tier').first()).toContainText('Confirmed (80%+)github: alice · 98%');
    await expect(dossier).toContainText(`${fixture.malicious} · 60%`);
    await expect(dossier).toContainText('4 more found by name alone (unconfirmed)');
    await expect(dossier).toContainText(`215 breaches, latest 2026; leaked: Passwords, ${fixture.malicious}`);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);

    const years = panel.locator('.js-timeline-year');
    await expect(years).toHaveCount(13);
    await expect(panel.locator('.js-timeline-year[data-year="2010"]')).toHaveAttribute('aria-label', '2010: 1 event, 1 breach');
    await panel.locator('.js-timeline-year[data-year="2011"]').click();
    await expect(panel).toContainText('Showing 1 of 1 from 2011');
    await expect(panel.locator('.js-timeline-year[data-year="2011"]')).toHaveAttribute('aria-pressed', 'true');
    await panel.locator('.js-timeline-year[data-year="2011"]').click();
    await expect(panel).toContainText('Showing 12 of 13');

    const filter = page.getByLabel('Filter timeline by category');
    await filter.selectOption('account');
    await expect(panel).toContainText('Showing 6 of 6');
    // Years with no account event stay as empty, disabled columns.
    await expect(years).toHaveCount(11);
    await expect(panel.locator('.js-timeline-year[data-year="2012"]')).toBeDisabled();
    await filter.selectOption('all');
    const expand = page.getByRole('button', { name: 'Show all loaded' });
    await expand.click();
    await expect(panel).toContainText('Showing 13 of 13');

    const overflow = await page.evaluate(() => {
        const viewportWidth = document.documentElement.clientWidth;
        const rect = document.querySelector('#identity-panel').getBoundingClientRect();
        return rect.left < -1 || rect.right > viewportWidth + 1;
    });
    expect(overflow).toBe(false);
});

test('the surface tab warns about a subdomain that can be taken over, as text', async ({ page }) => {
    const fixture = await mockAPI(page);
    await page.goto('/?scan=00000000-0000-4000-8000-0000000000bb', { waitUntil: 'networkidle' });
    await page.locator('#tab-surface').click();
    const warning = page.locator('#surface-tab-content .js-takeover');
    await expect(warning).toHaveCount(1);
    await expect(warning).toContainText('old.example.com');
    await expect(warning).toContainText('(Azure)');
    await expect(warning).toContainText(fixture.malicious);
    const history = page.locator('#surface-tab-content .js-dns-history');
    await expect(history).toContainText('POSSIBLE ORIGIN BEHIND THE CDN: 203.0.113.9');
    const tenant = page.locator('#surface-tab-content .js-tenant');
    await expect(tenant).toContainText(fixture.malicious);
    await expect(tenant).toContainText('signs in through login.example.com');
    await expect(tenant.locator('.js-tenant-domains')).toContainText('example.net');
    const line = page.locator('#surface-tab-content .js-host-line');
    await expect(line).toHaveText('VPN · ' + fixture.malicious);
    const certified = page.locator('#surface-tab-content .js-shared-cert');
    await expect(certified).toContainText('example-old.com');
    await expect(certified).toContainText(fixture.malicious);
    const tracking = page.locator('#surface-tab-content .js-tracking');
    await expect(tracking).toContainText('Google AdSense pub-1234567890123456');
    await expect(tracking).toContainText('Google Tag Manager GTM-ABC123');
    await expect(tracking).toContainText('IS ALSO ON 2 SITES: LIKELY THE SAME OWNER');
    await expect(tracking.locator('.js-tracking-shared')).toContainText(fixture.malicious);
    const fixes = page.locator('#surface-fixes .js-fix');
    await expect(fixes).toHaveCount(2);
    await expect(fixes.first()).toHaveAttribute('data-priority', 'critical');
    await expect(fixes.first()).toHaveAttribute('open', '');
    await expect(fixes.first()).toContainText('Remove the dangling DNS record for old.example.com');
    await expect(fixes.first().locator('pre')).toContainText('CNAME ' + fixture.malicious);
    await expect(fixes.first().locator('ol li')).toHaveCount(2);
    // An unknown priority is shown as low, never as a class or style the server chose.
    await expect(fixes.nth(1)).toHaveAttribute('data-priority', 'low');
    await expect(fixes.nth(1).locator('summary')).toContainText(fixture.malicious);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);
});

test('d3 and qrcode load only when their feature opens, within the CSP', async ({ page }) => {
    await page.addInitScript(() => {
        window.__cspViolations = [];
        document.addEventListener('securitypolicyviolation', event => {
            window.__cspViolations.push({ directive: event.effectiveDirective, blockedURI: event.blockedURI });
        });
    });
    const requested = [];
    page.on('request', request => requested.push(new URL(request.url()).pathname));
    await mockAPI(page, { authenticated: true });
    await page.route('**/api/auth/2fa/setup', route => route.fulfill({
        status: 200,
        contentType: 'application/json; charset=utf-8',
        body: JSON.stringify({
            secret: 'JBSWY3DPEHPK3PXP',
            otpauthURI: 'otpauth://totp/Browser:browser-tester?secret=JBSWY3DPEHPK3PXP&issuer=Browser',
        }),
    }));

    await page.goto('/', { waitUntil: 'networkidle' });
    expect(requested).not.toContain('/d3.min.js');
    expect(requested).not.toContain('/qrcode.js');
    expect(await page.evaluate(() => typeof window.d3)).toBe('undefined');

    // The real setup handler: it has to fetch qrcode.js before it can draw.
    await page.evaluate(() => document.getElementById('twofa-start-btn').click());
    await expect(page.locator('#twofa-qr svg')).toBeAttached();
    expect(requested.filter(path => path === '/qrcode.js')).toHaveLength(1);

    await page.evaluate(() => loadScriptOnce('/d3.min.js'));
    expect(await page.evaluate(() => typeof window.d3.forceSimulation)).toBe('function');
    expect(await page.evaluate(() => window.__cspViolations)).toEqual([]);
});

test('a board seeded from a scan loads d3 with it and draws the graph', async ({ page }) => {
    const requested = [];
    page.on('request', request => requested.push(new URL(request.url()).pathname));
    await mockAPI(page, { authenticated: true });
    await page.route('**/api/investigations**', route => route.fulfill({
        status: 200, contentType: 'application/json; charset=utf-8', body: '[]',
    }));

    await page.goto('/', { waitUntil: 'networkidle' });
    expect(requested).not.toContain('/investigation.js');
    expect(requested).not.toContain('/d3.min.js');

    // Straight to the board, never through the graph tab: boards must not rely
    // on something else having loaded d3 first.
    await page.evaluate(() => {
        lastScanData = { input: 'browser-tester', results: [] };
        document.getElementById('seed-board-btn').click();
    });
    await expect(page.locator('#board-overlay')).toBeVisible();
    await expect(page.locator('#board-svg circle').first()).toBeAttached();
    expect(requested.indexOf('/d3.min.js')).toBeLessThan(requested.indexOf('/investigation.js'));
});

test('verified targets show how to prove each one, and a scan says which checks it left out', async ({ page }) => {
    const fixture = await mockAPI(page, { authenticated: true });
    const errors = [];
    page.on('pageerror', error => errors.push(String(error)));
    await page.goto('/?scan=00000000-0000-4000-8000-0000000000bb', { waitUntil: 'networkidle' });

    const skipped = page.locator('#skipped-checks-note');
    await expect(skipped).toBeVisible();
    await expect(skipped).toContainText('these checks run only on a target you have proven is yours: ExposedFiles');
    await expect(skipped).toContainText(fixture.malicious);
    await expect(skipped).toContainText('Settings → Verified targets');

    const menu = page.locator('#hamburger-btn');
    if (await menu.isVisible()) await menu.click();
    await page.locator('#settings-toggle-btn').click();
    const rows = page.locator('#verified-targets-list .js-verified-target');
    await expect(rows).toHaveCount(4);
    await expect(rows.nth(0)).toContainText('browser-tester@example.test');
    await expect(rows.nth(0)).toContainText('account email · verified');
    await expect(rows.nth(1)).toContainText(fixture.malicious);
    await expect(rows.nth(1)).toContainText('waiting for the code');
    await expect(rows.nth(1).getByRole('button', { name: 'Confirm' })).toBeVisible();
    await expect(rows.nth(2)).toContainText('_dft-verify.example.org');
    await expect(rows.nth(2)).toContainText('https://example.org/.well-known/dft-verify.txt');
    await expect(rows.nth(2).getByRole('button', { name: 'Check' })).toBeVisible();
    await expect(rows.nth(3)).toContainText('verified · DNS TXT record');
    await expect(page.locator('#verified-targets-limit')).toContainText('limited to 25 a day');

    expect(errors).toEqual([]);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);
});

test('step-up re-authentication modal retries scoped API key creation and reveals key.token', async ({ page }) => {
    await mockAPI(page, { authenticated: true });
    let reauthenticated = false;
    let createPayload = null;
    await page.route('**/api/auth/reauth', async route => {
        reauthenticated = true;
        await route.fulfill({ status: 204, body: '' });
    });
    await page.route('**/api/auth/api-keys', async route => {
        if (route.request().method() === 'GET') {
            await route.fulfill({
                status: 200,
                contentType: 'application/json; charset=utf-8',
                body: JSON.stringify(reauthenticated ? [{
                    id: '00000000-0000-4000-8000-0000000000f1',
                    label: 'CI Key',
                    keyPreview: 'dft_live_...abcd',
                    scopes: ['scans:read'],
                    expiresAt: 1790000000,
                    lastUsedAt: null,
                    createdAt: 1787000000,
                }] : []),
            });
            return;
        }
        createPayload = JSON.parse(route.request().postData() || '{}');
        if (!reauthenticated) {
            await route.fulfill({
                status: 401,
                contentType: 'application/json; charset=utf-8',
                body: JSON.stringify({ error: true, reason: 'Recent authentication is required for this operation.' }),
            });
            return;
        }
        await route.fulfill({
            status: 200,
            contentType: 'application/json; charset=utf-8',
            body: JSON.stringify({
                id: '00000000-0000-4000-8000-0000000000f1',
                label: 'CI Key',
                token: 'dft_live_secret_token_value_12345',
                keyPreview: 'dft_live_...abcd',
                scopes: ['scans:read'],
                expiresAt: 1790000000,
                createdAt: 1787000000,
            }),
        });
    });

    await page.goto('/', { waitUntil: 'networkidle' });
    const menu = page.locator('#hamburger-btn');
    if (await menu.isVisible()) await menu.click();
    await page.locator('#settings-toggle-btn').click();
    await page.locator('#api-key-label').fill('CI Key');
    await page.locator('#generate-api-key-btn').click();

    await expect(page.locator('#reauth-modal')).toBeVisible();
    await page.locator('#reauth-password-input').fill('CorrectHorseBatteryStaple1!');
    await page.locator('#reauth-submit-btn').click();

    await expect(page.locator('#reauth-modal')).toBeHidden();
    await expect(page.locator('#api-key-created-banner')).toBeVisible();
    await expect(page.locator('#api-key-created-value')).toHaveText('dft_live_secret_token_value_12345');
    expect(createPayload.label).toBe('CI Key');
    expect(createPayload.expiresInDays).toBe(90);
    await expect(page.locator('#api-keys-list .js-api-key').first()).toContainText('Scopes: scans:read');
});

test('command palette, quick example chips, and live findings search filter work interactively', async ({ page }) => {
    await mockAPI(page, { authenticated: true });
    await page.goto('/?scan=00000000-0000-4000-8000-0000000000bb', { waitUntil: 'networkidle' });

    const allCards = page.locator('#results-grid > div');
    const initialCount = await allCards.count();
    expect(initialCount).toBeGreaterThan(2);

    await page.locator('#results-search-input').fill('MicrosoftTenant');
    await expect(allCards).toHaveCount(1);
    await expect(page.locator('#results-filter-summary')).toContainText('Showing 1 of');
    await page.locator('#results-search-input').fill('');
    await expect(allCards).toHaveCount(initialCount);

    await page.locator('.js-example-target[data-example-target="torvalds"]').click();
    await expect(page.locator('#target-input')).toHaveValue('torvalds');
    await expect(page.locator('#input-type-label')).toHaveText('USERNAME');

    await openCommandPalette(page);
    await expect(page.locator('#cmd-palette-modal')).toBeVisible();
    await page.locator('#cmd-palette-input').fill('surface');
    await expect(page.locator('#cmd-palette-list .js-cmd-option')).toHaveCount(1);
    await page.locator('#cmd-palette-list .js-cmd-option').first().click();
    await expect(page.locator('#cmd-palette-modal')).toBeHidden();
    await expect(page.locator('#surface-tab-content')).toBeVisible();
});

test('admin dead-letter queue renders untrusted errors as text and replays failed deliveries', async ({ page }) => {
    const fixture = await mockAPI(page, { authenticated: true, admin: true });
    let retried = false;
    await page.route('**/api/admin/notification-deliveries/*/retry', async route => {
        retried = true;
        await route.fulfill({
            status: 200,
            contentType: 'application/json; charset=utf-8',
            body: JSON.stringify({ id: '00000000-0000-4000-8000-0000000000d1', status: 'pending' }),
        });
    });

    await page.goto('/admin.html', { waitUntil: 'networkidle' });
    const row = page.locator('#dlq-container .js-dlq-row').first();
    await expect(row).toBeVisible();
    await expect(row).toContainText('dead_letter');
    await expect(row).toContainText('HTTP 502');
    await expect(row).toContainText(fixture.malicious);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);

    await row.locator('.js-dlq-retry').click();
    await expect.poll(() => retried).toBe(true);
});

test('scan preflight, posture scorecards, one-click pivots, session revocation, and bilingual guide lookup forms work safely', async ({ page }) => {
    const fixture = await mockAPI(page, { authenticated: true });
    let revokedSessionPath = null;
    page.on('request', req => {
        if (req.method() === 'DELETE' && new URL(req.url()).pathname.startsWith('/api/auth/sessions/')) {
            revokedSessionPath = new URL(req.url()).pathname;
        }
    });

    // Bilingual guide lookup form submits cleanly to /?q=... and pre-fills scanner
    await page.goto('/ro/', { waitUntil: 'networkidle' });
    await page.locator('#guide-target-input').fill('nume@exemplu.ro');
    await page.locator('.lookup-form button[type="submit"]').click();
    await page.waitForURL('**/?q=nume%40exemplu.ro');
    await expect(page.locator('#target-input')).toHaveValue('nume@exemplu.ro');
    await expect(page.locator('#input-type-label')).toHaveText('EMAIL');

    // Command palette dynamic target preview + ArrowDown + Enter navigation
    await openCommandPalette(page);
    await expect(page.locator('#cmd-palette-modal')).toBeVisible();
    await page.locator('#cmd-palette-input').fill('example.org');
    await expect(page.locator('#cmd-palette-list .js-cmd-option').nth(0)).toContainText('Scan "example.org" now');
    await expect(page.locator('#cmd-palette-list .js-cmd-option').nth(1)).toContainText('Preview scope for "example.org"');
    await page.locator('#cmd-palette-input').press('ArrowDown');
    await page.locator('#cmd-palette-input').press('Enter');
    await expect(page.locator('#cmd-palette-modal')).toBeHidden();

    // Preflight scope preview renders untrusted plugin names only as text and opens cached scan
    const preflight = page.locator('#preflight-card');
    await expect(preflight).toBeVisible();
    await expect(preflight).toContainText('example.org');
    await expect(preflight).toContainText('18 modules');
    await expect(preflight).toContainText(fixture.malicious);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);

    await preflight.getByRole('button', { name: 'Open Fresh Cached Scan' }).click();
    await expect(page.locator('#results-panel')).toBeVisible();
    await expect(page.locator('#posture-scorecards .js-scorecard')).toHaveCount(4);

    // One-click Pivot button loads discovered subdomain into scanner
    await page.locator('.js-pivot-bar button', { hasText: 'Pivot: old.example.com' }).first().click();
    await expect(page.locator('#target-input')).toHaveValue('old.example.com');
    await expect(page.locator('#input-type-label')).toHaveText('DOMAIN');

    // Active sessions inventory renders current + revocable session in Settings
    const menu = page.locator('#hamburger-btn');
    if (await menu.isVisible()) await menu.click();
    await page.locator('#settings-toggle-btn').click();
    const sessions = page.locator('#active-sessions-list .js-session-row');
    await expect(sessions).toHaveCount(2);
    await expect(sessions.nth(0)).toContainText('This device');
    await sessions.nth(1).getByRole('button', { name: /Revoke session/i }).click();
    await expect.poll(() => revokedSessionPath).toBe('/api/auth/sessions/00000000-0000-4000-8000-0000000000f2');
});

test('live bilingual source status, passkey management, STIX 2.1 export controls, risk sparkline, and side-by-side attack-surface diff render safely', async ({ page }) => {
    const fixture = await mockAPI(page, { authenticated: true });
    let deletedPasskeyPath = null;
    page.on('dialog', dialog => dialog.accept());
    page.on('request', req => {
        if (req.method() === 'DELETE' && new URL(req.url()).pathname.startsWith('/api/auth/passkeys/')) {
            deletedPasskeyPath = new URL(req.url()).pathname;
        }
    });

    // 1) English & Romanian live status pages render source telemetry as text and support category filtering
    await page.goto('/status/', { waitUntil: 'networkidle' });
    await expect(page.locator('#live-status-app .js-status-row')).toHaveCount(4);
    await expect(page.locator('#live-status-app')).toContainText(fixture.malicious);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);

    await page.locator('#live-status-app .status-pill[data-category="username"]').click();
    await expect(page.locator('#live-status-app .js-status-row')).toHaveCount(1);
    await expect(page.locator('#live-status-app .js-status-row').first()).toContainText('GitHub');

    await page.goto('/ro/stare/', { waitUntil: 'networkidle' });
    await expect(page.locator('#live-status-app .js-status-row')).toHaveCount(4);
    await expect(page.locator('#live-status-app')).toContainText('Operațional');
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);

    // 2) Results view renders STIX 2.1 export button, async STIX queue option, and historical risk sparkline
    await page.goto('/?scan=00000000-0000-4000-8000-0000000000bb', { waitUntil: 'networkidle' });
    await page.locator('#export-menu > summary').click();
    await expect(page.locator('#export-stix-btn')).toBeVisible();
    await page.locator('#async-export-btn').click();
    await expect(page.locator('#async-export-dropdown [data-format="stix"]')).toBeVisible();
    await page.locator('#export-menu > summary').click();

    const historyCard = page.locator('#risk-history-card');
    await expect(historyCard).toBeVisible();
    await expect(historyCard).toContainText('Historical Risk Trend (3 scans)');
    await expect(historyCard.locator('svg[role="img"]')).toBeVisible();

    // 3) Side-by-side Attack-Surface Diff Modal opens from sparkline and escapes all untrusted payloads
    await page.locator('#history-compare-prev-btn').click();
    const diffModal = page.locator('#diff-modal');
    await expect(diffModal).toHaveClass(/active/);
    await expect(diffModal.locator('.js-diff-surface')).toContainText('Scan A (Baseline)');
    await expect(diffModal.locator('.js-diff-surface')).toContainText('Scan B (Comparison)');
    await expect(diffModal).toContainText(fixture.malicious);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);
    await page.locator('#diff-modal-close').click();

    // 4) Settings Passkeys management renders untrusted labels as text and revokes passkey
    const menu = page.locator('#hamburger-btn');
    if (await menu.isVisible()) await menu.click();
    await page.locator('#settings-toggle-btn').click();
    const passkeyRows = page.locator('#passkeys-list .js-passkey-row');
    await expect(passkeyRows).toHaveCount(2);
    await expect(passkeyRows.nth(0)).toContainText('YubiKey 5C');
    await expect(passkeyRows.nth(1)).toContainText(fixture.malicious);
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    await passkeyRows.nth(0).getByRole('button', { name: /Revoke passkey YubiKey 5C/i }).click();
    await expect.poll(() => deletedPasskeyPath).toBe('/api/auth/passkeys/00000000-0000-4000-8000-0000000000a1');
});

test('Phase 3 controls: webhook HMAC secret rotation, SARIF 2.1 export, finding triage, burn-after-reading share option, and read-only shared board viewer render safely', async ({ page }) => {
    const fixture = await mockAPI(page, { authenticated: true });
    let savedDecisionPayload = null;
    page.on('request', req => {
        if (req.method() === 'PUT' && new URL(req.url()).pathname.endsWith('/decisions')) {
            try { savedDecisionPayload = JSON.parse(req.postData() || 'null'); } catch {}
        }
    });

    // 1) Results view: SARIF 2.1 sync & async export controls + Finding triage bar on remediation fix + burn-after-reading share selector
    await page.goto('/?scan=00000000-0000-4000-8000-0000000000bb', { waitUntil: 'networkidle' });
    await page.locator('#export-menu > summary').click();
    await expect(page.locator('#export-sarif-btn')).toBeVisible();
    await page.locator('#async-export-btn').click();
    await expect(page.locator('#async-export-dropdown [data-format="sarif"]')).toBeVisible();
    await page.locator('#export-menu > summary').click();

    await page.locator('#tab-surface').click();
    const firstFix = page.locator('#surface-fixes details.js-fix').first();
    await expect(firstFix.locator('.js-triage-bar')).toBeVisible();
    await firstFix.locator('.js-triage-bar select').first().selectOption('accepted_risk');
    await firstFix.locator('.js-triage-bar input[type="text"]').fill('Accepted in test');
    await firstFix.locator('.js-triage-bar button', { hasText: 'Save triage' }).click();
    await expect.poll(() => savedDecisionPayload && savedDecisionPayload.status).toBe('accepted_risk');

    await page.locator('#share-btn').click();
    await expect(page.locator('#share-max-views-select')).toBeVisible();
    await page.locator('#share-max-views-select').selectOption('1');
    await page.locator('#share-modal-close').click();

    // 2) Settings: Webhook HMAC-SHA256 secret rotation banner
    const menu = page.locator('#hamburger-btn');
    if (await menu.isVisible()) await menu.click();
    await page.locator('#settings-toggle-btn').click();
    await page.locator('#rotate-webhook-secret-btn').click();
    await expect(page.locator('#webhook-secret-created-banner')).toBeVisible();
    await expect(page.locator('#webhook-secret-created-value')).toHaveText('whsec_test_fixture_local');
    await expect(page.locator('#webhook-signing-status')).toContainText('active');

    // 3) Read-only Shared Investigation Board viewer via /share#board:<token> strips fragment & escapes untrusted content
    await page.goto('/share#board:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', { waitUntil: 'networkidle' });
    await expect(page.locator('#board-overlay')).toBeVisible();
    await expect(page.locator('#board-readonly-banner')).toBeVisible();
    await expect(page.locator('#board-readonly-banner')).toContainText('burned');
    await expect(page.locator('#board-readonly-banner')).toContainText(fixture.malicious);
    await expect(page.locator('#board-save-btn')).toBeHidden();
    expect(await page.locator('[data-browser-xss]').count()).toBe(0);
    expect(await page.evaluate(() => Boolean(window.__browserXSS))).toBe(false);
    expect(new URL(page.url()).hash).toBe('');
});

test('Phase 4 growth controls: instant demo report, SVG domain posture badge widget, homepage overview, and bilingual SEO metadata work cleanly', async ({ page }) => {
    const pageErrors = [];
    page.on('pageerror', err => pageErrors.push(err.message));
    await mockAPI(page, { authenticated: false });

    await page.goto('/', { waitUntil: 'networkidle' });
    await expect(page.locator('#platform-overview')).toBeVisible();
    await expect(page.locator('#platform-overview a[href="/email-security-check/"]').first()).toBeVisible();
    await expect(page.locator('#platform-overview a[href="/easm-ci-gate/"]').first()).toBeVisible();

    // Instant offline Demo Report renders scorecards, SVG README badge widget, and Surface fixes with zero errors
    await page.locator('#demo-report-btn').click();
    await expect(page.locator('#sample-report-banner')).toBeVisible();
    await expect(page.locator('#sample-report-banner')).toContainText('SAMPLE REPORT');
    await expect(page.locator('#risk-score-badge')).toContainText('46/100');
    await expect(page.locator('#domain-badge-card')).toBeVisible();
    await expect(page.locator('#domain-badge-card img[src="/api/badge/demo.example.com.svg"]')).toBeVisible();
    await expect(page.locator('#domain-badge-card')).toContainText('Copy Markdown');

    await page.locator('#tab-surface').click();
    await expect(page.locator('#surface-tab-content')).toContainText('Upgrade DMARC policy from p=quarantine to p=reject');

    // Verify new bilingual SEO pages expose canonical, hreflang, and FAQPage JSON-LD
    const seoChecks = [
        ['/email-security-check/', 'https://swift.micutu.com/email-security-check/', 'ro', 'https://swift.micutu.com/ro/verificare-securitate-email/'],
        ['/rpki-bgp-check/', 'https://swift.micutu.com/rpki-bgp-check/', 'ro', 'https://swift.micutu.com/ro/verificare-rpki-bgp/'],
        ['/easm-ci-gate/', 'https://swift.micutu.com/easm-ci-gate/', 'ro', 'https://swift.micutu.com/ro/easm-ci-cd-sarif/'],
        ['/osint-alternatives/', 'https://swift.micutu.com/osint-alternatives/', 'ro', 'https://swift.micutu.com/ro/alternative-osint/'],
        ['/ro/verificare-securitate-email/', 'https://swift.micutu.com/ro/verificare-securitate-email/', 'en', 'https://swift.micutu.com/email-security-check/'],
    ];
    for (const [path, canonical, altLang, alt] of seoChecks) {
        await page.goto(path, { waitUntil: 'networkidle' });
        await expect(page.locator(`link[rel="canonical"][href="${canonical}"]`)).toHaveCount(1);
        await expect(page.locator(`link[rel="alternate"][hreflang="${altLang}"][href="${alt}"]`)).toHaveCount(1);
        const ldText = await page.locator('script[type="application/ld+json"]').first().textContent();
        expect(ldText).toContain('FAQPage');
    }
    expect(pageErrors).toEqual([]);
});
