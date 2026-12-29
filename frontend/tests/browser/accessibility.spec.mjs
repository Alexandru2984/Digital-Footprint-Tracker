import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { formatViolations, mockAPI } from './fixtures.mjs';

// The page background is a CSS grid image, and axe cannot measure text
// against an image: it files such text as "needs review" and passes it. With
// the image gone it measures against the colour beneath, as a reader sees it.
async function auditable(page) {
    await page.addStyleTag({ content: '*, *::before, *::after { background-image: none !important; }' });
}

const pages = [
    { path: '/', heading: /OSINT.*FOOTPRINT TRACKER/i, authenticated: false },
    { path: '/login.html', heading: /OSINT.*TRACKER/i, authenticated: false },
    { path: '/reset-password.html', heading: /OSINT.*TRACKER/i, authenticated: false },
    { path: `/reset-password.html#token=${'a'.repeat(64)}`, heading: /OSINT.*TRACKER/i, authenticated: false },
    { path: '/tools/', heading: /Privacy and security tools/i, authenticated: false },
    { path: '/ro/instrumente/', heading: /Instrumente de confidențialitate/i, authenticated: false },
    { path: '/ro/generator-spf-dmarc/', heading: /Generator de înregistrări SPF/i, authenticated: false },
    { path: '/ro/verificare-confidentialitate/', heading: /Verificare de confidențialitate/i, authenticated: false },
    { path: '/register.html', heading: /OSINT.*TRACKER/i, authenticated: false },
    { path: '/admin.html', heading: /ADMIN.*DASHBOARD/i, authenticated: true, admin: true },
    { path: '/email-lookup/', heading: /Email OSINT lookup/i, authenticated: false },
    { path: '/email-security-check/', heading: /Email security & DMARC checker/i, authenticated: false },
    { path: '/rpki-bgp-check/', heading: /BGP, RPKI & cloud stack checker/i, authenticated: false },
    { path: '/easm-ci-gate/', heading: /EASM CI\/CD gate & SARIF/i, authenticated: false },
    { path: '/osint-alternatives/', heading: /Privacy-first OSINT & breach alternative/i, authenticated: false },
    { path: '/sources/', heading: /OSINT sources/i, authenticated: false },
    { path: '/status/', heading: /Live OSINT source status/i, authenticated: false },
    { path: '/how-it-works/', heading: /How it works/i, authenticated: false },
    { path: '/ro/', heading: /Instrument OSINT gratuit/i, authenticated: false },
    { path: '/ro/verificare-securitate-email/', heading: /Verificare securitate email și DMARC/i, authenticated: false },
    { path: '/ro/stare/', heading: /Starea live a surselor OSINT/i, authenticated: false },
    { path: '/ro/verificare-bresa-date/', heading: /Verificare breșe de date/i, authenticated: false },
    { path: '/privacy.html', heading: /Privacy Notice/i, authenticated: false },
    { path: '/terms.html', heading: /Terms of Service/i, authenticated: false },
    { path: '/acceptable-use.html', heading: /Acceptable Use Policy/i, authenticated: false },
    { path: '/404.html', heading: /Page not found/i, authenticated: false },
];

for (const pageCase of pages) {
    test(`${pageCase.path} is WCAG 2.2 AA and viewport safe`, async ({ page }) => {
        const pageErrors = [];
        page.on('pageerror', error => pageErrors.push(error.message));
        await mockAPI(page, pageCase);

        await page.goto(pageCase.path, { waitUntil: 'networkidle' });
        await expect(page.getByRole('heading', { name: pageCase.heading }).first()).toBeVisible();

        await auditable(page);
        const results = await new AxeBuilder({ page })
            .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
            .analyze();
        const violations = formatViolations(results.violations);
        expect(violations, JSON.stringify(violations, null, 2)).toEqual([]);

        const layout = await page.evaluate(() => {
            const viewportWidth = document.documentElement.clientWidth;
            const offenders = [...document.body.querySelectorAll('*')]
                .filter(element => {
                    const style = getComputedStyle(element);
                    if (style.display === 'none' || style.visibility === 'hidden') return false;
                    const rect = element.getBoundingClientRect();
                    return rect.width > 0 && (rect.left < -1 || rect.right > viewportWidth + 1);
                })
                .slice(0, 10)
                .map(element => ({
                    tag: element.tagName,
                    id: element.id,
                    className: String(element.className).slice(0, 120),
                    rect: element.getBoundingClientRect().toJSON(),
                }));
            return {
                viewportWidth,
                scrollWidth: document.documentElement.scrollWidth,
                offenders,
            };
        });
        expect(layout.scrollWidth, JSON.stringify(layout, null, 2)).toBeLessThanOrEqual(layout.viewportWidth + 1);
        expect(layout.offenders, JSON.stringify(layout, null, 2)).toEqual([]);
        expect(pageErrors).toEqual([]);
    });
}

test('mobile interactive targets meet the WCAG 2.2 minimum size', async ({ page }, testInfo) => {
    test.skip((testInfo.project.use.viewport?.width || 1000) > 375, 'mobile viewport only');
    await mockAPI(page);
    await page.goto('/', { waitUntil: 'networkidle' });

    const undersized = await page.evaluate(() => [...document.querySelectorAll('a[href], button, input, select, textarea')]
        .filter(element => {
            const style = getComputedStyle(element);
            if (style.display === 'none' || style.visibility === 'hidden' || element.disabled) return false;
            const rect = element.getBoundingClientRect();
            return rect.width > 0 && rect.height > 0 && (rect.width < 24 || rect.height < 24);
        })
        .map(element => ({
            tag: element.tagName,
            id: element.id,
            text: (element.textContent || element.getAttribute('aria-label') || '').trim().slice(0, 80),
            rect: element.getBoundingClientRect().toJSON(),
        })));
    expect(undersized, JSON.stringify(undersized, null, 2)).toEqual([]);
});

// The results view is built at runtime, so the page sweep above never sees it:
// open a scan and check each tab, the expanded fixes, and the settings panel,
// in both themes.
for (const theme of ['dark', 'light']) {
    test(`the results view, each tab and the settings panel are WCAG 2.2 AA in the ${theme} theme`, async ({ page }) => {
        test.slow(); // six full axe passes over a populated page
        const pageErrors = [];
        page.on('pageerror', error => pageErrors.push(error.message));
        await page.addInitScript(value => { try { localStorage.setItem('theme', value); } catch { /* storage off */ } }, theme);
        await mockAPI(page, { authenticated: true });
        await page.goto('/?scan=00000000-0000-4000-8000-0000000000bb', { waitUntil: 'networkidle' });
        await expect(page.locator('#results-panel')).toBeVisible();
        await expect(page.locator('html')).toHaveAttribute('data-theme', theme);

        const audit = async state => {
            await auditable(page);
            const results = await new AxeBuilder({ page })
                .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
                .analyze();
            const violations = formatViolations(results.violations);
            expect(violations, `${theme} ${state}: ` + JSON.stringify(violations, null, 2)).toEqual([]);
        };

        await audit('results tab');
        for (const tab of ['graph', 'map', 'surface']) {
            await page.locator('#tab-' + tab).click();
            await page.waitForLoadState('networkidle');
            await audit(tab + ' tab');
        }
        const fixes = page.locator('#surface-fixes .js-fix');
        await expect(fixes.first()).toBeVisible();
        for (const fix of await fixes.all()) {
            if ((await fix.getAttribute('open')) === null) await fix.locator('summary').click();
        }
        await audit('surface tab, fixes open');

        const menu = page.locator('#hamburger-btn');
        if (await menu.isVisible()) await menu.click();
        await page.locator('#settings-toggle-btn').click();
        await expect(page.locator('#settings-panel')).toBeVisible();
        await expect(page.locator('#verified-targets-list .js-verified-target').first()).toBeVisible();
        await audit('settings panel');
        expect(pageErrors).toEqual([]);
    });
}
