import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { formatViolations, mockAPI } from './fixtures.mjs';

const check = (id, status, verdict, points, maxPoints, extra = {}) => ({ id, status, verdict, points, maxPoints, ...extra });

function report(domain, overrides = {}) {
    return {
        domain, grade: 'D', score: 45, checksPassed: 2, checksTotal: 7, receivesMail: true, mailHosts: ['mx1.example.net'],
        checks: [
            check('spf', 'warn', 'soft_fail', 15, 20, { record: 'v=spf1 include:_spf.example.net ~all', fix: { name: domain, type: 'TXT', value: 'v=spf1 include:_spf.example.net -all' } }),
            check('dmarc', 'fail', 'missing', 0, 25, { fix: { name: `_dmarc.${domain}`, type: 'TXT', value: 'v=DMARC1; p=none' } }),
            check('dnssec', 'pass', 'signed', 15, 15),
            check('caa', 'pass', 'published', 10, 10, { record: '0 issue "letsencrypt.org"' }),
            check('mta_sts', 'fail', 'missing', 0, 10, { fix: { name: `_mta-sts.${domain}`, type: 'TXT', value: 'v=STSv1; id=1', file: 'version: STSv1\nmode: testing' } }),
            check('dane', 'fail', 'missing', 0, 10),
            check('bimi', 'fail', 'missing', 0, 10),
            check('tls_rpt', 'fail', 'missing', 0, 0),
        ],
        ...overrides,
    };
}

async function open(page, path) {
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (/Content Security Policy/i.test(message.text())) errors.push(message.text()); });
    await mockAPI(page, { authenticated: false });
    await page.goto(path, { waitUntil: 'networkidle' });
    return errors;
}

async function expectAccessible(page) {
    const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(formatViolations(results.violations)).toEqual([]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
}

test('the domain checker shows what to publish, compares, and treats records as text', async ({ page }) => {
    const errors = await open(page, '/email-security-check/');
    const asked = [];
    await page.route('**/api/posture/*', async route => {
        const domain = decodeURIComponent(new URL(route.request().url()).pathname.split('/').pop());
        asked.push(domain);
        if (domain === 'missing.example') return route.fulfill({ status: 404, json: { error: true, reason: 'This domain does not exist.' } });
        const body = report(domain);
        if (domain === 'other.example') Object.assign(body, { grade: 'A', score: 92 });
        body.checks[0].record = 'v=spf1 <img src=x onerror=window.pwned=1> ~all';
        return route.fulfill({ json: body });
    });

    await page.getByLabel('Domain to check').fill('https://user@Example.com/path?x=1');
    await page.getByRole('button', { name: 'Check domain' }).click();
    const panel = page.getByRole('region', { name: 'example.com', exact: true });
    await expect(panel.getByRole('heading', { name: 'example.com' })).toBeVisible();
    await expect(panel.getByRole('listitem').first()).toContainText('DMARC');
    await panel.locator('summary', { hasText: 'SPF' }).click();
    await expect(panel).toContainText('<img src=x onerror=window.pwned=1>');
    await expect(panel).toContainText('v=spf1 include:_spf.example.net -all');
    expect(await page.evaluate(() => window.pwned)).toBeUndefined();
    await expect(page).toHaveURL(/\?d=example\.com$/);
    await expectAccessible(page);

    await page.getByRole('button', { name: 'Compare with another domain' }).click();
    await page.getByLabel('Domain to compare with').fill('other.example');
    await page.getByRole('button', { name: 'Check domain' }).click();
    await expect(page.getByRole('columnheader', { name: 'other.example' })).toBeVisible();
    await expect(page.getByRole('cell', { name: 'A · 92/100' })).toBeVisible();
    await expectAccessible(page);

    await page.getByRole('button', { name: 'Remove comparison' }).click();
    await page.getByLabel('Domain to check').fill('missing.example');
    await page.getByRole('button', { name: 'Check domain' }).click();
    await expect(page.locator('.tool-status')).toContainText('does not exist');
    const before = asked.length;
    await page.getByLabel('Domain to check').fill('not a domain');
    await page.getByRole('button', { name: 'Check domain' }).click();
    await expect(page.locator('.tool-status')).toContainText('Enter a public domain name');
    expect(asked.length).toBe(before);
    expect(errors).toEqual([]);
});

test('the password check sends five hash digits and nothing else', async ({ page }) => {
    const errors = await open(page, '/leaked-password-check/');
    const hash = createHash('sha1').update('correct horse').digest('hex').toUpperCase();
    const sent = [];
    await page.route('**/api/tools/password-range', async route => {
        sent.push(route.request().postData());
        const line = sent.length === 1 ? `${hash.slice(5)}:1234` : `${hash.slice(5)}:0`;
        await route.fulfill({ contentType: 'text/plain', body: `${'0'.repeat(35)}:7\r\n${line}\r\n` });
    });
    await page.getByLabel('Password to check').fill('correct horse');
    await page.getByRole('button', { name: 'Check password' }).click();
    await expect(page.locator('.tool-verdict')).toContainText('Leaked 1,234 times');
    await expectAccessible(page);
    // A padding line (count 0) is not a leak.
    await page.getByRole('button', { name: 'Check password' }).click();
    await expect(page.locator('.tool-verdict')).toContainText('Not on the list');
    expect(sent).toEqual([JSON.stringify({ prefix: hash.slice(0, 5) }), JSON.stringify({ prefix: hash.slice(0, 5) })]);

    await page.getByRole('button', { name: 'Make a strong password' }).click();
    await expect(page.locator('.tool-snippet code')).toHaveText(/^[A-Za-z2-9\-_!?]{20}$/);
    expect(errors).toEqual([]);
});

test('the fingerprint is stable, comparable and stays on the device', async ({ page }) => {
    const errors = await open(page, '/browser-fingerprint-test/');
    const requests = [];
    await page.route('**/cdn-cgi/trace', route => route.fulfill({ contentType: 'text/plain', body: 'ip=203.0.113.9\nloc=RO\ntls=TLSv1.3\nhttp=http/3\n' }));
    page.on('request', request => { if (!request.url().startsWith('blob:')) requests.push(new URL(request.url()).pathname); });
    await page.getByRole('button', { name: 'Run the test' }).click();
    const id = page.locator('#tool-fingerprint-id');
    await expect(id).toHaveText(/^([0-9a-f]{4}-){3}[0-9a-f]{4}$/);
    const first = await id.textContent();
    await expect(page.getByRole('region', { name: 'Your connection' })).toContainText('203.0.113.9');
    await expectAccessible(page);
    await page.getByRole('button', { name: 'Run again' }).click();
    await expect(page.getByRole('button', { name: 'Run again' })).toBeEnabled();
    await expect(id).toHaveText(first);
    await page.getByLabel(/Paste a fingerprint/).fill(first);
    await expect(page.getByText('Same fingerprint')).toBeVisible();
    await page.getByLabel(/Paste a fingerprint/).fill('0000-0000-0000-0000');
    await expect(page.getByText('Different fingerprint')).toBeVisible();
    expect([...new Set(requests)]).toEqual(['/cdn-cgi/trace']);
    expect(errors).toEqual([]);
});

test('the header analyzer finds the sender, the route and the warning signs', async ({ page }) => {
    const errors = await open(page, '/email-header-analyzer/');
    await page.getByRole('button', { name: 'Try an example' }).click();
    const signs = page.getByRole('region', { name: 'What stands out' });
    await expect(signs).toContainText('DMARC did not pass');
    await expect(signs).toContainText('Replies would go to webmail.example.org, not to mailer.example.net');
    await expect(signs).toContainText('service@bank.example');
    await expect(signs).toContainText('more than an hour');
    await expect(page.getByRole('region', { name: 'Message' }).getByRole('link', { name: '203.0.113.77' })).toHaveAttribute('href', '/?q=203.0.113.77');
    await expectAccessible(page);

    await page.getByLabel('Full message headers').fill([
        'Authentication-Results: mx.google.com;', '       dkim=pass header.i=@example.com;', '       spf=pass smtp.mailfrom=ana@example.com; dmarc=pass',
        'Received: from mail.example.com (mail.example.com. [2001:db8::1])', '        by mx.google.com; Mon, 28 Dec 2026 01:00:02 -0800 (PST)',
        'From: =?UTF-8?B?QW5hIMiYdGVmYW4=?= <ana@example.com>', 'Subject: =?utf-8?q?Salut_<b>x</b>_=C8=99i?= =?utf-8?q?_noroc?=', '', 'From: body@example.org'].join('\n'));
    await page.getByRole('button', { name: 'Analyze headers' }).click();
    await expect(page.getByText('Nothing in the headers looks out of place')).toBeVisible();
    await expect(page.getByRole('region', { name: 'Message' })).toContainText('Ana Ștefan <ana@example.com>');
    await expect(page.getByRole('region', { name: 'Message' })).toContainText('Salut <b>x</b> și noroc');
    await expect(page.getByRole('region', { name: 'Authentication' })).toContainText('DMARC: pass');
    expect(errors).toEqual([]);
});

// A small TIFF block: IFD0 (make, orientation, GPS pointer) and the GPS IFD.
function exifBlock() {
    const bytes = Buffer.alloc(220);
    bytes.write('MM\0*', 0, 'latin1'); bytes.writeUInt32BE(8, 4); bytes.writeUInt16BE(3, 8);
    const entry = (at, tag, type, count, value) => { bytes.writeUInt16BE(tag, at); bytes.writeUInt16BE(type, at + 2); bytes.writeUInt32BE(count, at + 4); if (type === 3) bytes.writeUInt16BE(value, at + 8); else bytes.writeUInt32BE(value, at + 8); };
    entry(10, 0x010f, 2, 10, 60); entry(22, 0x0112, 3, 1, 6); entry(34, 0x8825, 4, 1, 80);
    bytes.write('SecretCam\0', 60, 'latin1');
    bytes.writeUInt16BE(4, 80);
    entry(82, 1, 2, 2, 0); bytes.write('N\0', 90, 'latin1'); entry(94, 2, 5, 3, 140);
    entry(106, 3, 2, 2, 0); bytes.write('E\0', 114, 'latin1'); entry(118, 4, 5, 3, 164);
    [[44, 1], [26, 1], [0, 1], [26, 1], [6, 1], [0, 1]].forEach(([top, bottom], index) => { bytes.writeUInt32BE(top, 140 + index * 8); bytes.writeUInt32BE(bottom, 144 + index * 8); });
    return bytes;
}

const pictureOf = (page, type) => page.evaluate(async kind => {
    const canvas = document.createElement('canvas'); canvas.width = 48; canvas.height = 24;
    const context = canvas.getContext('2d'); context.fillStyle = '#c33'; context.fillRect(0, 0, 20, 24); context.fillStyle = '#36c'; context.fillRect(20, 0, 28, 24);
    const blob = await new Promise(resolve => { canvas.toBlob(resolve, kind); });
    return Array.from(new Uint8Array(await blob.arrayBuffer()));
}, type).then(bytes => Buffer.from(bytes));

const sizeOf = (page, bytes, type) => page.evaluate(async ([data, kind]) => {
    const image = await createImageBitmap(new Blob([Uint8Array.from(data)], { type: kind }));
    return [image.width, image.height];
}, [[...bytes], type]);

test('the photo tool shows hidden data and writes a clean, intact copy', async ({ page }) => {
    const errors = await open(page, '/photo-metadata-remover/');
    const exif = exifBlock();
    const clean = async (name, type, buffer) => {
        await page.locator('#tool-photo').setInputFiles({ name, mimeType: type, buffer });
        const button = page.getByRole('link', { name: 'Download a clean copy' });
        await expect(button).toBeVisible();
        const [download] = await Promise.all([page.waitForEvent('download'), button.click()]);
        return { name: download.suggestedFilename(), bytes: await readFile(await download.path()) };
    };

    const jpeg = await pictureOf(page, 'image/jpeg');
    const segment = (marker, payload) => { const head = Buffer.from([0xff, marker, 0, 0]); head.writeUInt16BE(payload.length + 2, 2); return Buffer.concat([head, payload]); };
    const tagged = Buffer.concat([jpeg.subarray(0, 2), segment(0xe1, Buffer.concat([Buffer.from('Exif\0\0', 'latin1'), exif])),
        segment(0xfe, Buffer.from('home <b>address</b>')), jpeg.subarray(2), Buffer.from('APPENDED VIDEO')]);
    const copy = await clean('holiday.JPG', 'image/jpeg', tagged);
    await expect(page.locator('.tool-panel-bad')).toContainText('44.43333, 26.10000');
    await expect(page.locator('#tool-app')).toContainText('SecretCam');
    await expect(page.locator('#tool-app')).toContainText('home <b>address</b>');
    await expectAccessible(page);
    expect(copy.name).toBe('clean-holiday.jpg');
    for (const secret of ['SecretCam', 'address', 'APPENDED']) expect(copy.bytes.includes(secret)).toBe(false);
    // Only the rotation is kept: 36 bytes in front of the untouched picture.
    expect(copy.bytes.length).toBe(jpeg.length + 36);
    expect(copy.bytes.subarray(38).equals(jpeg.subarray(2))).toBe(true);
    expect(await sizeOf(page, copy.bytes, 'image/jpeg')).toEqual([24, 48]);

    const png = await pictureOf(page, 'image/png');
    const chunk = (kind, data) => { const out = Buffer.alloc(data.length + 12); out.writeUInt32BE(data.length, 0); out.write(kind, 4, 'latin1'); data.copy(out, 8); return out; };
    const pngCopy = await clean('shot.png', 'image/png', Buffer.concat([png.subarray(0, 33), chunk('tEXt', Buffer.from('Author\0Secret Name')), chunk('eXIf', exif), png.subarray(33)]));
    await expect(page.locator('#tool-app')).toContainText('Author: Secret Name');
    expect(pngCopy.bytes.equals(png)).toBe(true);

    const webp = await pictureOf(page, 'image/webp');
    const riff = (kind, data) => { const out = Buffer.alloc(8 + data.length + (data.length % 2)); out.write(kind, 0, 'latin1'); out.writeUInt32LE(data.length, 4); data.copy(out, 8); return out; };
    const plain = webp.subarray(12, 16).toString('latin1') === 'VP8X' ? webp.subarray(30) : webp.subarray(12);
    const extended = Buffer.from([0x0c, 0, 0, 0, 47, 0, 0, 23, 0, 0]);
    const body = Buffer.concat([Buffer.from('WEBP'), riff('VP8X', extended), plain, riff('EXIF', exif)]);
    const webpFile = Buffer.concat([Buffer.from('RIFF'), Buffer.alloc(4), body]); webpFile.writeUInt32LE(body.length, 4);
    const webpCopy = await clean('pic.webp', 'image/webp', webpFile);
    expect(webpCopy.bytes.includes('SecretCam')).toBe(false);
    expect(webpCopy.bytes.readUInt32LE(4)).toBe(webpCopy.bytes.length - 8);
    expect(webpCopy.bytes[20] & 0x0c).toBe(0);
    expect(await sizeOf(page, webpCopy.bytes, 'image/webp')).toEqual([48, 24]);

    await page.locator('#tool-photo').setInputFiles({ name: 'clean.jpg', mimeType: 'image/jpeg', buffer: jpeg });
    await expect(page.locator('#tool-app')).toContainText('No metadata found');
    await page.locator('#tool-photo').setInputFiles({ name: 'broken.jpg', mimeType: 'image/jpeg', buffer: tagged.subarray(0, 60) });
    await expect(page.locator('.tool-status')).toContainText('damaged');
    await page.locator('#tool-photo').setInputFiles({ name: 'note.txt', mimeType: 'text/plain', buffer: Buffer.from('hello, not an image') });
    await expect(page.locator('.tool-status')).toContainText('not a JPEG');
    expect(errors).toEqual([]);
});

test('a password can be reset from the emailed link, which leaves the address bar', async ({ page }) => {
    const errors = await open(page, '/login.html');
    await page.getByRole('link', { name: 'Forgot your password?' }).click();
    const sent = [];
    await page.route('**/api/auth/password/*', async route => {
        sent.push([new URL(route.request().url()).pathname, route.request().postDataJSON()]);
        if (sent.length === 2) return route.fulfill({ status: 400, json: { error: true, reason: 'This link is invalid or has expired. Ask for a new one.' } });
        return route.fulfill(sent.length === 1 ? { status: 202, json: { message: 'ok' } } : { status: 204, body: '' });
    });
    await page.getByLabel('Email').fill('ana@example.com');
    await page.getByRole('button', { name: 'Send link' }).click();
    await expect(page.getByRole('status')).toContainText('If an account uses that address');

    const token = 'ab12'.repeat(16);
    await page.goto('about:blank');
    await page.goto(`/reset-password.html#token=${token}`, { waitUntil: 'networkidle' });
    expect(page.url()).not.toContain(token);
    await page.getByLabel('New password').fill('a-long-new-password');
    await page.getByLabel('Repeat it').fill('a-different-password');
    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page.getByRole('alert')).toContainText('not the same');
    await page.getByLabel('Repeat it').fill('a-long-new-password');
    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page.getByRole('alert')).toContainText('expired');
    await page.getByRole('button', { name: 'Change password' }).click();
    await expect(page.getByRole('status')).toContainText('has been changed');
    expect(sent.map(([path]) => path)).toEqual(['/api/auth/password/forgot', '/api/auth/password/reset', '/api/auth/password/reset']);
    expect(sent[2][1]).toEqual({ token, newPassword: 'a-long-new-password' });

    await page.goto('about:blank');
    await page.goto('/reset-password.html#token=abc', { waitUntil: 'networkidle' });
    await expect(page.getByRole('alert')).toContainText('incomplete');
    expect(errors).toEqual([]);
});

test('the record generator builds valid records and keeps what is already published', async ({ page }) => {
    const errors = await open(page, '/spf-dmarc-generator/');
    const create = page.getByRole('button', { name: 'Create the records' });
    const code = page.locator('.tool-results .tool-snippet code');
    await create.click();
    await expect(page.getByRole('status')).toContainText('Enter your domain');
    await page.getByLabel('Your domain').fill('https://Example.com/');
    await create.click();
    await expect(page.getByRole('status')).toContainText('Choose at least one sender');

    await page.getByLabel('Google Workspace').check();
    await page.getByLabel('Other senders, one per line').fill('203.0.113.0/24\n2001:DB8::1\n_spf.service.example');
    await page.getByLabel(/^Send the reports to/).fill('dmarc@reports.example');
    await create.click();
    await expect(code).toHaveText([
        'v=spf1 include:_spf.google.com ip4:203.0.113.0/24 ip6:2001:db8::1 include:_spf.service.example ~all',
        'v=DMARC1; p=none; rua=mailto:dmarc@reports.example', 'v=DMARC1',
    ]);
    await expect(page.locator('.tool-results')).toContainText('TXT record at example.com._report._dmarc.reports.example');
    await expect(page.locator('.tool-results')).toContainText('about 2 of the 10');

    for (const bad of ['300.1.1.1', '10.0.0.0/33', '2001:db8::/129', 'two words', '<img src=x>', '10.0.0.1/8/8']) {
        await page.getByLabel('Other senders, one per line').fill(bad);
        await create.click();
        await expect(page.getByRole('status')).toContainText(bad);
        await expect(code).toHaveCount(0);
    }
    await page.getByLabel('Other senders, one per line').fill('');
    for (const name of ['iCloud Mail', 'Migadu', 'Mailgun']) await page.getByLabel(name).check();
    await create.click();
    await expect(page.locator('.tool-results')).toContainText('SPF allows 10');

    await page.route('**/api/posture/*', route => route.fulfill({ json: report('example.com', { checks: [
        check('spf', 'warn', 'soft_fail', 15, 20, { record: 'v=spf1 +include:_spf.google.com include:mail.zendesk.com a:web.example.com ip4:198.51.100.7 redirect=_spf.old.example' }),
        check('dmarc', 'warn', 'quarantine', 15, 25, { record: 'v=DMARC1; p=quarantine; rua=mailto:me@example.com!10m,mailto:b@x.example; sp=none' }),
    ] }) }));
    await page.getByRole('button', { name: 'Start from what is published now' }).click();
    await expect(page.getByRole('status')).toContainText('Filled in');
    await expect(page.getByLabel('Zendesk')).toBeChecked();
    await expect(page.getByLabel('Migadu')).not.toBeChecked();
    await create.click();
    await expect(code).toHaveText([
        'v=spf1 include:_spf.google.com include:mail.zendesk.com a:web.example.com ip4:198.51.100.7 include:_spf.old.example -all',
        'v=DMARC1; p=quarantine; rua=mailto:me@example.com',
    ]);
    await expectAccessible(page);

    await page.getByLabel('This domain never sends or receives mail').check();
    await create.click();
    await expect(code).toHaveText(['v=spf1 -all', 'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:me@example.com', 'v=DKIM1; p=', '0 .']);
    await expect(page.getByRole('link', { name: 'Check it after publishing' })).toHaveAttribute('href', '/email-security-check/?d=example.com');
    expect(errors).toEqual([]);
});

test('the privacy checkup remembers ticks in this browser, in either language', async ({ page }) => {
    const errors = await open(page, '/privacy-checkup/');
    const sent = [];
    page.on('request', request => { if (request.method() !== 'GET') sent.push(request.url()); });
    const boxes = page.locator('.checkup input[type=checkbox]');
    await expect(boxes).toHaveCount(15);
    await expect(page.getByRole('status')).toHaveText('0 of 15 steps done');
    await page.getByRole('checkbox', { name: 'Give your email its own password' }).check();
    await page.getByText('Use a password manager', { exact: true }).click();
    await expect(page.getByRole('status')).toHaveText('2 of 15 steps done');
    await expect(page.locator('#tool-app')).toContainText('Next: Turn on a passkey');
    await expectAccessible(page);

    await page.goto('/ro/verificare-confidentialitate/', { waitUntil: 'networkidle' });
    await expect(page.getByRole('status')).toHaveText('2 din 15 pași făcuți');
    await expect(page.getByRole('checkbox', { name: 'Folosește un manager de parole' })).toBeChecked();
    await page.getByRole('button', { name: 'Ia-o de la capăt' }).click();
    await expect(page.getByRole('status')).toHaveText('0 din 15 pași făcuți');
    await page.reload();
    await expect(page.getByRole('status')).toHaveText('0 din 15 pași făcuți');
    for (const box of await boxes.all()) await box.check();
    await expect(page.locator('#tool-app')).toContainText('Gata.');
    expect(sent).toEqual([]);
    expect(errors).toEqual([]);
});
