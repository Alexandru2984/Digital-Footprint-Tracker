#!/usr/bin/env node
// Submits URLs from frontend/sitemap.xml to the IndexNow API (Bing, Yandex,
// Seznam, Naver). Defaults to --dry-run so accidental invocations never emit
// outbound traffic; pass --submit explicitly after deploying new/updated pages.
import { readdirSync, readFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function parseArgs(argv) {
    const opts = {
        sitemap: join(repoRoot, 'frontend', 'sitemap.xml'),
        frontendDir: join(repoRoot, 'frontend'),
        keyFile: null,
        endpoint: 'https://api.indexnow.org/indexnow',
        submit: false,
        dryRun: true,
        timeoutMs: 15000,
    };
    for (let i = 0; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--submit') {
            opts.submit = true;
            opts.dryRun = false;
        } else if (arg === '--dry-run') {
            opts.submit = false;
            opts.dryRun = true;
        } else if (arg === '--sitemap' && argv[i + 1]) {
            opts.sitemap = resolve(argv[++i]);
        } else if (arg === '--frontend-dir' && argv[i + 1]) {
            opts.frontendDir = resolve(argv[++i]);
        } else if (arg === '--key-file' && argv[i + 1]) {
            opts.keyFile = resolve(argv[++i]);
        } else if (arg === '--endpoint' && argv[i + 1]) {
            opts.endpoint = argv[++i];
        } else if (arg === '--help' || arg === '-h') {
            console.log(
                'Usage: node scripts/submit-indexnow.mjs [--dry-run | --submit] '
                + '[--sitemap PATH] [--key-file PATH] [--endpoint URL]'
            );
            process.exit(0);
        } else {
            throw new Error(`Unknown argument: ${arg}`);
        }
    }
    return opts;
}

function discoverKeyFile(frontendDir) {
    const matches = readdirSync(frontendDir)
        .filter(name => /^[0-9a-f]{32}\.txt$/i.test(name))
        .sort();
    if (matches.length !== 1) {
        throw new Error(
            `Expected exactly 1 IndexNow 32-hex key file in ${frontendDir}, found ${matches.length}`
        );
    }
    return join(frontendDir, matches[0]);
}

function parseSitemapURLs(sitemapPath) {
    const xml = readFileSync(sitemapPath, 'utf8');
    const urls = [];
    const seen = new Set();
    for (const match of xml.matchAll(/<loc>([^<]+)<\/loc>/gi)) {
        const raw = match[1].trim();
        let parsed;
        try {
            parsed = new URL(raw);
        } catch {
            throw new Error(`Invalid URL in sitemap: ${raw}`);
        }
        if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
            throw new Error(`Unsupported URL scheme in sitemap: ${raw}`);
        }
        if (!seen.has(parsed.href)) {
            seen.add(parsed.href);
            urls.push(parsed.href);
        }
    }
    if (urls.length === 0) {
        throw new Error(`No <loc> entries found in ${sitemapPath}`);
    }
    return urls;
}

async function main() {
    const opts = parseArgs(process.argv.slice(2));
    const keyPath = opts.keyFile || discoverKeyFile(opts.frontendDir);
    const keyFileName = basename(keyPath);
    const expectedKey = keyFileName.replace(/\.txt$/i, '');
    const keyBody = readFileSync(keyPath, 'utf8').trim();
    if (!/^[a-zA-Z0-9-]{8,128}$/.test(keyBody) || keyBody !== expectedKey) {
        throw new Error(`IndexNow key file ${keyFileName} contents must match its filename`);
    }

    const urlList = parseSitemapURLs(opts.sitemap);
    const first = new URL(urlList[0]);
    const host = first.host;
    for (const u of urlList) {
        if (new URL(u).host !== host) {
            throw new Error(`Mixed host in sitemap: expected ${host}, got ${new URL(u).host}`);
        }
    }

    const payload = {
        host,
        key: keyBody,
        keyLocation: `${first.origin}/${keyFileName}`,
        urlList,
    };

    if (!opts.submit) {
        console.log(JSON.stringify({ mode: 'dry-run', urlCount: urlList.length, payload }, null, 2));
        return;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs);
    try {
        const res = await fetch(opts.endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json; charset=utf-8' },
            body: JSON.stringify(payload),
            signal: controller.signal,
        });
        const text = await res.text();
        if (res.status !== 200 && res.status !== 202) {
            throw new Error(`IndexNow endpoint returned HTTP ${res.status}: ${text.slice(0, 200)}`);
        }
        console.log(`indexnow: submitted ${urlList.length} URL(s) for ${host} (HTTP ${res.status}).`);
    } finally {
        clearTimeout(timer);
    }
}

main().catch(err => {
    console.error(`submit-indexnow: ${err.message}`);
    process.exit(1);
});
