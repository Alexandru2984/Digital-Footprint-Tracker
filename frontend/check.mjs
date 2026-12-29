import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDataBlock, listPages } from './pages.mjs';

const frontendDir = dirname(fileURLToPath(import.meta.url));
const repositoryDir = resolve(frontendDir, '..');
// Derived, not listed. Three legal pages were added to this directory and to
// no list, so nothing here checked them: not the inline-handler ban, not the
// first-party rule, not SRI. A page that exists is a page that ships.
const pages = listPages(frontendDir);
if (pages.length === 0) fail('no pages found to check');
const inlineHashes = [];

function fail(message) {
    throw new Error(message);
}

for (const page of pages) {
    const html = readFileSync(join(frontendDir, page), 'utf8');

    const inlineHandler = html.match(/<[a-z][^>]*\son[a-z]+\s*=/i);
    if (inlineHandler) fail(`${page}: inline event handler violates script-src CSP`);

    if (/<script\b[^>]*\bsrc=["']https?:\/\//i.test(html)) {
        fail(`${page}: scripts must be served first-party`);
    }
    const linkTag = /<link\b([^>]*)>/gi;
    let linkMatch;
    while ((linkMatch = linkTag.exec(html))) {
        if (/\brel=["']stylesheet["']/i.test(linkMatch[1])) {
            if (/\bhref=["']https?:\/\//i.test(linkMatch[1])) {
                fail(`${page}: stylesheets must be served first-party`);
            }
            if (!/\bintegrity=["']sha384-[^"']+["']/i.test(linkMatch[1])) {
                fail(`${page}: stylesheet must carry a sha384 integrity attribute`);
            }
        }
    }

    const localScript = /<script\b([^>]*\bsrc=["']([^"']+)["'][^>]*)>/gi;
    let scriptMatch;
    while ((scriptMatch = localScript.exec(html))) {
        const tagAttrs = scriptMatch[1];
        const rawSrc = scriptMatch[2];
        const assetPath = rawSrc.split(/[?#]/, 1)[0];
        if (!assetPath.startsWith('/')) fail(`${page}: script path must be origin-relative`);
        if (!existsSync(join(frontendDir, assetPath.slice(1)))) {
            fail(`${page}: missing script ${assetPath}`);
        }
        if (!/\?v=[0-9a-f]{12}$/.test(rawSrc)) {
            fail(`${page}: script ${assetPath} must carry a content-version query (?v=...)`);
        }
        if (!/\bintegrity=["']sha384-[^"']+["']/i.test(tagAttrs)) {
            fail(`${page}: script ${assetPath} must carry a sha384 integrity attribute`);
        }
    }

    const integrityTag = /<(?:script|link)\b([^>]*\bintegrity=["']sha384-([^"']+)["'][^>]*)>/gi;
    let integrityMatch;
    while ((integrityMatch = integrityTag.exec(html))) {
        const assetMatch = /\b(?:src|href)=["']([^"']+)["']/i.exec(integrityMatch[1]);
        if (!assetMatch) fail(`${page}: integrity attribute has no local asset`);
        const assetPath = assetMatch[1].split(/[?#]/, 1)[0];
        if (!assetPath.startsWith('/')) fail(`${page}: integrity asset must be origin-relative`);
        const asset = readFileSync(join(frontendDir, assetPath.slice(1)));
        const actual = createHash('sha384').update(asset).digest('base64');
        if (actual !== integrityMatch[2]) fail(`${page}: stale SRI for ${assetPath}`);
    }

    // A cache-busting query that does not follow the file is how a stale edge
    // object gets paired with a fresh SRI hash, which makes the browser drop the
    // asset entirely. Derived by sri.mjs; verified here against the bytes.
    const versioned = /\b(?:href|src)=["'](\/[^"'?#]+)\?v=([^"'#]*)["']/gi;
    let versionMatch;
    while ((versionMatch = versioned.exec(html))) {
        const asset = readFileSync(join(frontendDir, versionMatch[1].slice(1)));
        const expected = createHash('sha256').update(asset).digest('hex').slice(0, 12);
        if (versionMatch[2] !== expected) {
            fail(`${page}: ${versionMatch[1]} is versioned ?v=${versionMatch[2]} but its content hashes to ${expected}`);
        }
    }

    const inlineScript = /<script(?![^>]*\bsrc=)([^>]*)>([\s\S]*?)<\/script>/gi;
    while ((scriptMatch = inlineScript.exec(html))) {
        const attributes = scriptMatch[1];
        const source = scriptMatch[2];
        if (isDataBlock(attributes)) {
            JSON.parse(source);
            continue;
        }
        // Parse without executing browser code.
        new Function(source);
        inlineHashes.push(createHash('sha256').update(source).digest('base64'));
    }
}

// On-demand scripts and stylesheets are versioned in app.js the way pages
// version theirs, and every one of them must be: an unversioned URL is the
// stale-edge failure again.
{
    const appSource = readFileSync(join(frontendDir, 'app.js'), 'utf8');
    for (const call of appSource.matchAll(/(?:loadScriptOnce|loadStylesheetOnce)\((["'])([^"']*)\1\)/g)) {
        const match = /^(\/[^"'?#]+)\?v=([0-9a-f]{12})$/.exec(call[2]);
        if (!match) fail(`app.js: on-demand asset ${call[2]} is not content-versioned`);
        const expected = createHash('sha256').update(readFileSync(join(frontendDir, match[1].slice(1)))).digest('hex').slice(0, 12);
        if (match[2] !== expected) {
            fail(`app.js: ${match[1]} is versioned ?v=${match[2]} but its content hashes to ${expected}`);
        }
    }
}

// Derived, like the pages: a script added to this directory is checked.
const scripts = readdirSync(frontendDir).filter(name => name.endsWith('.js') && !/^(?:d3|qrcode|leaflet)/.test(name));
for (const script of scripts) {
    new Function(readFileSync(join(frontendDir, script), 'utf8'));
}

const firstPartySource = pages.concat(scripts)
    .map(file => readFileSync(join(frontendDir, file), 'utf8'))
    .join('\n');
if (/localStorage\.(?:getItem|setItem)\(\s*["']authToken["']/i.test(firstPartySource)) {
    fail('Bearer credentials must not be persisted in localStorage');
}
if (/document\.write\s*\(/.test(firstPartySource)) {
    fail('First-party code must not use the document.write HTML parser sink');
}
if (!readFileSync(join(frontendDir, 'investigation.js'), 'utf8').includes("default-src \\'none\\'")) {
    fail('Generated investigation reports require a deny-by-default embedded CSP');
}
const darkWebSource = readFileSync(join(frontendDir, 'dark-web.js'), 'utf8');
if (/\.innerHTML\s*=/.test(darkWebSource)) {
    fail('dark-web.js must render untrusted worker data without innerHTML');
}
for (const script of scripts.filter(name => name === 'status.js' || name === 'reset-password.js' || name.startsWith('tool'))) {
    if (/\.(?:innerHTML|outerHTML)\s*=|insertAdjacentHTML/.test(readFileSync(join(frontendDir, script), 'utf8'))) {
        fail(`${script} must render outside data without an HTML parser sink`);
    }
}
for (const required of ['dark-web-overlay', 'dark-web-form', 'dark-web-jobs', 'dark-web-findings']) {
    if (!readFileSync(join(frontendDir, 'index.html'), 'utf8').includes(`id="${required}"`)) {
        fail(`index.html: missing dark-web UI element #${required}`);
    }
}

const csp = readFileSync(join(repositoryDir, 'ops/nginx/snippets/swift-csp.conf'), 'utf8');
const scriptDirective = /script-src ([^;]+);/.exec(csp)?.[1];
if (!scriptDirective) fail('CSP script-src directive is missing');
if (!scriptDirective.includes("'nonce-$request_id'")) {
    fail('CSP must expose a per-request nginx nonce for Cloudflare JSD');
}
if (scriptDirective.includes("'unsafe-inline'")) {
    fail('CSP script-src must not permit unsafe-inline');
}
const configuredHashes = [...csp.matchAll(/'sha256-([^']+)'/g)].map(match => match[1]);
const expected = new Set(inlineHashes);
const configured = new Set(configuredHashes);
if (configuredHashes.length !== configured.size) fail('CSP contains duplicate script hashes');
if (expected.size !== configured.size || [...expected].some(hash => !configured.has(hash))) {
    fail(`CSP hash drift: expected ${[...expected].join(' ')}, found ${[...configured].join(' ')}`);
}

// Verify RFC 9116 security.txt copies match and have a valid future Expires date.
{
    const rootSec = readFileSync(join(frontendDir, 'security.txt'), 'utf8');
    const wellKnownSec = readFileSync(join(frontendDir, '.well-known/security.txt'), 'utf8');
    if (rootSec !== wellKnownSec) {
        fail('frontend/security.txt and frontend/.well-known/security.txt must be identical');
    }
    if (!/^Contact:\s+\S+/m.test(rootSec) || !/^Canonical:\s+https:\/\//m.test(rootSec)) {
        fail('security.txt must include Contact and HTTPS Canonical fields');
    }
    const expMatch = /^Expires:\s+(\S+)/m.exec(rootSec);
    if (!expMatch || Number.isNaN(Date.parse(expMatch[1])) || Date.parse(expMatch[1]) <= Date.now()) {
        fail('security.txt Expires must be a valid future ISO-8601 timestamp');
    }
}

// Verify every live backend route in APIKeyRoutePolicy.swift is documented in openapi.yaml.
{
    const policySource = readFileSync(join(repositoryDir, 'Sources/App/Middleware/APIKeyRoutePolicy.swift'), 'utf8');
    const openapiSource = readFileSync(join(frontendDir, 'openapi.yaml'), 'utf8');
    const normalizePath = raw => {
        const parts = raw.split('/').filter(Boolean).map(seg => (seg.startsWith(':') || /^\{[^}]+\}$/.test(seg)) ? '{}' : seg);
        return '/' + parts.join('/');
    };

    const backendRoutes = new Set();
    for (const m of policySource.matchAll(/Rule\(\.([A-Z]+),\s*"([^"]+)"/g)) {
        backendRoutes.add(`${m[1]} ${normalizePath(m[2])}`);
    }
    if (backendRoutes.size < 80) fail('Failed to parse APIKeyRoutePolicy.swift routes');

    const openapiRoutes = new Set();
    let inPaths = false;
    let currentPath = null;
    const httpMethods = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']);
    for (const rawLine of openapiSource.split(/\r?\n/)) {
        if (/^paths:\s*$/.test(rawLine)) { inPaths = true; continue; }
        if (!inPaths) continue;
        if (/^[A-Za-z0-9_-]+:\s*$/.test(rawLine)) { inPaths = false; continue; }
        const pathMatch = /^  (\/\S*):\s*$/.exec(rawLine);
        if (pathMatch) {
            currentPath = normalizePath(pathMatch[1]);
            continue;
        }
        const methodMatch = /^    ([a-z]+):\s*$/.exec(rawLine);
        if (methodMatch && currentPath && httpMethods.has(methodMatch[1])) {
            openapiRoutes.add(`${methodMatch[1].toUpperCase()} ${currentPath}`);
        }
    }

    const undocumented = [...backendRoutes].filter(r => !openapiRoutes.has(r));
    if (undocumented.length) {
        fail(`openapi.yaml is missing ${undocumented.length} live backend route(s): ${undocumented.join(', ')}`);
    }
    const staleDoc = [...openapiRoutes].filter(r => !backendRoutes.has(r));
    if (staleDoc.length) {
        fail(`openapi.yaml documents ${staleDoc.length} unknown route(s) not in APIKeyRoutePolicy.swift: ${staleDoc.join(', ')}`);
    }
}

console.log(`Frontend integrity checks passed (${pages.length} pages, ${inlineHashes.length} inline scripts, OpenAPI 100% route parity).`);
