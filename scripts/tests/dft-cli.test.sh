#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly SCRIPT_DIR
REPOSITORY_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"
readonly REPOSITORY_ROOT
readonly CLI="${REPOSITORY_ROOT}/scripts/dft-cli.mjs"

if ! command -v node >/dev/null 2>&1; then
    echo "dft-cli.test.sh: node not available; skipping." >&2
    exit 0
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf -- "${TMP_DIR}"
}
trap cleanup EXIT

node --input-type=module - "${CLI}" "${TMP_DIR}" <<'EOF'
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [cliPath, tmpDir] = process.argv.slice(2);
const cli = await import(pathToFileURL(cliPath).href);

// 1. Missing API key fails with exit code 1.
const missingKeyCode = await cli.runCli(['--target', 'example.com'], {});
assert.equal(missingKeyCode, 1, 'missing DFT_API_KEY must fail with code 1');

// 2. Spin up an offline mock API server covering polling, remediation, SARIF, and STIX.
let pollCount = 0;
let currentFixes = [];
let currentRiskScore = 40;
let seenAuthHeader = '';

const server = http.createServer((req, res) => {
    seenAuthHeader = req.headers.authorization || '';
    if (req.method === 'POST' && req.url === '/api/scan') {
        pollCount = 0;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ scanID: '11111111-2222-3333-4444-555555555555' }));
        return;
    }
    if (req.method === 'GET' && req.url === '/api/results/11111111-2222-3333-4444-555555555555') {
        pollCount += 1;
        const status = pollCount < 2 ? 'pending' : 'completed';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
            scanID: '11111111-2222-3333-4444-555555555555',
            status,
            riskScore: currentRiskScore,
            riskLevel: currentRiskScore >= 75 ? 'Critical' : 'Medium',
            results: [{ source: 'WebPosture', type: 'security_headers' }],
        }));
        return;
    }
    if (req.method === 'GET' && req.url === '/api/scans/11111111-2222-3333-4444-555555555555/remediation') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(currentFixes));
        return;
    }
    if (req.method === 'GET' && req.url === '/api/export/11111111-2222-3333-4444-555555555555/sarif') {
        res.writeHead(200, { 'Content-Type': 'application/sarif+json' });
        res.end(JSON.stringify({ version: '2.1.0', runs: [{ results: [] }] }));
        return;
    }
    if (req.method === 'GET' && req.url === '/api/export/11111111-2222-3333-4444-555555555555/stix') {
        res.writeHead(200, { 'Content-Type': 'application/stix+json' });
        res.end(JSON.stringify({ type: 'bundle', spec_version: '2.1', objects: [] }));
        return;
    }
    res.writeHead(404);
    res.end('not found');
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;

try {
    // 2a. Active high fix fails --fail-on high with exit code 2 and writes SARIF/STIX/summary.
    currentRiskScore = 62;
    currentFixes = [{ id: 'dmarc:example.com', priority: 'high', target: 'example.com', title: 'Add DMARC policy' }];
    const sarifOut = join(tmpDir, 'out.sarif.json');
    const stixOut = join(tmpDir, 'out.stix.json');
    const summaryOut = join(tmpDir, 'summary.md');
    const failCode = await cli.runCli([
        '--url', baseUrl,
        '--target', 'example.com',
        '--fail-on', 'high',
        '--poll-ms', '50',
        '--sarif', sarifOut,
        '--stix', stixOut,
        '--summary', summaryOut,
    ], { DFT_API_KEY: 'dft_test_token_value' });
    assert.equal(failCode, 2, 'active high fix must trigger exit code 2');
    assert.equal(seenAuthHeader, 'Bearer dft_test_token_value');
    assert.equal(JSON.parse(readFileSync(sarifOut, 'utf8')).version, '2.1.0');
    assert.equal(JSON.parse(readFileSync(stixOut, 'utf8')).spec_version, '2.1');
    assert.match(readFileSync(summaryOut, 'utf8'), /FAIL/);

    // 2b. Suppressed accepted_risk fix passes --fail-on high with exit code 0.
    currentRiskScore = 40;
    currentFixes = [{
        id: 'dmarc:example.com',
        priority: 'high',
        target: 'example.com',
        title: 'Add DMARC policy',
        decision: { status: 'accepted_risk', active: true },
    }];
    const passCode = await cli.runCli([
        '--url', baseUrl,
        '--target', 'example.com',
        '--fail-on', 'high',
        '--poll-ms', '50',
    ], { DFT_API_KEY: 'dft_test_token_value' });
    assert.equal(passCode, 0, 'accepted_risk fix must not fail policy gate');

    // 2c. --min-risk-score breaches even with no active fixes.
    currentRiskScore = 80;
    const scoreFailCode = await cli.runCli([
        '--url', baseUrl,
        '--target', 'example.com',
        '--fail-on', 'none',
        '--min-risk-score', '75',
        '--poll-ms', '50',
    ], { DFT_API_KEY: 'dft_test_token_value' });
    assert.equal(scoreFailCode, 2, '--min-risk-score threshold breach must return exit code 2');
} finally {
    server.close();
}
console.log('dft-cli tests passed.');
EOF
