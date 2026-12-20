#!/usr/bin/env node

// Lightweight zero-dependency CI/CD EASM gate CLI for Digital Footprint Tracker.
//
// Reads the API key strictly from the `DFT_API_KEY` environment variable so
// credentials never appear in process arguments or shell history. Triggers a
// scan via POST /api/scan, waits for completion, evaluates remediation & risk
// thresholds (respecting active accepted_risk / mitigated triage decisions),
// optionally writes SARIF 2.1.0, STIX 2.1, and Markdown summaries, and exits:
//   0 — scan completed and policy gate passed
//   2 — scan completed but policy gate failed
//   1 — invalid usage, missing credentials, network/API failure, or timeout

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { pathToFileURL } from 'node:url';

const SEVERITY_RANK = Object.freeze({
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    none: 99,
});

export function parseArgs(argv) {
    const opts = {
        url: (process.env.DFT_URL || 'https://swift.micutu.com').replace(/\/+$/, ''),
        target: '',
        failOn: 'high',
        minRiskScore: null,
        sarif: null,
        stix: null,
        summary: null,
        timeoutSeconds: 300,
        pollMs: 2500,
        help: false,
    };

    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        const next = () => {
            if (i + 1 >= argv.length) throw new Error(`Missing value for ${arg}`);
            i += 1;
            return argv[i];
        };
        switch (arg) {
            case '-h':
            case '--help':
                opts.help = true;
                break;
            case '--url':
                opts.url = next().replace(/\/+$/, '');
                break;
            case '--target':
                opts.target = next().trim();
                break;
            case '--fail-on':
                opts.failOn = next().trim().toLowerCase();
                break;
            case '--min-risk-score': {
                const raw = Number.parseInt(next(), 10);
                if (!Number.isInteger(raw) || raw < 0 || raw > 100) {
                    throw new Error('--min-risk-score must be an integer between 0 and 100.');
                }
                opts.minRiskScore = raw;
                break;
            }
            case '--sarif':
                opts.sarif = next();
                break;
            case '--stix':
                opts.stix = next();
                break;
            case '--summary':
                opts.summary = next();
                break;
            case '--timeout': {
                const sec = Number.parseInt(next(), 10);
                if (!Number.isInteger(sec) || sec < 5 || sec > 900) {
                    throw new Error('--timeout must be an integer between 5 and 900 seconds.');
                }
                opts.timeoutSeconds = sec;
                break;
            }
            case '--poll-ms': {
                const ms = Number.parseInt(next(), 10);
                if (!Number.isInteger(ms) || ms < 50 || ms > 30000) {
                    throw new Error('--poll-ms must be an integer between 50 and 30000.');
                }
                opts.pollMs = ms;
                break;
            }
            default:
                throw new Error(`Unknown argument: ${arg}`);
        }
    }

    if (!opts.help) {
        if (!opts.target) throw new Error('--target is required.');
        if (!Object.prototype.hasOwnProperty.call(SEVERITY_RANK, opts.failOn)) {
            throw new Error('--fail-on must be one of: critical, high, medium, low, none.');
        }
        let parsedUrl;
        try {
            parsedUrl = new URL(opts.url);
        } catch {
            throw new Error(`Invalid --url: ${opts.url}`);
        }
        if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
            throw new Error('--url must use http:// or https://.');
        }
    }
    return opts;
}

export function isSuppressedFix(fix) {
    const d = fix && fix.decision;
    return !!(d && d.active && (d.status === 'accepted_risk' || d.status === 'mitigated'));
}

export function evaluatePolicy({ riskScore, fixes, failOn, minRiskScore }) {
    const thresholdRank = SEVERITY_RANK[failOn];
    const activeFixes = (fixes || []).filter((f) => !isSuppressedFix(f));
    const suppressedFixes = (fixes || []).filter((f) => isSuppressedFix(f));
    const breachingFixes = activeFixes.filter((f) => {
        const rank = Object.prototype.hasOwnProperty.call(SEVERITY_RANK, f.priority)
            ? SEVERITY_RANK[f.priority]
            : SEVERITY_RANK.low;
        return rank <= thresholdRank;
    });
    const reasons = [];
    if (breachingFixes.length > 0) {
        reasons.push(`${breachingFixes.length} active remediation fix(es) at or above '${failOn}'`);
    }
    if (minRiskScore !== null && Number(riskScore) >= minRiskScore) {
        reasons.push(`riskScore ${riskScore} reached threshold ${minRiskScore}`);
    }
    return {
        passed: reasons.length === 0,
        reasons,
        activeFixes,
        suppressedFixes,
        breachingFixes,
    };
}

export function formatMarkdownSummary({ target, scanID, riskScore, riskLevel, resultCount, evaluation, failOn }) {
    const lines = [
        `## Digital Footprint Tracker — EASM Gate`,
        '',
        `- **Target:** \`${target}\``,
        `- **Scan ID:** \`${scanID}\``,
        `- **Risk:** **${riskScore}/100 (${riskLevel})**`,
        `- **Findings:** ${resultCount} total · ${evaluation.activeFixes.length} active fixes · ${evaluation.suppressedFixes.length} suppressed`,
        `- **Policy (\`--fail-on ${failOn}\`):** ${evaluation.passed ? 'PASS' : 'FAIL — ' + evaluation.reasons.join('; ')}`,
    ];
    if (evaluation.activeFixes.length > 0) {
        lines.push('', '| Priority | Target | Remediation |', '| --- | --- | --- |');
        for (const fix of evaluation.activeFixes.slice(0, 20)) {
            const p = String(fix.priority || 'low').toUpperCase();
            const t = String(fix.target || target).replace(/\|/g, '\\|');
            const title = String(fix.title || '').replace(/\|/g, '\\|');
            lines.push(`| ${p} | \`${t}\` | ${title} |`);
        }
    }
    return lines.join('\n') + '\n';
}

function writeOutputFile(filePath, content) {
    mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, content, 'utf8');
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function apiRequest(baseUrl, path, { method = 'GET', apiKey, body = null } = {}) {
    const headers = { Accept: 'application/json' };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers,
        body: body !== null ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    if (!res.ok) {
        throw new Error(`API ${method} ${path} failed with HTTP ${res.status}: ${text.slice(0, 300)}`);
    }
    return { status: res.status, text };
}

export async function runCli(argv, env = process.env) {
    let opts;
    try {
        opts = parseArgs(argv);
    } catch (err) {
        process.stderr.write(`dft-cli: ${err.message}\n`);
        return 1;
    }

    if (opts.help) {
        process.stdout.write(
            'Usage: DFT_API_KEY=<key> node scripts/dft-cli.mjs --target <target> [options]\n'
            + 'Options:\n'
            + '  --url <baseURL>          API base URL (default: $DFT_URL or https://swift.micutu.com)\n'
            + '  --target <value>         Target domain, email, IP, or username\n'
            + '  --fail-on <level>        critical | high | medium | low | none (default: high)\n'
            + '  --min-risk-score <0-100> Fail if scan riskScore >= threshold\n'
            + '  --sarif <path>           Save OASIS SARIF 2.1.0 report to path\n'
            + '  --stix <path>            Save OASIS STIX 2.1 bundle to path\n'
            + '  --summary <path>         Write Markdown summary (e.g. $GITHUB_STEP_SUMMARY)\n'
            + '  --timeout <seconds>      Max wait seconds for scan completion (default: 300)\n'
            + '  --poll-ms <ms>           Poll interval in ms (default: 2500)\n'
        );
        return 0;
    }

    const apiKey = (env.DFT_API_KEY || '').trim();
    if (!apiKey) {
        process.stderr.write('dft-cli: DFT_API_KEY environment variable is required.\n');
        return 1;
    }

    const apiPrefix = opts.url.endsWith('/api') ? '' : '/api';
    try {
        const started = await apiRequest(opts.url, `${apiPrefix}/scan`, {
            method: 'POST',
            apiKey,
            body: { input: opts.target },
        });
        const startPayload = JSON.parse(started.text);
        const scanID = startPayload.scanID || startPayload.id;
        if (!scanID) throw new Error('Scan creation response did not include scanID.');

        const deadline = Date.now() + opts.timeoutSeconds * 1000;
        let scanData = null;
        while (Date.now() <= deadline) {
            const res = await apiRequest(opts.url, `${apiPrefix}/results/${encodeURIComponent(scanID)}`, { apiKey });
            scanData = JSON.parse(res.text);
            if (scanData.status === 'completed' || scanData.status === 'failed') break;
            await sleep(opts.pollMs);
        }
        if (!scanData || (scanData.status !== 'completed' && scanData.status !== 'failed')) {
            throw new Error(`Timed out waiting for scan ${scanID} after ${opts.timeoutSeconds}s.`);
        }
        if (scanData.status === 'failed') {
            throw new Error(`Scan ${scanID} ended in status 'failed'.`);
        }

        const remRes = await apiRequest(opts.url, `${apiPrefix}/scans/${encodeURIComponent(scanID)}/remediation`, { apiKey });
        const fixes = JSON.parse(remRes.text);
        const riskScore = Number(scanData.riskScore || 0);
        const riskLevel = String(scanData.riskLevel || 'Low');
        const resultCount = Array.isArray(scanData.results) ? scanData.results.length : 0;

        if (opts.sarif) {
            const sarif = await apiRequest(opts.url, `${apiPrefix}/export/${encodeURIComponent(scanID)}/sarif`, { apiKey });
            writeOutputFile(opts.sarif, sarif.text);
        }
        if (opts.stix) {
            const stix = await apiRequest(opts.url, `${apiPrefix}/export/${encodeURIComponent(scanID)}/stix`, { apiKey });
            writeOutputFile(opts.stix, stix.text);
        }

        const evaluation = evaluatePolicy({
            riskScore,
            fixes,
            failOn: opts.failOn,
            minRiskScore: opts.minRiskScore,
        });
        const md = formatMarkdownSummary({
            target: opts.target,
            scanID,
            riskScore,
            riskLevel,
            resultCount,
            evaluation,
            failOn: opts.failOn,
        });
        if (opts.summary) writeOutputFile(opts.summary, md);
        process.stdout.write(md);
        return evaluation.passed ? 0 : 2;
    } catch (err) {
        process.stderr.write(`dft-cli: ${err.message}\n`);
        return 1;
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    runCli(process.argv.slice(2)).then((code) => {
        process.exitCode = code;
    });
}
