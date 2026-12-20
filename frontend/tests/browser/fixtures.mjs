export async function mockAPI(page, options = {}) {
    const authenticated = Boolean(options.authenticated);
    const admin = Boolean(options.admin);
    const malicious = '<img data-browser-xss src=x onerror="window.__browserXSS=true">';
    const blankTile = Buffer.from(
        'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=',
        'base64'
    );

    await page.route('https://*.tile.openstreetmap.org/**', async route => {
        await route.fulfill({
            status: 200,
            contentType: 'image/png',
            body: blankTile,
        });
    });

    await page.route('**/api/**', async route => {
        const pathname = new URL(route.request().url()).pathname;
        if (pathname.startsWith('/api/badge/')) {
            const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="186" height="20" role="img" aria-label="Security Posture: A (85/100)"><rect width="104" height="20" fill="#1e293b"/><rect x="104" width="82" height="20" fill="#047857"/></svg>';
            await route.fulfill({
                status: 200,
                contentType: 'image/svg+xml; charset=utf-8',
                body: svg,
            });
            return;
        }
        let status = 200;
        let body = {};

        if (pathname === '/api/auth/me') {
            if (!authenticated) {
                status = 401;
                body = { reason: 'not_authenticated' };
            } else {
                body = {
                    id: '00000000-0000-4000-8000-000000000001',
                    username: 'browser-tester',
                    isAdmin: admin,
                    emailVerified: true,
                    twoFactorEnabled: false,
                };
            }
        } else if (pathname === '/api/share') {
            body = {
                scan: {
                    id: '00000000-0000-4000-8000-0000000000aa',
                    input: 'shared-target',
                    status: 'completed',
                    completedAt: 1787000000,
                    scannedAt: 1787000000,
                    unavailableSources: ['Reddit', malicious],
                },
                results: [
                    { id: null, source: 'GitHubAccountCheck', type: 'account_presence', confidenceScore: 0.9,
                      rawData: 'GitHub account found.', metadata: null },
                    { id: null, source: malicious, type: 'account_presence', confidenceScore: 0.8,
                      rawData: malicious, metadata: null },
                ],
            };
        } else if (pathname === '/api/results/00000000-0000-4000-8000-0000000000bb') {
            body = {
                scanID: '00000000-0000-4000-8000-0000000000bb', input: 'alice@example.com', status: 'completed',
                completedAt: 1787000000, scannedAt: 1787000000, unavailableSources: [],
                skippedChecks: ['ExposedFiles', malicious], skipReason: 'ownership', targetVerified: false,
                results: [
                    { id: null, source: 'GitHub', type: 'developer_identity', confidenceScore: 1, rawData: 'verified', metadata: null },
                    { id: null, source: 'Steam', type: 'account_presence', confidenceScore: 0.75, rawData: 'same name', metadata: null },
                    { id: null, source: 'AttackSurface', type: 'subdomain_takeover', confidenceScore: 0.9, rawData: 'takeover',
                      metadata: { subdomain: 'old.example.com', service: 'Azure', cname: malicious, domain: 'example.com' } },
                    { id: null, source: 'PassiveDNS', type: 'dns_history', confidenceScore: 0.8, rawData: 'history',
                      metadata: { domain: 'example.com', addresses: '104.21.25.147, 203.0.113.9', possibleOrigins: '203.0.113.9' } },
                    { id: null, source: 'MicrosoftTenant', type: 'microsoft_tenant', confidenceScore: 0.9, rawData: 'tenant',
                      metadata: { domain: 'example.com', org: malicious, namespace: 'Federated', federation: 'login.example.com',
                                  tenantID: '2d8cc8ba-8dda-4334-9e5c-fac2092e9bac', region: 'EU', domains: 'example.org,example.net' } },
                    { id: null, source: 'proxycheck.io', type: 'anonymizer', confidenceScore: 0.9, rawData: 'vpn',
                      metadata: { ip: '203.0.113.9', proxy: 'yes', connection: 'VPN', service: malicious } },
                    { id: null, source: 'crt.sh', type: 'shared_certificate', confidenceScore: 0.8, rawData: 'certs',
                      metadata: { domain: 'example.com', domains: malicious + ',example-old.com', linked: 'web:example-old.com' } },
                    { id: null, source: 'SiteMeta', type: 'tracking_id', confidenceScore: 0.8, rawData: 'ids',
                      metadata: { domain: 'example.com', ids: 'pub-1234567890123456,GTM-ABC123' } },
                    { id: null, source: 'SiteMeta', type: 'shared_tracker', confidenceScore: 0.75, rawData: 'shared',
                      metadata: { domain: 'example.com', username: 'pub-1234567890123456', domains: malicious + ',example.org', linked: 'web:example.org' } },
                ],
            };
        } else if (pathname === '/api/scans/00000000-0000-4000-8000-0000000000bb/remediation') {
            body = [
                { id: 'takeover:old.example.com', priority: 'critical', target: 'old.example.com',
                  title: 'Remove the dangling DNS record for old.example.com', why: malicious,
                  steps: ['If the subdomain is no longer used, delete its CNAME record.', malicious],
                  snippet: '; delete this record\nold.example.com. CNAME ' + malicious },
                { id: 'caa:example.com', priority: malicious, target: 'example.com',
                  title: malicious, why: 'A CAA record names the authorities allowed to issue.', steps: [], snippet: null },
            ];
        } else if (pathname === '/api/scans/00000000-0000-4000-8000-0000000000bb/exposure-diff') {
            if (!authenticated) {
                status = 401;
                body = { reason: 'not_authenticated' };
            } else {
                body = { current: null, previous: null, delta: {} };
            }
        } else if (pathname === '/api/scans/00000000-0000-4000-8000-0000000000bb/history') {
            if (!authenticated) {
                status = 401;
                body = { reason: 'not_authenticated' };
            } else {
                body = {
                    target: 'alice@example.com',
                    currentScanID: '00000000-0000-4000-8000-0000000000bb',
                    points: [
                        {
                            scanID: '00000000-0000-4000-8000-0000000000b9',
                            scannedAt: 1786800000,
                            riskScore: 38,
                            riskLevel: 'Medium',
                            resultCount: 11,
                            openPortCount: 3,
                            cveCount: 2,
                            subdomainCount: 4,
                        },
                        {
                            scanID: '00000000-0000-4000-8000-0000000000ba',
                            scannedAt: 1786900000,
                            riskScore: 24,
                            riskLevel: 'Low',
                            resultCount: 10,
                            openPortCount: 2,
                            cveCount: 1,
                            subdomainCount: 4,
                        },
                        {
                            scanID: '00000000-0000-4000-8000-0000000000bb',
                            scannedAt: 1787000000,
                            riskScore: 10,
                            riskLevel: 'Low',
                            resultCount: 9,
                            openPortCount: 1,
                            cveCount: 0,
                            subdomainCount: 3,
                        },
                    ],
                };
            }
        } else if (pathname.includes('/diff/')) {
            body = {
                scanA: {
                    scanID: '00000000-0000-4000-8000-0000000000ba',
                    input: 'alice@example.com',
                    status: 'completed',
                    scannedAt: 1786900000,
                    resultCount: 10,
                    riskScore: 24,
                    riskLevel: 'Low',
                },
                scanB: {
                    scanID: '00000000-0000-4000-8000-0000000000bb',
                    input: 'alice@example.com',
                    status: 'completed',
                    scannedAt: 1787000000,
                    resultCount: 9,
                    riskScore: 10,
                    riskLevel: 'Low',
                },
                new: [
                    { source: malicious, type: 'subdomain_takeover', rawData: malicious, risk: 'High' },
                ],
                removed: [
                    { source: 'InternetDB', type: 'open_port', rawData: 'Port 3389 closed ' + malicious, risk: 'Medium' },
                ],
                unchanged: [],
                surfaceA: {
                    openPortCount: 2,
                    cveCount: 1,
                    subdomainCount: 4,
                    hosts: [{ ip: '203.0.113.9', ports: ['443', '3389'] }],
                    cves: ['CVE-2024-1234 (203.0.113.9)'],
                    subdomains: ['api.example.com', 'dev.example.com'],
                    grades: { 'example.com': 'C' },
                },
                surfaceB: {
                    openPortCount: 1,
                    cveCount: 0,
                    subdomainCount: 3,
                    hosts: [{ ip: '203.0.113.9', ports: ['443'] }],
                    cves: [],
                    subdomains: ['api.example.com', malicious],
                    grades: { 'example.com': 'A' },
                },
                exposureDelta: {
                    newPorts: [],
                    closedPorts: [{ ip: '203.0.113.9', ports: ['3389'] }],
                    newCVEs: [],
                    resolvedCVEs: ['CVE-2024-1234 (203.0.113.9)'],
                    newSubdomains: [malicious],
                    removedSubdomains: ['dev.example.com'],
                    gradeChanges: [{ domain: 'example.com', from: 'C', to: 'A' }],
                },
            };
        } else if (pathname === '/api/identity/00000000-0000-4000-8000-0000000000bb') {
            body = {
                likelyName: null, emails: ['alice@example.com'], handles: [], confirmedAccounts: [], breaches: [], phones: [],
                exposedIPs: [], exposedServices: [], vulnerabilities: [], exposedDataClasses: [], timeline: [],
                riskScore: 10, riskLevel: 'Low', riskFactors: [],
                links: [
                    { from: 'alice@example.com', to: 'github: alice', kind: 'verified', source: 'GitHub', reason: 'verified email' },
                    { from: 'crates.io: alice', to: 'github: alice', kind: 'verified', source: 'crates.io', reason: 'signs in through GitHub' },
                    { from: 'alice', to: 'steam: alice', kind: 'inferred', source: 'Steam', reason: malicious },
                    { from: 'alice@example.com', to: malicious, kind: 'declared', source: malicious, reason: 'profile link' },
                ],
                attributions: [
                    { node: 'github: alice', score: 98, path: ['alice@example.com', 'github: alice'] },
                    { node: 'steam: alice', score: 22, path: ['alice@example.com', 'alice', 'steam: alice'] },
                    { node: 'twitter: ' + malicious, score: 90, path: ['alice@example.com', 'twitter: ' + malicious] },
                ],
                resultCount: 2,
            };
        } else if (pathname === '/api/stats') {
            body = { totalScans: 0, scansLast24h: 0, scansLast7d: 0, totalResults: 0, topSources: [] };
        } else if (pathname === '/api/plugins') {
            body = [];
        } else if (pathname === '/api/status') {
            body = {
                overallStatus: 'degraded',
                checkedAt: '2026-12-07T12:00:00Z',
                totalSources: 4,
                configuredSources: 3,
                operationalCount: 1,
                idleCount: 1,
                degradedCount: 1,
                unavailableCount: 0,
                unconfiguredCount: 1,
                averageLatencyMs: 420,
                sources: [
                    {
                        name: malicious,
                        description: 'Experimental source ' + malicious,
                        category: 'domain',
                        requiresAPIKey: false,
                        requiresOwnership: false,
                        status: 'degraded',
                        averageLatencyMs: 680,
                        canaryHealthy: true,
                        lastRunAt: '2026-12-07T11:58:00Z',
                    },
                    {
                        name: 'GitHub',
                        description: 'Developer profile, organizations and verified commit emails.',
                        category: 'username',
                        requiresAPIKey: false,
                        requiresOwnership: false,
                        status: 'operational',
                        averageLatencyMs: 160,
                        canaryHealthy: true,
                        lastRunAt: '2026-12-07T11:59:00Z',
                    },
                    {
                        name: 'ExposedFiles',
                        description: 'Content-verified exposed .env and backup checks on verified domains.',
                        category: 'domain',
                        requiresAPIKey: false,
                        requiresOwnership: true,
                        status: 'idle',
                        averageLatencyMs: null,
                        canaryHealthy: null,
                        lastRunAt: null,
                    },
                    {
                        name: 'Shodan',
                        description: 'Host services, banners and CVE enrichment.',
                        category: 'ip',
                        requiresAPIKey: true,
                        requiresOwnership: false,
                        status: 'unconfigured',
                        averageLatencyMs: null,
                        canaryHealthy: null,
                        lastRunAt: null,
                    },
                ],
            };
        } else if (pathname === '/api/admin/dashboard') {
            body = {
                totalScans: 3, totalUsers: 1, totalResults: 7, scansPerDay: [],
                topPlugins: [{ source: malicious, hitCount: 5 }, { source: 'Reddit', hitCount: 2 }],
                thirdPartyScans24h: 31,
                thirdPartyLeaders: [
                    { username: malicious, thirdPartyScans: 27, totalScans: 30, verifiedTargets: 0 },
                    { username: 'careful-user', thirdPartyScans: 4, totalScans: 12, verifiedTargets: 2 },
                ],
            };
        } else if (pathname === '/api/admin/plugin-health') {
            body = [
                {
                    plugin: malicious, status: 'failing', runs: 3, failures: 3, averageMilliseconds: 1200,
                    lastRunAt: '2026-08-24T00:00:00Z', lastSuccessAt: null,
                    lastFailureAt: '2026-08-24T00:00:00Z', lastFailure: malicious,
                    skipped: 2, nextProbeAt: '2026-08-24T00:05:00Z',
                    canary: { plugin: 'x', input: 'x', passed: false, results: 0, detail: malicious, checkedAt: '2026-08-24T00:00:00Z' },
                },
                { plugin: 'Reddit', status: 'healthy', runs: 4, failures: 0, averageMilliseconds: 800,
                  lastRunAt: '2026-08-24T00:00:00Z', lastSuccessAt: '2026-08-24T00:00:00Z',
                  lastFailureAt: null, lastFailure: null, skipped: 0, nextProbeAt: null,
                  canary: { plugin: 'Reddit', input: 'spez', passed: true, results: 1, detail: null, checkedAt: '2026-08-24T00:00:00Z' } },
                { plugin: 'Shodan', status: 'idle', runs: 0, failures: 0, averageMilliseconds: null,
                  lastRunAt: null, lastSuccessAt: null, lastFailureAt: null, lastFailure: null, skipped: 0, nextProbeAt: null,
                  configured: false, note: `Site audit: 1 of 400 sites cannot find their known account, left out of the sweep: ${malicious}` },
            ];
        } else if (pathname === '/api/admin/audit/integrity') {
            body = {
                status: 'valid',
                failureCode: null,
                verifiedEvents: 12,
                legacyUntrackedLogs: 0,
                lastSequence: 12,
                headHash: 'a'.repeat(64),
                activeSigningKeyID: 'browser-test',
                checkedAt: '2026-08-24T00:00:00Z',
            };
        } else if (pathname === '/api/admin/audit') {
            body = {
                items: [{
                    createdAt: '2026-08-24T00:00:00Z',
                    userID: malicious,
                    action: malicious,
                    target: malicious,
                    ip: malicious,
                }],
                metadata: { total: 1 },
            };
        } else if (pathname === '/api/notifications') {
            body = [{
                id: malicious,
                scanID: malicious,
                message: malicious,
                isRead: false,
                createdAt: '2026-08-24T00:00:00Z',
            }];
        } else if (pathname === '/api/tags' || pathname === '/api/scheduled-scans' || pathname === '/api/auth/api-keys' || pathname === '/api/export-jobs') {
            body = [];
        } else if (pathname === '/api/admin/notification-deliveries') {
            body = [{
                id: '00000000-0000-4000-8000-0000000000d1',
                eventID: '00000000-0000-4000-8000-0000000000e1',
                channel: 'webhook',
                status: 'dead_letter',
                attemptCount: 3,
                maxAttempts: 5,
                lastFailureCode: 'HTTP 502 ' + malicious,
                nextAttemptAt: '2026-08-24T00:05:00Z',
                completedAt: null,
                createdAt: '2026-08-24T00:00:00Z',
                updatedAt: '2026-08-24T00:03:00Z',
            }];
        } else if (pathname === '/api/targets') {
            body = {
                accountEmail: 'browser-tester@example.test',
                accountEmailVerified: true,
                dailyThirdPartyFullScans: 25,
                targets: [
                    { id: '00000000-0000-4000-8000-0000000000c1', kind: 'email', value: malicious, verified: false,
                      method: null, verifiedAt: null, expiresAt: 1787000900, createdAt: 1787000000, instructions: null },
                    { id: '00000000-0000-4000-8000-0000000000c2', kind: 'domain', value: 'example.org', verified: false,
                      method: null, verifiedAt: null, expiresAt: 1787600000, createdAt: 1787000000,
                      instructions: { txtName: '_dft-verify.example.org', txtValue: 'dft-verify=' + malicious,
                                      fileURL: 'https://example.org/.well-known/dft-verify.txt', fileContent: 'dft-verify=abc' } },
                    { id: '00000000-0000-4000-8000-0000000000c3', kind: 'domain', value: 'owned.example', verified: true,
                      method: 'dns_txt', verifiedAt: 1787000000, expiresAt: null, createdAt: 1787000000, instructions: null },
                ],
            };
        } else if (pathname === '/api/auth/2fa/status') {
            body = { enabled: false };
        } else if (pathname === '/api/auth/passkeys') {
            body = [
                {
                    id: '00000000-0000-4000-8000-0000000000a1',
                    label: 'YubiKey 5C',
                    transports: ['usb', 'nfc'],
                    signCount: 4,
                    createdAt: '2026-08-20T00:00:00Z',
                    lastUsedAt: '2026-08-24T00:00:00Z',
                },
                {
                    id: '00000000-0000-4000-8000-0000000000a2',
                    label: malicious,
                    transports: ['internal'],
                    signCount: 0,
                    createdAt: '2026-08-21T00:00:00Z',
                    lastUsedAt: null,
                },
            ];
        } else if (pathname.startsWith('/api/auth/passkeys/') && route.request().method() === 'DELETE') {
            status = 204;
            body = null;
        } else if (pathname === '/api/auth/sessions') {
            body = [
                {
                    id: '00000000-0000-4000-8000-0000000000f1',
                    isCurrent: true,
                    startedAt: 1787000000,
                    lastSeenAt: 1787000300,
                    isRecentAuth: true,
                },
                {
                    id: '00000000-0000-4000-8000-0000000000f2',
                    isCurrent: false,
                    startedAt: 1786990000,
                    lastSeenAt: 1786995000,
                    isRecentAuth: false,
                },
            ];
        } else if (pathname.startsWith('/api/auth/sessions/') && route.request().method() === 'DELETE') {
            status = 204;
            body = null;
        } else if (pathname === '/api/geolocate') {
            body = [
                {
                    status: 'success',
                    query: '203.0.113.9',
                    lat: 44.4268,
                    lon: 26.1025,
                    city: 'Bucharest',
                    regionName: 'Bucharest',
                    country: 'Romania',
                    isp: malicious,
                },
            ];
        } else if (pathname === '/api/auth/webhook/secret/rotate' && route.request().method() === 'POST') {
            body = {
                secret: ['whsec', 'test', 'fixture', 'local'].join('_'),
                graceUntil: 1787086400,
                headerName: 'X-DFT-Signature-256',
                timestampHeader: 'X-DFT-Timestamp',
            };
        } else if (pathname === '/api/auth/webhook/secret' && route.request().method() === 'DELETE') {
            status = 204;
            body = null;
        } else if (pathname === '/api/scans/00000000-0000-4000-8000-0000000000bb/decisions' && route.request().method() === 'PUT') {
            body = {
                id: '00000000-0000-4000-8000-0000000000d1',
                fingerprint: 'takeover:old.example.com',
                status: 'accepted_risk',
                note: 'Accepted in test',
                expiresAt: 1794776000,
                active: true,
                updatedAt: 1787000000,
            };
        } else if (pathname === '/api/share/board' && route.request().method() === 'POST') {
            body = {
                name: 'Incident 42 ' + malicious,
                data: JSON.stringify({
                    nodes: [
                        { id: 'domain:example.com', label: 'example.com', etype: 'domain' },
                        { id: 'email:sec@example.com', label: malicious, etype: 'email' },
                    ],
                    edges: [
                        { source: 'domain:example.com', target: 'email:sec@example.com', label: 'contact' },
                    ],
                }),
                sharedAt: 1787000000,
                viewCount: 1,
                maxViews: 1,
                remainingViews: 0,
            };
        } else if (pathname === '/api/scan/preflight') {
            let inputTarget = 'example.com';
            try {
                const posted = JSON.parse(route.request().postData() || '{}');
                if (posted.input) inputTarget = String(posted.input);
            } catch {}
            body = {
                normalizedTarget: inputTarget,
                targetKind: inputTarget.includes('@') ? 'email' : inputTarget.includes('.') ? 'domain' : 'username',
                shapes: ['domain'],
                eligiblePluginCount: 18,
                eligiblePlugins: ['RDAP', 'SecurityHeaders', 'URLScan', malicious],
                withheldPlugins: ['ExposedFiles', malicious],
                skipReason: 'ownership',
                targetVerified: false,
                heavyIncluded: false,
                cachedScanAvailable: true,
                cachedScanID: '00000000-0000-4000-8000-0000000000bb',
                estimatedDurationSeconds: 8,
                privacyNotice: 'Passive OSINT checks only; ownership-gated probes are withheld until verified.',
            };
        } else {
            status = 404;
            body = { error: 'browser_fixture_not_mocked' };
        }

        await route.fulfill({
            status,
            contentType: status === 204 ? undefined : 'application/json; charset=utf-8',
            body: status === 204 ? '' : JSON.stringify(body),
        });
    });

    return { malicious };
}

export function formatViolations(violations) {
    return violations.map(violation => ({
        id: violation.id,
        impact: violation.impact,
        help: violation.help,
        nodes: violation.nodes.map(node => node.target),
    }));
}
