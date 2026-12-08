(async function () {
    'use strict';

    // Guard: must be logged in and admin
    async function checkAuth() {
        try {
            const res = await fetch('/api/auth/me', { credentials: 'include' });
            if (!res.ok) { window.location.href = '/login.html?next=%2Fadmin.html'; return null; }
            const user = await res.json();
            if (!user.isAdmin) { window.location.href = '/'; return null; }
            return user;
        } catch (_) {
            window.location.href = '/';
            return null;
        }
    }

    const user = await checkAuth();
    if (!user) return;

    function b64urlToBytes(str) {
        const pad = '='.repeat((4 - (str.length % 4)) % 4);
        const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
        const bin = window.atob(b64);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }
    function bytesToB64url(buf) {
        const bytes = new Uint8Array(buf);
        let bin = '';
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        return window.btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    }

    let reauthInFlight = null;
    function promptAdminStepUp() {
        if (reauthInFlight) return reauthInFlight;
        const modal = document.getElementById('admin-reauth-modal');
        const form = document.getElementById('admin-reauth-form');
        const pwInput = document.getElementById('admin-reauth-password');
        const codeWrap = document.getElementById('admin-reauth-2fa-wrap');
        const codeInput = document.getElementById('admin-reauth-code');
        const errEl = document.getElementById('admin-reauth-error');
        const cancelBtn = document.getElementById('admin-reauth-cancel');
        const submitBtn = document.getElementById('admin-reauth-submit');
        const passkeyBtn = document.getElementById('admin-reauth-passkey');
        if (!modal || !form || !pwInput) return Promise.resolve(false);

        codeWrap.classList.toggle('hidden', !user.twoFactorEnabled);
        if (passkeyBtn) {
            passkeyBtn.classList.toggle('hidden', typeof window.PublicKeyCredential !== 'function');
        }
        pwInput.value = '';
        if (codeInput) codeInput.value = '';
        errEl.classList.add('hidden');
        errEl.textContent = '';
        modal.classList.remove('hidden');
        const previousFocus = document.activeElement;
        setTimeout(() => pwInput.focus(), 20);

        reauthInFlight = new Promise(resolve => {
            function cleanup(result) {
                modal.classList.add('hidden');
                form.removeEventListener('submit', onSubmit);
                cancelBtn.removeEventListener('click', onCancel);
                if (passkeyBtn) passkeyBtn.removeEventListener('click', onPasskey);
                document.removeEventListener('keydown', onKey);
                reauthInFlight = null;
                if (previousFocus && typeof previousFocus.focus === 'function') previousFocus.focus();
                resolve(result);
            }
            function onCancel() { cleanup(false); }
            function onKey(ev) { if (ev.key === 'Escape') cleanup(false); }
            async function onPasskey() {
                if (!passkeyBtn) return;
                passkeyBtn.disabled = true;
                passkeyBtn.textContent = 'Verifying…';
                errEl.classList.add('hidden');
                try {
                    const optRes = await fetch('/api/auth/passkeys/reauth/options', {
                        method: 'POST',
                        credentials: 'include'
                    });
                    const opts = await optRes.json().catch(() => ({}));
                    if (!optRes.ok) {
                        errEl.textContent = opts.reason || 'No passkeys registered on this account.';
                        errEl.classList.remove('hidden');
                        return;
                    }
                    const publicKey = {
                        challenge: b64urlToBytes(opts.challenge),
                        rpId: opts.rpId,
                        timeout: opts.timeout || 60000,
                        userVerification: opts.userVerification || 'preferred',
                        allowCredentials: (opts.allowCredentials || []).map(d => {
                            const item = { type: 'public-key', id: b64urlToBytes(d.id) };
                            if (Array.isArray(d.transports) && d.transports.length) item.transports = d.transports;
                            return item;
                        })
                    };
                    const cred = await navigator.credentials.get({ publicKey });
                    if (!cred || !cred.response) return;
                    const verRes = await fetch('/api/auth/passkeys/reauth/verify', {
                        method: 'POST',
                        credentials: 'include',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            credentialID: bytesToB64url(cred.rawId),
                            authenticatorData: bytesToB64url(cred.response.authenticatorData),
                            clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
                            signature: bytesToB64url(cred.response.signature)
                        })
                    });
                    if (!verRes.ok) {
                        const errBody = await verRes.json().catch(() => ({}));
                        errEl.textContent = errBody.reason || 'Passkey verification failed.';
                        errEl.classList.remove('hidden');
                        return;
                    }
                    cleanup(true);
                } catch (err) {
                    errEl.textContent = (err && err.name === 'NotAllowedError')
                        ? 'Passkey prompt cancelled.'
                        : 'Passkey verification failed.';
                    errEl.classList.remove('hidden');
                } finally {
                    passkeyBtn.disabled = false;
                    passkeyBtn.textContent = 'Use Passkey';
                }
            }
            async function onSubmit(ev) {
                ev.preventDefault();
                submitBtn.disabled = true;
                errEl.classList.add('hidden');
                try {
                    const payload = { password: pwInput.value };
                    if (user.twoFactorEnabled && codeInput && codeInput.value.trim()) {
                        payload.code = codeInput.value.trim();
                    }
                    const r = await fetch('/api/auth/reauth', {
                        method: 'POST',
                        credentials: 'include',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(payload)
                    });
                    if (!r.ok) {
                        const errBody = await r.json().catch(() => ({}));
                        errEl.textContent = errBody.reason || 'Re-authentication failed.';
                        errEl.classList.remove('hidden');
                        return;
                    }
                    cleanup(true);
                } catch {
                    errEl.textContent = 'Network error during re-authentication.';
                    errEl.classList.remove('hidden');
                } finally {
                    submitBtn.disabled = false;
                }
            }
            form.addEventListener('submit', onSubmit);
            cancelBtn.addEventListener('click', onCancel);
            if (passkeyBtn) passkeyBtn.addEventListener('click', onPasskey);
            document.addEventListener('keydown', onKey);
        });
        return reauthInFlight;
    }

    async function fetchAdminWithStepUp(url, options = {}) {
        const opts = Object.assign({ credentials: 'include' }, options);
        const res = await fetch(url, opts);
        if (res.status !== 401) return res;
        const cloned = await res.clone().json().catch(() => ({}));
        if (!String(cloned.reason || '').toLowerCase().includes('recent authentication')) {
            return res;
        }
        const ok = await promptAdminStepUp();
        if (!ok) return res;
        return fetch(url, opts);
    }

    // Logout
    document.getElementById('logout-btn').addEventListener('click', async () => {
        await fetch('/api/auth/logout', { method: 'POST', credentials: 'include' });
        window.location.href = '/';
    });

    // Fetch dashboard data
    const loadingEl = document.getElementById('loading-state');
    const errorEl = document.getElementById('error-state');
    const contentEl = document.getElementById('dashboard-content');

    let data;
    try {
        const res = await fetchAdminWithStepUp('/api/admin/dashboard');
        if (!res.ok) throw new Error('HTTP ' + res.status);
        data = await res.json();
    } catch (e) {
        loadingEl.classList.add('hidden');
        errorEl.classList.remove('hidden');
        errorEl.textContent = 'Failed to load dashboard: ' + e.message;
        return;
    }

    loadingEl.classList.add('hidden');
    contentEl.classList.remove('hidden');

    // Populate stat cards
    document.getElementById('stat-total-scans').textContent = (data.totalScans || 0).toLocaleString();
    document.getElementById('stat-total-users').textContent = (data.totalUsers || 0).toLocaleString();
    document.getElementById('stat-total-results').textContent = (data.totalResults || 0).toLocaleString();

    // Scans per day bar chart using D3
    function renderScansPerDay(chartData) {
        const container = document.getElementById('scans-per-day-chart');
        container.replaceChildren();
        const width = Math.max(240, container.getBoundingClientRect().width || 700);
        const height = 200;
        const margin = { top: 10, right: 16, bottom: 40, left: 36 };
        const innerW = Math.max(80, width - margin.left - margin.right);
        const innerH = height - margin.top - margin.bottom;

        const svg = d3.select(container).append('svg')
            .attr('width', width)
            .attr('height', height)
            .attr('role', 'img')
            .attr('aria-label', 'Bar chart of scans per day over the last 14 days')
            .style('overflow', 'visible');

        const g = svg.append('g')
            .attr('transform', 'translate(' + margin.left + ',' + margin.top + ')');

        const x = d3.scaleBand()
            .domain(chartData.map(d => d.date))
            .range([0, innerW])
            .padding(0.3);

        const maxCount = d3.max(chartData, d => d.count) || 1;
        const y = d3.scaleLinear()
            .domain([0, maxCount])
            .nice()
            .range([innerH, 0]);

        g.selectAll('.bar')
            .data(chartData)
            .enter().append('rect')
            .attr('class', 'bar')
            .attr('x', d => x(d.date))
            .attr('y', d => y(d.count))
            .attr('width', x.bandwidth())
            .attr('height', d => innerH - y(d.count))
            .attr('fill', '#10b981')
            .attr('rx', 3);

        const xAxis = d3.axisBottom(x)
            .tickSize(0)
            .tickFormat((d, i) => {
                if (i === 0 || i === chartData.length - 1 || i === Math.floor(chartData.length / 2)) return d;
                return '';
            });
        g.append('g')
            .attr('transform', 'translate(0,' + innerH + ')')
            .call(xAxis)
            .select('.domain').attr('stroke', '#334155');
        g.selectAll('.tick text')
            .attr('fill', '#94a3b8')
            .attr('font-size', '10px');

        const yAxis = d3.axisLeft(y)
            .ticks(4)
            .tickSize(-innerW);
        g.append('g')
            .call(yAxis)
            .call(g2 => {
                g2.select('.domain').remove();
                g2.selectAll('.tick line').attr('stroke', '#1e293b').attr('stroke-dasharray', '2,2');
                g2.selectAll('.tick text').attr('fill', '#94a3b8').attr('font-size', '10px');
            });
    }

    if (Array.isArray(data.scansPerDay) && data.scansPerDay.length) {
        renderScansPerDay(data.scansPerDay);
    } else {
        document.getElementById('scans-per-day-chart').textContent = 'No data available.';
    }

    // Top plugins horizontal bar chart (responsive down to 320px)
    function renderTopPlugins(plugins) {
        const container = document.getElementById('top-plugins-chart');
        container.replaceChildren();
        const width = Math.max(240, container.getBoundingClientRect().width || 700);
        const barH = 24;
        const gap = 6;
        const labelW = Math.min(150, Math.max(118, Math.floor(width * 0.48)));
        const maxChars = width < 380 ? 19 : 22;
        const labelFont = width < 380 ? '9px' : '11px';
        const margin = { top: 4, right: 32, bottom: 4, left: labelW };
        const innerW = Math.max(50, width - margin.left - margin.right);
        const height = plugins.length * (barH + gap) + margin.top + margin.bottom;

        const svg = d3.select(container).append('svg')
            .attr('width', width)
            .attr('height', height)
            .attr('role', 'img')
            .attr('aria-label', 'Horizontal bar chart of top plugins by finding count');

        const g = svg.append('g')
            .attr('transform', 'translate(' + margin.left + ',' + margin.top + ')');

        const maxCount = d3.max(plugins, d => d.count) || 1;
        const x = d3.scaleLinear()
            .domain([0, maxCount])
            .range([0, innerW]);

        const rows = g.selectAll('.row')
            .data(plugins)
            .enter().append('g')
            .attr('class', 'row')
            .attr('transform', (d, i) => 'translate(0,' + (i * (barH + gap)) + ')');

        rows.append('text')
            .attr('x', -6)
            .attr('y', barH / 2)
            .attr('dy', '0.35em')
            .attr('text-anchor', 'end')
            .attr('fill', '#94a3b8')
            .attr('font-size', labelFont)
            .attr('font-family', 'monospace')
            .text(d => d.plugin.length > maxChars ? d.plugin.slice(0, maxChars - 1) + '…' : d.plugin);

        rows.append('rect')
            .attr('x', 0)
            .attr('y', 0)
            .attr('width', d => x(d.count))
            .attr('height', barH)
            .attr('fill', '#0ea5e9')
            .attr('rx', 3);

        rows.append('text')
            .attr('x', d => x(d.count) + 6)
            .attr('y', barH / 2)
            .attr('dy', '0.35em')
            .attr('fill', '#e2e8f0')
            .attr('font-size', '10px')
            .attr('font-family', 'monospace')
            .text(d => d.count.toLocaleString());
    }

    if (Array.isArray(data.topPlugins) && data.topPlugins.length) {
        renderTopPlugins(data.topPlugins.map(p => ({ plugin: String(p.source ?? ''), count: Number(p.hitCount) || 0 })));
    } else {
        document.getElementById('top-plugins-chart').textContent = 'No plugin data available.';
    }

    window.addEventListener('resize', () => {
        if (Array.isArray(data.scansPerDay) && data.scansPerDay.length) {
            renderScansPerDay(data.scansPerDay);
        }
        if (Array.isArray(data.topPlugins) && data.topPlugins.length) {
            renderTopPlugins(data.topPlugins.map(p => ({ plugin: String(p.source ?? ''), count: Number(p.hitCount) || 0 })));
        }
    });

    // Scans of targets the account had not proven it controls, last 24h.
    (function renderThirdParty(leaders, total) {
        const summary = document.getElementById('third-party-total');
        const container = document.getElementById('third-party-container');
        summary.textContent = `${total} scan${total === 1 ? '' : 's'} of unproven targets in the last 24 hours`;
        if (!leaders.length) {
            container.textContent = 'No signed-in account scanned an unproven target.';
            return;
        }
        const table = document.createElement('table');
        table.className = 'w-full text-[10px] border-collapse';
        const head = table.createTHead().insertRow();
        head.className = 'border-b border-dark-700 text-slate-400';
        for (const label of ['Account', 'Unproven', 'All scans', 'Verified targets']) {
            const th = document.createElement('th');
            th.scope = 'col';
            th.className = 'text-left align-bottom py-1 pr-2';
            th.textContent = label;
            head.appendChild(th);
        }
        const body = table.createTBody();
        for (const entry of leaders) {
            const row = body.insertRow();
            row.className = 'border-b border-dark-800 js-third-party-row';
            const unproven = Number(entry.thirdPartyScans) || 0;
            const proven = Number(entry.verifiedTargets) || 0;
            const cells = [
                [String(entry.username ?? ''), 'text-slate-200'],
                [String(unproven), unproven >= 25 && proven === 0 ? 'text-red-400' : 'text-slate-300'],
                [String(Number(entry.totalScans) || 0), 'text-slate-400'],
                [String(proven), 'text-slate-400'],
            ];
            for (const [text, cls] of cells) {
                const td = row.insertCell();
                td.className = 'align-top py-1 pr-2 wrap-anywhere ' + cls;
                td.textContent = text;
            }
        }
        container.replaceChildren(table);
    })(Array.isArray(data.thirdPartyLeaders) ? data.thirdPartyLeaders : [], Number(data.thirdPartyScans24h) || 0);

    // Plugin health with live search & status filter
    let cachedPluginReports = [];
    document.getElementById('refresh-plugin-health-btn')?.addEventListener('click', loadPluginHealth);
    document.getElementById('plugin-health-search')?.addEventListener('input', renderPluginHealthTable);
    document.getElementById('plugin-health-filter')?.addEventListener('change', renderPluginHealthTable);

    function renderPluginHealthTable() {
        const container = document.getElementById('plugin-health-container');
        if (!container) return;
        const q = (document.getElementById('plugin-health-search')?.value || '').trim().toLowerCase();
        const mode = document.getElementById('plugin-health-filter')?.value || 'all';

        const filtered = cachedPluginReports.filter(r => {
            if (mode === 'issues') {
                const hasIssue = r.status === 'failing' || r.status === 'degraded' || (r.canary && r.canary.passed === false);
                if (!hasIssue) return false;
            } else if (mode === 'healthy') {
                if (r.status !== 'healthy' || r.configured === false) return false;
            } else if (mode === 'idle') {
                if (r.status !== 'idle' || r.configured === false) return false;
            } else if (mode === 'unconfigured') {
                if (r.configured !== false) return false;
            }
            if (!q) return true;
            const hay = `${r.plugin || ''} ${r.status || ''} ${r.lastFailure || ''} ${r.note || ''} ${r.canary && r.canary.detail || ''}`.toLowerCase();
            return hay.includes(q);
        });

        if (!filtered.length) {
            container.textContent = 'No plugins match the current filter.';
            return;
        }

        const statusClass = {
            failing: 'text-red-400', degraded: 'text-yellow-400', healthy: 'text-green-400', idle: 'text-slate-500',
        };
        const when = value => value ? new Date(value).toLocaleString() : '—';
        const table = document.createElement('table');
        table.className = 'w-full text-[10px] border-collapse';
        const secondary = ' hidden sm:table-cell';
        const columns = [
            ['Plugin', ''], ['Status', ''], ['Failed / runs', ''],
            ['Avg', secondary], ['Last success', secondary], ['Last failure', ''], ['Canary', ''],
        ];
        const head = table.createTHead().insertRow();
        head.className = 'border-b border-dark-700 text-slate-400';
        for (const [label, extra] of columns) {
            const th = document.createElement('th');
            th.scope = 'col';
            th.className = 'text-left align-bottom py-1 pr-2' + extra;
            th.textContent = label;
            head.appendChild(th);
        }
        const body = table.createTBody();
        for (const r of filtered) {
            const row = body.insertRow();
            row.className = 'border-b border-dark-800 hover:bg-dark-700';
            const cells = [
                [r.plugin, 'text-slate-200'],
                [
                    [
                        r.configured === false ? 'not configured' : r.status,
                        Number(r.skipped) ? `${Number(r.skipped)} skipped` : '',
                        r.nextProbeAt ? `next probe ${new Date(r.nextProbeAt).toLocaleTimeString()}` : '',
                    ].filter(Boolean).join(' · '),
                    statusClass[r.status] || 'text-slate-400',
                ],
                [`${Number(r.failures) || 0} / ${Number(r.runs) || 0}`, 'text-slate-400'],
                [r.averageMilliseconds == null ? '—' : `${(r.averageMilliseconds / 1000).toFixed(1)}s`, 'text-slate-400'],
                [when(r.lastSuccessAt), 'text-slate-500'],
                [r.lastFailureAt ? `${when(r.lastFailureAt)} · ${r.lastFailure ?? ''}` : '—', 'text-slate-500'],
                r.canary
                    ? (r.canary.passed
                        ? [`passed · ${when(r.canary.checkedAt)}`, 'text-green-400']
                        : r.canary.alerts === false
                            ? [`failed, flaky upstream, no alert (${r.canary.detail ?? 'no result'}) · ${when(r.canary.checkedAt)}`, 'text-yellow-400']
                            : [`FAILED (${r.canary.detail ?? 'no result'}) · ${when(r.canary.checkedAt)}`, 'text-red-400'])
                    : ['—', 'text-slate-500'],
            ];
            cells.forEach(([text, cls], index) => {
                const td = row.insertCell();
                td.className = 'align-top py-1 pr-2 wrap-anywhere ' + cls + columns[index][1];
                td.textContent = String(text ?? '');
            });
            if (r.note) {
                const noteRow = body.insertRow();
                noteRow.className = 'border-b border-dark-800 js-plugin-note';
                const td = noteRow.insertCell();
                td.colSpan = columns.length;
                td.className = 'py-1 pr-2 wrap-anywhere text-slate-400';
                td.textContent = String(r.note);
            }
        }
        container.replaceChildren(table);
    }

    async function loadPluginHealth() {
        const summary = document.getElementById('plugin-health-summary');
        try {
            const res = await fetchAdminWithStepUp('/api/admin/plugin-health');
            if (!res.ok) throw new Error('HTTP ' + res.status);
            const reports = await res.json();
            cachedPluginReports = Array.isArray(reports) ? reports : [];
            const count = status => cachedPluginReports.filter(r => r.status === status).length;
            const failing = count('failing');
            const degraded = count('degraded');
            const canaryFailing = cachedPluginReports.filter(r => r.canary && r.canary.passed === false && r.canary.alerts !== false).length;
            summary.className = 'mb-3 text-[11px] ' + (failing || canaryFailing ? 'text-red-400' : degraded ? 'text-yellow-400' : 'text-green-400');
            const unconfigured = cachedPluginReports.filter(r => r.configured === false).length;
            summary.textContent = `${failing} failing · ${degraded} degraded · ${count('healthy')} healthy · ${count('idle')} not run since restart`
                + ` · ${canaryFailing} canar${canaryFailing === 1 ? 'y' : 'ies'} failing`
                + (unconfigured ? ` · ${unconfigured} not configured (missing API key)` : '');
            renderPluginHealthTable();
        } catch (error) {
            summary.className = 'mb-3 text-[11px] text-red-400';
            summary.textContent = 'Plugin health unavailable: ' + String(error && error.message || error);
        }
    }

    // Notification Outbox & Dead-Letter Queue (DLQ)
    document.getElementById('refresh-dlq-btn')?.addEventListener('click', () => loadNotificationDeliveries());
    document.getElementById('dlq-status-filter')?.addEventListener('change', () => loadNotificationDeliveries());

    async function loadNotificationDeliveries() {
        const summary = document.getElementById('dlq-summary');
        const container = document.getElementById('dlq-container');
        const statusFilter = document.getElementById('dlq-status-filter')?.value || 'dead_letter';
        if (!summary || !container) return;
        summary.textContent = 'Loading notification deliveries…';
        try {
            const query = `?status=${encodeURIComponent(statusFilter)}&limit=50`;
            const res = await fetchAdminWithStepUp('/api/admin/notification-deliveries' + query);
            if (!res.ok) throw new Error('HTTP ' + res.status);
            const body = await res.json();
            const items = Array.isArray(body) ? body : (Array.isArray(body && body.items) ? body.items : []);
            const total = Number(body && body.metadata && body.metadata.total) || items.length;
            summary.className = 'mb-3 text-[11px] ' + (items.some(i => i.status === 'dead_letter') ? 'text-amber-400' : 'text-slate-400');
            summary.textContent = `${total} delivery job${total === 1 ? '' : 's'} matching filter (${statusFilter})`;
            if (!items.length) {
                container.textContent = 'No notification delivery jobs match this filter.';
                return;
            }
            const table = document.createElement('table');
            table.className = 'w-full text-[10px] border-collapse';
            const head = table.createTHead().insertRow();
            head.className = 'border-b border-dark-700 text-slate-400';
            for (const label of ['Channel', 'Status', 'Attempts', 'Last Failure / Next Retry', 'Action']) {
                const th = document.createElement('th');
                th.scope = 'col';
                th.className = 'text-left align-bottom py-1 pr-2';
                th.textContent = label;
                head.appendChild(th);
            }
            const tbody = table.createTBody();
            for (const job of items) {
                const row = tbody.insertRow();
                row.className = 'border-b border-dark-800 js-dlq-row';
                const status = String(job.status || '');
                const statusCls = status === 'succeeded' ? 'text-green-400'
                    : (status === 'dead_letter' ? 'text-red-400' : (status === 'skipped' ? 'text-slate-400' : 'text-yellow-400'));
                const attempts = Number(job.attemptCount ?? job.attempts) || 0;
                const maxAttempts = Number(job.maxAttempts) || 0;
                const failureText = job.lastFailureCode || job.deadLetterReason || job.lastError || '';
                const detail = [
                    failureText ? String(failureText) : '',
                    (status === 'pending' || status === 'processing') && job.nextAttemptAt
                        ? `next ${new Date(job.nextAttemptAt).toLocaleString()}` : '',
                    status === 'succeeded' && job.completedAt
                        ? `done ${new Date(job.completedAt).toLocaleString()}` : '',
                ].filter(Boolean).join(' · ') || '—';

                const cells = [
                    [String(job.channel || ''), 'text-slate-200 font-mono'],
                    [status, statusCls + ' font-mono'],
                    [`${attempts} / ${maxAttempts}`, 'text-slate-400 font-mono'],
                    [detail, 'text-slate-400 wrap-anywhere'],
                ];
                for (const [text, cls] of cells) {
                    const td = row.insertCell();
                    td.className = 'align-top py-1 pr-2 ' + cls;
                    td.textContent = text;
                }
                const actionTd = row.insertCell();
                actionTd.className = 'align-top py-1';
                if (status === 'dead_letter') {
                    const retryBtn = document.createElement('button');
                    retryBtn.type = 'button';
                    retryBtn.className = 'min-h-6 text-[10px] px-2 py-0.5 bg-brand-600 hover:bg-brand-500 text-white rounded-sm font-bold js-dlq-retry';
                    retryBtn.textContent = 'Retry';
                    retryBtn.addEventListener('click', async () => {
                        retryBtn.disabled = true;
                        retryBtn.textContent = 'Retrying…';
                        try {
                            const r = await fetchAdminWithStepUp(`/api/admin/notification-deliveries/${encodeURIComponent(String(job.id || ''))}/retry`, {
                                method: 'POST',
                            });
                            if (!r.ok) throw new Error('HTTP ' + r.status);
                            await loadNotificationDeliveries();
                        } catch {
                            retryBtn.disabled = false;
                            retryBtn.textContent = 'Retry failed';
                        }
                    });
                    actionTd.appendChild(retryBtn);
                } else {
                    actionTd.textContent = '—';
                    actionTd.className += ' text-slate-500';
                }
            }
            container.replaceChildren(table);
        } catch (error) {
            summary.className = 'mb-3 text-[11px] text-red-400';
            summary.textContent = 'Notification deliveries unavailable: ' + String(error && error.message || error);
        }
    }

    // Audit log
    let currentAuditPage = 1;
    let totalAuditPages = 1;
    document.getElementById('load-audit-btn')?.addEventListener('click', () => loadAuditLog(1));
    document.getElementById('verify-audit-btn')?.addEventListener('click', loadAuditIntegrity);
    document.getElementById('audit-prev-btn')?.addEventListener('click', () => {
        if (currentAuditPage > 1) loadAuditLog(currentAuditPage - 1);
    });
    document.getElementById('audit-next-btn')?.addEventListener('click', () => {
        if (currentAuditPage < totalAuditPages) loadAuditLog(currentAuditPage + 1);
    });

    async function loadAuditIntegrity() {
        const button = document.getElementById('verify-audit-btn');
        const status = document.getElementById('audit-integrity-status');
        button.disabled = true;
        button.setAttribute('aria-busy', 'true');
        status.className = 'mb-4 rounded-lg border border-dark-700 bg-dark-900/60 px-3 py-2 text-[11px] text-slate-400';
        status.textContent = 'Verifying every signed audit event…';
        try {
            const res = await fetchAdminWithStepUp('/api/admin/audit/integrity');
            if (!res.ok) throw new Error('HTTP ' + res.status);
            const result = await res.json();
            const checked = result.checkedAt ? new Date(result.checkedAt).toLocaleString() : 'unknown time';
            if (result.status === 'valid') {
                const legacy = Number(result.legacyUntrackedLogs || 0);
                status.className = 'mb-4 rounded-lg border border-green-700/60 bg-green-950/30 px-3 py-2 text-[11px] text-green-300';
                status.textContent = `Valid signed ledger · ${Number(result.verifiedEvents || 0).toLocaleString()} events · sequence ${Number(result.lastSequence || 0).toLocaleString()} · key ${String(result.activeSigningKeyID || 'unknown')} · checked ${checked}${legacy ? ` · ${legacy.toLocaleString()} legacy rows are not cryptographically covered` : ''}`;
            } else {
                status.className = 'mb-4 rounded-lg border border-red-700/60 bg-red-950/30 px-3 py-2 text-[11px] text-red-300';
                status.textContent = `Integrity failure · ${String(result.failureCode || 'unknown')} · checked ${checked}`;
            }
        } catch (error) {
            status.className = 'mb-4 rounded-lg border border-red-700/60 bg-red-950/30 px-3 py-2 text-[11px] text-red-300';
            status.textContent = 'Integrity verification unavailable: ' + String(error && error.message || error);
        } finally {
            button.disabled = false;
            button.removeAttribute('aria-busy');
        }
    }

    async function loadAuditLog(page = 1) {
        const container = document.getElementById('audit-log-container');
        const pager = document.getElementById('audit-pagination');
        const pageNum = Math.max(1, Number(page) || 1);
        container.textContent = 'Loading…';
        try {
            const res = await fetchAdminWithStepUp(`/api/admin/audit?page=${pageNum}&per=50`);
            if (!res.ok) {
                container.textContent = 'Failed to load audit log.';
                return;
            }
            const body = await res.json();
            const items = body.items || [];
            if (!items.length) {
                container.textContent = 'No audit entries found.';
                pager?.classList.add('hidden');
                return;
            }
            const total = Number(body.metadata && body.metadata.total) || items.length;
            currentAuditPage = pageNum;
            totalAuditPages = Math.max(1, Math.ceil(total / 50));

            const wrap = document.createElement('div');
            wrap.className = 'overflow-x-auto';
            const table = document.createElement('table');
            table.className = 'w-full min-w-[640px] text-[10px] border-collapse';
            const headRow = table.createTHead().insertRow();
            headRow.className = 'border-b border-dark-700 text-slate-400';
            for (const col of ['Time', 'User', 'Action', 'Target', 'IP']) {
                const th = document.createElement('th');
                th.scope = 'col';
                th.className = col === 'IP' ? 'text-left py-1' : 'text-left py-1 pr-2';
                th.textContent = col;
                headRow.appendChild(th);
            }
            const tbody = table.createTBody();
            for (const e of items) {
                const tr = tbody.insertRow();
                tr.className = 'border-b border-dark-800 hover:bg-dark-700';
                const rowCells = [
                    [e.createdAt ? new Date(e.createdAt).toLocaleString() : '', 'py-1 pr-2 text-slate-500'],
                    [String(e.userID ?? '—'), 'py-1 pr-2'],
                    [String(e.action ?? ''), 'py-1 pr-2 text-brand-400'],
                    [String(e.target ?? ''), 'py-1 pr-2 font-mono truncate max-w-[200px]'],
                    [String(e.ip ?? ''), 'py-1 text-slate-500'],
                ];
                for (const [txt, cls] of rowCells) {
                    const td = tr.insertCell();
                    td.className = cls;
                    td.textContent = txt;
                }
            }
            wrap.appendChild(table);
            container.replaceChildren(wrap);

            if (pager) {
                pager.classList.toggle('hidden', totalAuditPages <= 1);
                const info = document.getElementById('audit-page-info');
                const prev = document.getElementById('audit-prev-btn');
                const next = document.getElementById('audit-next-btn');
                if (info) info.textContent = `Page ${currentAuditPage} of ${totalAuditPages} (${total.toLocaleString()} entries)`;
                if (prev) prev.disabled = currentAuditPage <= 1;
                if (next) next.disabled = currentAuditPage >= totalAuditPages;
            }
        } catch (err) {
            const p = document.createElement('p');
            p.className = 'text-[11px] text-red-400';
            p.textContent = 'Error: ' + String(err && err.message || err);
            container.replaceChildren(p);
        }
    }

    await Promise.all([loadAuditIntegrity(), loadPluginHealth(), loadNotificationDeliveries()]);
})();
