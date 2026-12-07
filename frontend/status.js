(function () {
    'use strict';

    const root = document.getElementById('live-status-app');
    if (!root) return;

    const isRo = (document.documentElement.lang || '').toLowerCase().startsWith('ro');
    const L = isRo ? {
        loading: 'Se încarcă starea în timp real a surselor OSINT…',
        error: 'Nu s-a putut încărca starea live a surselor. Încearcă din nou.',
        refresh: 'Reîmprospătează',
        refreshing: 'Se actualizează…',
        searchLabel: 'Filtrează sursele după nume sau descriere',
        searchPlaceholder: 'Caută sursă (ex. GitHub, RDAP, Shodan)…',
        checkedAt: 'Verificat la',
        overallOperational: 'Toate sursele configurate sunt operaționale',
        overallDegraded: 'Performanță degradată pe unele surse externe',
        overallOutage: 'Întrerupere parțială a unor surse externe',
        statConfigured: 'Surse active',
        statOperational: 'Operaționale / gata',
        statDegraded: 'Degradate / indisponibile',
        statLatency: 'Latență medie',
        noLatency: '—',
        emptyFilter: 'Nicio sursă nu corespunde filtrului curent.',
        categories: {
            all: 'Toate',
            email: 'Email',
            username: 'Username',
            domain: 'Domeniu',
            ip: 'IP',
            phone: 'Telefon',
            multi: 'Multi',
        },
        statuses: {
            operational: 'Operațional',
            idle: 'Gata (în așteptare)',
            degraded: 'Degradat',
            unavailable: 'Indisponibil',
            unconfigured: 'Cheie opțională neconfigurată',
        },
        canaryOk: 'Canary zilnic: OK',
        canaryFail: 'Canary zilnic: picat',
        apiKeyBadge: 'Cheie API',
        ownershipBadge: 'Necesită dovadă țintă',
    } : {
        loading: 'Loading real-time OSINT source telemetry…',
        error: 'Could not load live source status. Please try again.',
        refresh: 'Refresh',
        refreshing: 'Refreshing…',
        searchLabel: 'Filter sources by name or description',
        searchPlaceholder: 'Filter source (e.g. GitHub, RDAP, Shodan)…',
        checkedAt: 'Checked',
        overallOperational: 'All configured OSINT sources are operational',
        overallDegraded: 'Degraded performance on some upstream sources',
        overallOutage: 'Partial outage across upstream sources',
        statConfigured: 'Active sources',
        statOperational: 'Operational / ready',
        statDegraded: 'Degraded / unavailable',
        statLatency: 'Average latency',
        noLatency: '—',
        emptyFilter: 'No OSINT sources match the current filter.',
        categories: {
            all: 'All',
            email: 'Email',
            username: 'Username',
            domain: 'Domain',
            ip: 'IP',
            phone: 'Phone',
            multi: 'Multi',
        },
        statuses: {
            operational: 'Operational',
            idle: 'Ready (idle)',
            degraded: 'Degraded',
            unavailable: 'Unavailable',
            unconfigured: 'Optional key unconfigured',
        },
        canaryOk: 'Daily canary: OK',
        canaryFail: 'Daily canary: failed',
        apiKeyBadge: 'API key',
        ownershipBadge: 'Ownership-gated',
    };

    let latestPayload = null;
    let activeCategory = 'all';
    let searchQuery = '';

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function formatTime(isoString) {
        if (!isoString) return '';
        const dt = new Date(isoString);
        if (Number.isNaN(dt.getTime())) return '';
        return dt.toLocaleTimeString(isRo ? 'ro-RO' : 'en-US', {
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
        });
    }

    function renderShell() {
        root.replaceChildren();
        if (!latestPayload) {
            root.appendChild(el('p', 'status-loading', L.loading));
            return;
        }

        const banner = el('div', 'status-banner status-banner-' + String(latestPayload.overallStatus || 'operational'));
        const bannerTextWrap = el('div', 'status-banner-main');
        const dot = el('span', 'status-dot');
        dot.setAttribute('aria-hidden', 'true');
        const headlineText = latestPayload.overallStatus === 'partial_outage'
            ? L.overallOutage
            : latestPayload.overallStatus === 'degraded'
                ? L.overallDegraded
                : L.overallOperational;
        const headline = el('strong', 'status-banner-title', headlineText);
        bannerTextWrap.append(dot, headline);

        const bannerRight = el('div', 'status-banner-actions');
        const checkedStr = formatTime(latestPayload.checkedAt);
        if (checkedStr) {
            bannerRight.appendChild(el('span', 'status-checked', L.checkedAt + ' ' + checkedStr));
        }
        const refreshBtn = el('button', 'status-refresh-btn', L.refresh);
        refreshBtn.type = 'button';
        refreshBtn.id = 'status-refresh-btn';
        refreshBtn.addEventListener('click', () => loadStatus(refreshBtn));
        bannerRight.appendChild(refreshBtn);
        banner.append(bannerTextWrap, bannerRight);
        root.appendChild(banner);

        // Summary metric cards
        const statsGrid = el('div', 'status-stats');
        const configuredVal = Number(latestPayload.configuredSources || 0) + ' / ' + Number(latestPayload.totalSources || 0);
        const readyVal = String(Number(latestPayload.operationalCount || 0) + Number(latestPayload.idleCount || 0));
        const issueVal = String(Number(latestPayload.degradedCount || 0) + Number(latestPayload.unavailableCount || 0));
        const latencyVal = typeof latestPayload.averageLatencyMs === 'number'
            ? (latestPayload.averageLatencyMs + ' ms')
            : L.noLatency;

        for (const [label, value] of [
            [L.statConfigured, configuredVal],
            [L.statOperational, readyVal],
            [L.statDegraded, issueVal],
            [L.statLatency, latencyVal],
        ]) {
            const card = el('div', 'status-stat-card');
            card.append(
                el('span', 'status-stat-label', label),
                el('strong', 'status-stat-value', value)
            );
            statsGrid.appendChild(card);
        }
        root.appendChild(statsGrid);

        // Filter toolbar (category pills + search box)
        const toolbar = el('div', 'status-toolbar');
        const pills = el('div', 'status-pills');
        pills.setAttribute('role', 'group');
        pills.setAttribute('aria-label', isRo ? 'Categorii surse' : 'Source categories');

        for (const key of ['all', 'email', 'username', 'domain', 'ip', 'phone', 'multi']) {
            const btn = el('button', 'status-pill' + (activeCategory === key ? ' is-active' : ''), L.categories[key]);
            btn.type = 'button';
            btn.dataset.category = key;
            btn.setAttribute('aria-pressed', activeCategory === key ? 'true' : 'false');
            btn.addEventListener('click', () => {
                activeCategory = key;
                for (const other of pills.querySelectorAll('.status-pill')) {
                    const active = other.dataset.category === key;
                    other.classList.toggle('is-active', active);
                    other.setAttribute('aria-pressed', active ? 'true' : 'false');
                }
                renderList(listContainer);
            });
            pills.appendChild(btn);
        }

        const searchWrap = el('div', 'status-search-wrap');
        const searchLabel = el('label', 'sr-only', L.searchLabel);
        searchLabel.setAttribute('for', 'status-search-input');
        const searchInput = el('input', 'status-search-input');
        searchInput.type = 'search';
        searchInput.id = 'status-search-input';
        searchInput.placeholder = L.searchPlaceholder;
        searchInput.value = searchQuery;
        searchInput.addEventListener('input', () => {
            searchQuery = searchInput.value.trim().toLowerCase();
            renderList(listContainer);
        });
        searchWrap.append(searchLabel, searchInput);

        toolbar.append(pills, searchWrap);
        root.appendChild(toolbar);

        const listContainer = el('div', 'status-source-list');
        listContainer.id = 'status-source-list';
        renderList(listContainer);
        root.appendChild(listContainer);
    }

    function renderList(container) {
        container.replaceChildren();
        const sources = Array.isArray(latestPayload && latestPayload.sources) ? latestPayload.sources : [];
        const filtered = sources.filter(item => {
            if (activeCategory !== 'all' && item.category !== activeCategory) return false;
            if (!searchQuery) return true;
            const hay = (String(item.name || '') + ' ' + String(item.description || '') + ' ' + String(item.category || '')).toLowerCase();
            return hay.includes(searchQuery);
        });

        if (!filtered.length) {
            container.appendChild(el('p', 'status-empty', L.emptyFilter));
            return;
        }

        for (const src of filtered) {
            const row = el('article', 'status-source-row js-status-row');
            row.dataset.status = String(src.status || 'idle');
            row.dataset.category = String(src.category || 'multi');

            const top = el('div', 'status-source-top');
            const titleGroup = el('div', 'status-source-title-group');
            titleGroup.appendChild(el('h3', 'status-source-name', src.name || 'Source'));

            const catLabel = L.categories[src.category] || src.category || 'Multi';
            titleGroup.appendChild(el('span', 'status-tag', catLabel));
            if (src.requiresAPIKey) {
                titleGroup.appendChild(el('span', 'status-tag', L.apiKeyBadge));
            }
            if (src.requiresOwnership) {
                titleGroup.appendChild(el('span', 'status-tag', L.ownershipBadge));
            }

            const statusKey = L.statuses[src.status] ? src.status : 'idle';
            const badge = el('span', 'status-badge status-badge-' + statusKey, L.statuses[statusKey]);
            top.append(titleGroup, badge);
            row.appendChild(top);

            if (src.description) {
                row.appendChild(el('p', 'status-source-desc', src.description));
            }

            const metaRow = el('div', 'status-source-meta');
            if (typeof src.averageLatencyMs === 'number') {
                const latWrap = el('div', 'status-latency');
                const barTrack = el('span', 'status-latency-track');
                barTrack.setAttribute('aria-hidden', 'true');
                const barFill = el('span', 'status-latency-fill');
                const pct = Math.max(6, Math.min(100, Math.round((src.averageLatencyMs / 2500) * 100)));
                barFill.style.width = pct + '%';
                barTrack.appendChild(barFill);
                latWrap.append(barTrack, el('span', 'status-latency-text', src.averageLatencyMs + ' ms'));
                metaRow.appendChild(latWrap);
            }
            if (src.canaryHealthy === true) {
                metaRow.appendChild(el('span', 'status-meta-item status-canary-ok', L.canaryOk));
            } else if (src.canaryHealthy === false) {
                metaRow.appendChild(el('span', 'status-meta-item status-canary-fail', L.canaryFail));
            }
            if (metaRow.childNodes.length > 0) {
                row.appendChild(metaRow);
            }

            container.appendChild(row);
        }
    }

    async function loadStatus(triggerBtn) {
        if (triggerBtn) {
            triggerBtn.disabled = true;
            triggerBtn.textContent = L.refreshing;
        } else if (!latestPayload) {
            renderShell();
        }
        try {
            const res = await fetch('/api/status', { headers: { 'Accept': 'application/json' } });
            if (!res.ok) throw new Error('HTTP ' + res.status);
            latestPayload = await res.json();
            renderShell();
        } catch {
            root.replaceChildren();
            const errBox = el('div', 'status-error-box');
            errBox.appendChild(el('p', 'status-error-text', L.error));
            const retry = el('button', 'status-refresh-btn', L.refresh);
            retry.type = 'button';
            retry.addEventListener('click', () => loadStatus(retry));
            errBox.appendChild(retry);
            root.appendChild(errBox);
        }
    }

    loadStatus();
})();
