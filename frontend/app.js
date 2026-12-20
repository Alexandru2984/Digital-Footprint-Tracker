        const form = document.getElementById('scan-form');
        const input = document.getElementById('target-input');
        const scanBtn = document.getElementById('scan-btn');
        const btnText = document.getElementById('btn-text');
        const btnIcon = document.getElementById('btn-icon');
        const loadingIcon = document.getElementById('loading-icon');
        const searchPanel = document.getElementById('search-panel');
        const statusTerminal = document.getElementById('status-terminal');
        const resultsPanel = document.getElementById('results-panel');
        const resultsGrid = document.getElementById('results-grid');
        const emptyState = document.getElementById('empty-state');
        const scanIdDisplay = document.getElementById('scan-id-display');
        const copyScanIdBtn = document.getElementById('copy-scan-id');
        const inputTypeBadge = document.getElementById('input-type-badge');
        const inputTypeLabel = document.getElementById('input-type-label');

        const POLL_INTERVAL_MS = 3000;
        const MAX_POLLS = 40;

        // Stores the most recently displayed scan data for export/share.
        let lastScanData = null;
        // The synthesized identity of the scan on screen; its `links` drive the
        // Connections view of the graph tab.
        let lastIdentityProfile = null;
        // Symbol token — each new scan/load gets a fresh token; stale poll callbacks check
        // this and abort if they no longer own the UI.
        let activeScanToken = null;
        let activeEventSource = null;
        // When true, only results with confidenceScore >= 0.7 are shown.
        let confidenceFilterActive = false;
        // When non-null, only results of this type are shown.
        let activeTypeFilter = null;
        // Current sort mode for results grid.
        let activeSortMode = 'default';
        // Active results tab: 'results' | 'graph' | 'map'
        let activeResultsTab = 'results';
        // Compare/diff state: null or { scanID, input }
        let diffSelectA = null;

        // Populates and shows/hides the type filter dropdown.
        function buildTypeFilterDropdown() {
            if (!lastScanData) return;
            const types = [...new Set((lastScanData.results || []).map(r => r.type))].sort();
            const container = document.getElementById('type-filter-options');
            container.innerHTML = '';

            const allEl = document.createElement('button');
            allEl.className = 'w-full text-left text-xs px-3 py-1.5 hover:bg-dark-700 transition-colors ' + (!activeTypeFilter ? 'text-purple-400 font-bold' : 'text-slate-300');
            allEl.textContent = 'All Types';
            allEl.addEventListener('click', () => { activeTypeFilter = null; applyTypeFilter(); });
            container.appendChild(allEl);

            types.forEach(t => {
                const el = document.createElement('button');
                el.className = 'w-full text-left text-xs px-3 py-1.5 hover:bg-dark-700 transition-colors ' + (activeTypeFilter === t ? 'text-purple-400 font-bold' : 'text-slate-300');
                el.textContent = t.replace(/_/g, ' ').toUpperCase();
                el.dataset.type = t;
                el.addEventListener('click', () => { activeTypeFilter = t; applyTypeFilter(); });
                container.appendChild(el);
            });
        }

        function applyTypeFilter() {
            document.getElementById('type-filter-dropdown').classList.add('hidden');
            const btn = document.getElementById('type-filter-btn');
            const label = document.getElementById('type-filter-label');
            if (activeTypeFilter) {
                label.textContent = activeTypeFilter.replace(/_/g, ' ').toUpperCase();
                btn.classList.add('text-purple-400', 'border-purple-500/50');
                btn.classList.remove('text-slate-400');
            } else {
                label.textContent = 'FILTER TYPE';
                btn.classList.remove('text-purple-400', 'border-purple-500/50');
                btn.classList.add('text-slate-400');
            }
            reRenderGrid();
        }

        document.getElementById('type-filter-btn').addEventListener('click', (e) => {
            e.stopPropagation();
            buildTypeFilterDropdown();
            const dd = document.getElementById('type-filter-dropdown');
            dd.classList.toggle('hidden');
            document.getElementById('type-filter-btn').setAttribute('aria-expanded', String(!dd.classList.contains('hidden')));
        });

        document.addEventListener('click', () => {
            document.getElementById('type-filter-dropdown').classList.add('hidden');
            document.getElementById('type-filter-btn')?.setAttribute('aria-expanded', 'false');
            document.getElementById('sort-dropdown').classList.add('hidden');
            document.getElementById('sort-btn')?.setAttribute('aria-expanded', 'false');
            document.getElementById('async-export-dropdown')?.classList.add('hidden');
            document.getElementById('async-export-btn')?.setAttribute('aria-expanded', 'false');
        });

        // Sort logic
        const sortLabels = {
            'default': 'SORT',
            'confidence-desc': 'CONF ↓',
            'confidence-asc': 'CONF ↑',
            'source-asc': 'SOURCE A-Z',
            'type-asc': 'TYPE A-Z'
        };

        function sortResults(results) {
            const arr = [...results];
            switch (activeSortMode) {
                case 'confidence-desc': return arr.sort((a, b) => b.confidenceScore - a.confidenceScore);
                case 'confidence-asc':  return arr.sort((a, b) => a.confidenceScore - b.confidenceScore);
                case 'source-asc':      return arr.sort((a, b) => a.source.localeCompare(b.source));
                case 'type-asc':        return arr.sort((a, b) => a.type.localeCompare(b.type));
                default:                return arr;
            }
        }

        document.getElementById('sort-btn').addEventListener('click', (e) => {
            e.stopPropagation();
            const dd = document.getElementById('sort-dropdown');
            dd.classList.toggle('hidden');
            document.getElementById('sort-btn').setAttribute('aria-expanded', String(!dd.classList.contains('hidden')));
        });

        document.querySelectorAll('.sort-opt').forEach(btn => {
            btn.addEventListener('click', () => {
                activeSortMode = btn.dataset.sort;
                const sortBtnLabel = document.getElementById('sort-label');
                sortBtnLabel.textContent = sortLabels[activeSortMode] || 'SORT';
                const sortBtn = document.getElementById('sort-btn');
                if (activeSortMode !== 'default') {
                    sortBtn.classList.add('text-orange-400', 'border-orange-500/50');
                    sortBtn.classList.remove('text-slate-400');
                } else {
                    sortBtn.classList.remove('text-orange-400', 'border-orange-500/50');
                    sortBtn.classList.add('text-slate-400');
                }
                document.getElementById('sort-dropdown').classList.add('hidden');
                sortBtn.setAttribute('aria-expanded', 'false');
                reRenderGrid();
            });
        });

        // CSV export
        document.getElementById('export-csv-btn').addEventListener('click', () => {
            if (!lastScanData) return;
            const results = lastScanData.results || [];
            const header = ['source', 'type', 'confidenceScore', 'rawData'];
            // Findings carry text lifted from third-party pages — a title, a
            // WHOIS record, a paste excerpt. RFC 4180 quoting makes that parse
            // correctly but does nothing about formula injection: a spreadsheet
            // evaluates a cell whose value begins with =, +, - or @ (and the
            // whitespace variants), and the surrounding quotes are stripped
            // before it looks. Prefixing an apostrophe is what marks the cell as
            // literal text in Excel, LibreOffice and Sheets alike; it costs one
            // visible character in the rare cell that needed it.
            const neutralise = v => /^[=+\-@\t\r]/.test(v) ? "'" + v : v;
            const escape = v => '"' + neutralise(String(v ?? '')).replace(/"/g, '""') + '"';
            const rows = [header.join(',')].concat(
                results.map(r => [r.source, r.type, r.confidenceScore, r.rawData].map(escape).join(','))
            );
            const blob = new Blob([rows.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            // Same allowlist discipline the server applies to Content-Disposition.
            const safeName = String(lastScanData.input || lastScanData.scanID || 'scan')
                .replace(/@/g, '_at_').replace(/[^A-Za-z0-9_-]/g, '');
            a.download = 'footprint-' + safeName + '.csv';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        });

        // Live input-type badge: shows EMAIL, IP, DOMAIN, PHONE, or USERNAME as the user types.
        function classifyTargetBadge(raw) {
            const val = String(raw || '').trim();
            if (!val) return null;
            if (val.includes('@')) {
                return ['EMAIL', 'bg-blue-900/60 text-blue-300 border border-blue-700'];
            }
            const ipv4Match = val.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
            if (ipv4Match && ipv4Match.slice(1).every(n => Number(n) <= 255)) {
                return ['IPv4', 'bg-amber-900/60 text-amber-300 border border-amber-700'];
            }
            if (val.includes(':') && /^[0-9a-fA-F:]+$/.test(val)) {
                return ['IPv6', 'bg-amber-900/60 text-amber-300 border border-amber-700'];
            }
            const phoneNorm = val.replace(/[\s\-().]/g, '');
            if (/^\+?[0-9]{7,15}$/.test(phoneNorm) && (val.startsWith('+') || phoneNorm.length >= 9)) {
                return ['PHONE', 'bg-purple-900/60 text-purple-300 border border-purple-700'];
            }
            if (/^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(val)) {
                return ['DOMAIN', 'bg-yellow-900/60 text-yellow-300 border border-yellow-700'];
            }
            return ['USERNAME', 'bg-brand-900/60 text-brand-400 border border-brand-700'];
        }
        input.addEventListener('input', () => {
            const classified = classifyTargetBadge(input.value);
            if (!classified) { inputTypeBadge.classList.add('hidden'); return; }
            inputTypeBadge.classList.remove('hidden');
            inputTypeLabel.textContent = classified[0];
            inputTypeLabel.className = 'text-xs px-2 py-0.5 rounded font-bold uppercase tracking-wide ' + classified[1];
        });

        function logStatus(text, cssClass = null) {
            statusTerminal.classList.remove('hidden');
            const time = new Date().toISOString().split('T')[1].split('.')[0];
            const line = document.createElement('div');
            const timeSpan = document.createElement('span');
            timeSpan.className = 'text-slate-500';
            timeSpan.textContent = `[${time}]`;
            line.appendChild(timeSpan);
            line.appendChild(document.createTextNode(' '));
            if (cssClass) {
                const msgSpan = document.createElement('span');
                msgSpan.className = cssClass;
                msgSpan.textContent = text;
                line.appendChild(msgSpan);
            } else {
                line.appendChild(document.createTextNode(text));
            }
            statusTerminal.appendChild(line);
            statusTerminal.scrollTop = statusTerminal.scrollHeight;
        }

        // Copy text to clipboard with visual feedback on the trigger element.
        function copyToClipboard(text, triggerEl) {
            navigator.clipboard.writeText(text).then(() => {
                const prev = triggerEl.innerHTML;
                triggerEl.innerHTML = '&#10003;';
                triggerEl.style.color = '#10b981';
                setTimeout(() => { triggerEl.innerHTML = prev; triggerEl.style.color = ''; }, 1500);
            }).catch(() => {});
        }

        copyScanIdBtn.addEventListener('click', () => copyToClipboard(scanIdDisplay.textContent, copyScanIdBtn));

        let scanElapsedTimer = null;
        let scanStartedEpoch = 0;

        function setScanningState(isScanning) {
            clearInterval(scanElapsedTimer);
            scanElapsedTimer = null;
            const elapsedEl = document.getElementById('scan-elapsed-label');
            if (isScanning) {
                scanStartedEpoch = Date.now();
                if (elapsedEl) elapsedEl.textContent = '0s';
                scanElapsedTimer = setInterval(() => {
                    if (elapsedEl) elapsedEl.textContent = Math.max(0, Math.floor((Date.now() - scanStartedEpoch) / 1000)) + 's';
                }, 1000);
                scanBtn.disabled = true;
                input.disabled = true;
                btnText.textContent = 'SCANNING...';
                btnIcon.classList.add('hidden');
                loadingIcon.classList.remove('hidden');
                searchPanel.classList.add('is-scanning');
            } else {
                scanBtn.disabled = false;
                input.disabled = false;
                btnText.textContent = 'INITIATE SCAN';
                loadingIcon.classList.add('hidden');
                btnIcon.classList.remove('hidden');
                searchPanel.classList.remove('is-scanning');
                document.getElementById('scan-progress').classList.add('hidden');
            }
        }

        document.getElementById('stop-scan-btn')?.addEventListener('click', () => {
            activeScanToken = Symbol();
            if (activeEventSource) {
                activeEventSource.close();
                activeEventSource = null;
            }
            setScanningState(false);
            logStatus('Live stream stopped by user. Partial findings remain below.', 'text-yellow-400');
        });

        function resetResultsView() {
            if (activeEventSource) {
                activeEventSource.close();
                activeEventSource = null;
            }
            lastScanData = null;
            lastIdentityProfile = null;
            activeTypeFilter = null;
            activeSortMode = 'default';
            const label = document.getElementById('type-filter-label');
            if (label) label.textContent = 'FILTER TYPE';
            const tfBtn = document.getElementById('type-filter-btn');
            if (tfBtn) { tfBtn.classList.remove('text-purple-400', 'border-purple-500/50'); tfBtn.classList.add('text-slate-400'); }
            const sortLabel = document.getElementById('sort-label');
            if (sortLabel) sortLabel.textContent = 'SORT';
            const sortBtn = document.getElementById('sort-btn');
            if (sortBtn) { sortBtn.classList.remove('text-orange-400', 'border-orange-500/50'); sortBtn.classList.add('text-slate-400'); }
            statusTerminal.innerHTML = '';
            resultsPanel.classList.add('hidden');
            resultsGrid.innerHTML = '';
            emptyState.classList.add('hidden');
            const riskBadge = document.getElementById('risk-score-badge');
            if (riskBadge) riskBadge.classList.add('hidden');
            const diffBanner = document.getElementById('exposure-diff-banner');
            if (diffBanner) { diffBanner.classList.add('hidden'); diffBanner.replaceChildren(); }
            const historyCard = document.getElementById('risk-history-card');
            if (historyCard) { historyCard.classList.add('hidden'); historyCard.replaceChildren(); }
            const identityPanel = document.getElementById('identity-panel');
            if (identityPanel) { identityPanel.classList.add('hidden'); identityPanel.replaceChildren(); }
            const scorecards = document.getElementById('posture-scorecards');
            if (scorecards) { scorecards.classList.add('hidden'); scorecards.replaceChildren(); }
            const badgeCard = document.getElementById('domain-badge-card');
            if (badgeCard) { badgeCard.classList.add('hidden'); badgeCard.replaceChildren(); }
            const sampleBanner = document.getElementById('sample-report-banner');
            if (sampleBanner) { sampleBanner.classList.add('hidden'); sampleBanner.replaceChildren(); }
            const preflightCard = document.getElementById('preflight-card');
            if (preflightCard) preflightCard.classList.add('hidden');
            const filterSummary = document.getElementById('results-filter-summary');
            if (filterSummary) filterSummary.classList.add('hidden');
            renderUnavailableSources([]);
            renderSkippedChecks(null);
            switchResultsTab('results');
        }

        // Sources skipped because they were failing: without this note a skipped
        // source reads as "checked, nothing found". Text only, never markup.
        function renderUnavailableSources(names) {
            let note = document.getElementById('unavailable-sources-note');
            const list = Array.isArray(names) ? names.map(String).filter(Boolean) : [];
            if (!list.length) {
                note?.classList.add('hidden');
                return;
            }
            if (!note) {
                note = document.createElement('p');
                note.id = 'unavailable-sources-note';
                note.setAttribute('role', 'note');
                resultsGrid.parentNode.insertBefore(note, resultsGrid);
            }
            // availablePlugins is declared further down; a shared link rendered
            // during start-up can get here first.
            let known = [];
            try { known = Array.isArray(availablePlugins) ? availablePlugins : []; } catch (_) {}
            const described = list.map(name => {
                const plugin = known.find(p => p && p.name === name);
                return plugin && plugin.description ? `${name} (${plugin.description})` : name;
            });
            note.className = 'text-[11px] text-yellow-400 border border-yellow-500/30 bg-yellow-500/5 rounded-sm px-3 py-2 mb-2';
            note.textContent = `Not checked — source temporarily unavailable: ${described.join(', ')}. `
                + 'No result from these does not mean no account there; scan again later.';
        }

        // Checks withheld from a scan: some run only on a target the account has
        // proven is its own, and full scans of other people's targets are
        // bounded per day. Says which and how to unlock them.
        function renderSkippedChecks(data) {
            let note = document.getElementById('skipped-checks-note');
            const list = data && Array.isArray(data.skippedChecks) ? data.skippedChecks.map(String).filter(Boolean) : [];
            if (!list.length) {
                note?.classList.add('hidden');
                return;
            }
            if (!note) {
                note = document.createElement('div');
                note.id = 'skipped-checks-note';
                note.setAttribute('role', 'note');
                resultsGrid.parentNode.insertBefore(note, resultsGrid);
            }
            let known = [];
            try { known = Array.isArray(availablePlugins) ? availablePlugins : []; } catch (_) {}
            const described = list.map(name => {
                const plugin = known.find(p => p && p.name === name);
                return plugin && plugin.description ? `${name} (${plugin.description})` : name;
            });
            note.className = 'js-skipped-checks text-[11px] text-sky-300 border border-sky-500/30 bg-sky-500/5 rounded-sm px-3 py-2 mb-2';
            const text = document.createElement('p');
            const action = document.createElement('p');
            action.className = 'mt-1 text-slate-400';
            if (data.skipReason === 'daily_limit') {
                text.textContent = 'Light scan: today\'s full scans of targets you have not proven are yours are used up, '
                    + `so these checks did not run: ${described.join(', ')}.`;
                action.textContent = 'Full scans of your own targets are not limited. The allowance resets over the next 24 hours.';
            } else {
                text.textContent = `Not run — these checks run only on a target you have proven is yours: ${described.join(', ')}.`;
                action.textContent = currentUser
                    ? 'If this is your address or domain, add it under Settings → Verified targets and scan again.'
                    : 'Sign in and add your address or domain under Settings → Verified targets to run them.';
            }
            note.replaceChildren(text, action);
            note.classList.remove('hidden');
        }

        // Returns a DOM element; all API values set via textContent/classList — never innerHTML.
        function createResultCard(result) {
            const card = document.createElement('div');
            card.className = 'bg-dark-800 border border-dark-700 rounded-xl overflow-hidden shadow-lg transition-transform hover:scale-[1.01] hover:border-brand-500/50';

            card.innerHTML = `
                <div class="px-4 py-3 bg-dark-900 border-b border-dark-700 flex justify-between items-center gap-2">
                    <div class="flex items-center gap-2 min-w-0">
                        <span class="w-2 h-2 rounded-full bg-brand-500 shrink-0"></span>
                        <span class="js-source font-bold text-slate-200 truncate"></span>
                    </div>
                    <span class="js-type text-xs px-2 py-0.5 rounded-sm bg-dark-700 text-slate-300 border border-dark-600 shrink-0"></span>
                </div>
                <div class="p-4">
                    <div class="flex flex-col sm:flex-row sm:justify-between sm:items-start gap-3 mb-3">
                        <div class="shrink-0">
                            <p class="text-[10px] text-slate-500 mb-0.5 uppercase tracking-wide">CONFIDENCE</p>
                            <p class="js-score text-xl font-bold"></p>
                        </div>
                        <div class="sm:text-right min-w-0">
                            <p class="text-[10px] text-slate-500 mb-0.5 uppercase tracking-wide">MATCH DATA</p>
                            <p class="js-raw-data text-sm text-white break-all"></p>
                        </div>
                    </div>
                    <div class="js-pivot-bar hidden flex-wrap items-center gap-1.5 mb-2"></div>
                    <div class="mt-3 border-t border-dark-700 pt-2">
                        <div class="flex items-center justify-between gap-2">
                            <span class="text-[10px] text-slate-500 uppercase tracking-wide">Structured Finding</span>
                            <button type="button" class="js-copy-json min-h-6 px-2 py-0.5 rounded-sm bg-dark-700 text-slate-300 hover:text-brand-400 text-xs transition-colors inline-flex items-center gap-1" title="Copy JSON" aria-label="Copy finding JSON">
                                <svg xmlns="http://www.w3.org/2000/svg" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>
                                <span>Copy</span>
                            </button>
                        </div>
                        <details class="mt-1">
                            <summary class="min-h-6 cursor-pointer select-none text-xs text-slate-400 hover:text-slate-200 py-0.5">Raw JSON payload</summary>
                            <div class="mt-2 bg-dark-900 rounded-sm p-3 text-xs text-brand-400 border border-dark-700">
                                <pre class="whitespace-pre-wrap break-all"><code class="js-json"></code></pre>
                            </div>
                        </details>
                    </div>
                </div>
            `;

            // Set all user-controlled values via DOM APIs — never via innerHTML interpolation.
            card.querySelector('.js-source').textContent = result.source;
            card.querySelector('.js-type').textContent = result.type;

            const scoreEl = card.querySelector('.js-score');
            const score = typeof result.confidenceScore === 'number' ? result.confidenceScore : 0;
            scoreEl.textContent = (score * 100).toFixed(0) + '%';
            scoreEl.classList.add(score < 0.5 ? 'text-red-500' : score < 0.8 ? 'text-yellow-500' : 'text-green-500');

            renderRawData(card.querySelector('.js-raw-data'), String(result.rawData || ''));
            const jsonStr = JSON.stringify(result, null, 2);
            card.querySelector('.js-json').textContent = jsonStr;
            card.querySelector('.js-copy-json').addEventListener('click', function(ev) {
                ev.preventDefault();
                ev.stopPropagation();
                copyToClipboard(jsonStr, this);
            });

            // Structured metadata: a JSON string from the Result model, or an
            // object from the share/export DTOs. Parse defensively.
            let meta = result.metadata;
            if (typeof meta === 'string') { try { meta = JSON.parse(meta); } catch (e) { meta = null; } }
            meta = (meta && typeof meta === 'object') ? meta : {};

            // "Inferred" badge: a derived candidate carries a provenance marker.
            const derived = !!meta.derivedFrom || /^\[via /.test(result.rawData || '');
            if (derived) {
                const badge = document.createElement('span');
                badge.className = 'ml-1 text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded-sm bg-dark-700 border border-dark-600 text-amber-400 shrink-0';
                badge.textContent = 'inferred';
                badge.title = (typeof meta.derivedFrom === 'string') ? meta.derivedFrom : 'Derived from another identifier';
                card.querySelector('.js-source').insertAdjacentElement('afterend', badge);
            }

            // Metadata chips (theme-aware classes for both Dark and Light WCAG AA contrast).
            const chipKeys = Object.keys(meta).filter(k => k !== 'derivedFrom');
            if (chipKeys.length) {
                const chips = document.createElement('div');
                chips.className = 'flex flex-wrap gap-1.5 mb-3';
                chipKeys.slice(0, 8).forEach(k => {
                    const v = meta[k];
                    if (v === null || v === undefined || v === '') return;
                    const chip = document.createElement('span');
                    chip.className = 'text-[11px] px-2 py-0.5 rounded-sm bg-dark-900 border border-dark-700 text-slate-200 break-all';
                    const key = document.createElement('span');
                    key.className = 'text-slate-400';
                    key.textContent = k + ': ';
                    chip.appendChild(key);
                    chip.appendChild(document.createTextNode(String(v).slice(0, 60)));
                    chips.appendChild(chip);
                });
                const body = card.querySelector('.p-4');
                if (body && chips.childNodes.length) body.insertBefore(chips, body.firstChild);
            }

            // One-click Pivot buttons for discovered identifiers different from the current scan target.
            const currentTarget = String((lastScanData && lastScanData.input) || input.value || '').trim().toLowerCase();
            const pivotCandidates = [];
            for (const key of ['email', 'subdomain', 'domain', 'ip', 'username']) {
                const rawVal = meta[key];
                if (!rawVal || typeof rawVal !== 'string') continue;
                const clean = rawVal.trim();
                if (!clean || clean.length > 120 || clean.toLowerCase() === currentTarget) continue;
                if (!/^[A-Za-z0-9@._+\-]+$/.test(clean)) continue;
                if (!pivotCandidates.includes(clean)) pivotCandidates.push(clean);
            }
            const pivotBar = card.querySelector('.js-pivot-bar');
            if (pivotBar && pivotCandidates.length) {
                pivotBar.classList.remove('hidden');
                pivotBar.classList.add('flex');
                pivotCandidates.slice(0, 3).forEach(targetVal => {
                    const btn = document.createElement('button');
                    btn.type = 'button';
                    btn.className = 'min-h-6 px-2 py-0.5 rounded-sm bg-dark-900 hover:bg-dark-700 border border-dark-600 text-[10px] text-brand-400 font-mono transition-colors';
                    btn.textContent = 'Pivot: ' + (targetVal.length > 28 ? targetVal.slice(0, 27) + '…' : targetVal) + ' →';
                    btn.title = 'Load ' + targetVal + ' into the scanner';
                    btn.addEventListener('click', () => {
                        input.value = targetVal;
                        input.dispatchEvent(new Event('input', { bubbles: true }));
                        input.focus();
                        window.scrollTo({ top: 0, behavior: 'smooth' });
                        showToast('Target loaded: ' + targetVal + ' — press Enter or Initiate Scan');
                    });
                    pivotBar.appendChild(btn);
                });
            }

            return card;
        }

        // Splits rawData text on URLs and renders them as safe <a> elements.
        function renderRawData(container, text) {
            const urlRegex = /(https?:\/\/[^\s]+)/g;
            let lastIndex = 0;
            let match;
            while ((match = urlRegex.exec(text)) !== null) {
                if (match.index > lastIndex) {
                    container.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
                }
                const href = match[1];
                if (/^https?:\/\//i.test(href)) {
                    const a = document.createElement('a');
                    a.setAttribute('href', href);
                    a.setAttribute('target', '_blank');
                    a.setAttribute('rel', 'noopener noreferrer');
                    a.className = 'text-brand-400 underline hover:text-brand-300';
                    a.textContent = href;
                    container.appendChild(a);
                } else {
                    container.appendChild(document.createTextNode(href));
                }
                lastIndex = urlRegex.lastIndex;
            }
            if (lastIndex < text.length) {
                container.appendChild(document.createTextNode(text.slice(lastIndex)));
            }
        }

        // Returns a relative date string ("today", "2 days ago", "Apr 20").
        function formatRelativeDate(date) {
            const diffDays = Math.floor((Date.now() - date) / 86400000);
            if (diffDays === 0) return 'today';
            if (diffDays === 1) return 'yesterday';
            if (diffDays < 30) return diffDays + ' days ago';
            return date.toLocaleDateString();
        }

        // Returns results filtered by confidence threshold, type filter, and live search query.
        function filterResults(results) {
            let out = results;
            if (confidenceFilterActive) out = out.filter(r => r.confidenceScore >= 0.7);
            if (activeTypeFilter) out = out.filter(r => r.type === activeTypeFilter);
            const q = (document.getElementById('results-search-input')?.value || '').trim().toLowerCase();
            if (q) {
                out = out.filter(r => {
                    const hay = [
                        r.source,
                        r.type,
                        r.rawData,
                        r.metadata ? JSON.stringify(r.metadata) : ''
                    ].filter(Boolean).join(' ').toLowerCase();
                    return hay.includes(q);
                });
            }
            return out;
        }

        // Re-renders the results grid from lastScanData using the current filter and sort.
        function reRenderGrid() {
            if (!lastScanData) return;
            const total = (lastScanData.results || []).length;
            const filtered = sortResults(filterResults(lastScanData.results || []));
            const summary = document.getElementById('results-filter-summary');
            if (summary) {
                summary.textContent = filtered.length === total
                    ? `${total} finding${total === 1 ? '' : 's'}`
                    : `Showing ${filtered.length} of ${total} findings`;
            }
            resultsGrid.innerHTML = '';
            if (filtered.length === 0) {
                emptyState.classList.remove('hidden');
                resultsGrid.classList.add('hidden');
            } else {
                emptyState.classList.add('hidden');
                resultsGrid.classList.remove('hidden');
                filtered.forEach(r => resultsGrid.appendChild(createResultCard(r)));
            }
        }
        document.getElementById('results-search-input')?.addEventListener('input', reRenderGrid);
        document.querySelectorAll('.js-example-target').forEach(btn => {
            btn.addEventListener('click', () => {
                const value = btn.getAttribute('data-example-target') || '';
                if (!value || !input) return;
                input.value = value;
                input.dispatchEvent(new Event('input', { bubbles: true }));
                input.focus();
            });
        });

        function openSampleDemoReport() {
            resetResultsView();
            const nowSec = Math.floor(Date.now() / 1000);
            const sampleData = {
                scanID: 'sample-demo-report',
                input: 'demo.example.com',
                status: 'completed',
                isSample: true,
                scannedAt: nowSec,
                completedAt: nowSec,
                unavailableSources: [],
                riskScore: 46,
                riskLevel: 'Medium',
                results: [
                    {
                        id: null, source: 'MailSecurity', type: 'email_spoofable', confidenceScore: 0.92,
                        rawData: 'MailSecurity posture for demo.example.com: Grade B (SPF -all enforced; DMARC p=quarantine; MTA-STS published; DNSSEC enabled).',
                        metadata: { domain: 'demo.example.com', grade: 'B', spf: '-all', dmarc: 'quarantine' }
                    },
                    {
                        id: null, source: 'BIMIDane', type: 'email_auth_bimi', confidenceScore: 0.85,
                        rawData: 'BIMI published at default._bimi.demo.example.com (v=BIMI1) with SVG brand indicator.',
                        metadata: { domain: 'demo.example.com', record: 'v=BIMI1; l=https://demo.example.com/logo.svg' }
                    },
                    {
                        id: null, source: 'CloudInfra', type: 'cloud_infrastructure', confidenceScore: 0.9,
                        rawData: 'Detected passive stack for demo.example.com: DNS/CDN Cloudflare, Identity Okta, Mail Google Workspace.',
                        metadata: { domain: 'demo.example.com', providers: 'Cloudflare,Okta,Google Workspace' }
                    },
                    {
                        id: null, source: 'WebPosture', type: 'security_headers', confidenceScore: 0.9,
                        rawData: 'HTTPS security headers for demo.example.com: Grade A (HSTS preload, strict CSP, X-Content-Type-Options nosniff).',
                        metadata: { domain: 'demo.example.com', grade: 'A' }
                    },
                    {
                        id: null, source: 'BGPRPKI', type: 'rpki_valid', confidenceScore: 0.9,
                        rawData: 'Prefix 93.184.216.0/24 (AS15133) passes RIPEstat RPKI Route Origin Validation (valid ROA).',
                        metadata: { ip: '93.184.216.34', asn: '15133', prefix: '93.184.216.0/24', rpki: 'valid' }
                    },
                    {
                        id: null, source: 'crt.sh', type: 'subdomain', confidenceScore: 0.85,
                        rawData: 'Certificate Transparency discovered subdomains: api.demo.example.com, status.demo.example.com, docs.demo.example.com.',
                        metadata: { domain: 'demo.example.com', subdomain: 'api.demo.example.com', linked: 'web:api.demo.example.com' }
                    },
                    {
                        id: null, source: 'InternetDB', type: 'open_ports', confidenceScore: 0.88,
                        rawData: 'Host 93.184.216.34 exposes TCP ports 80, 443, 8443.',
                        metadata: { ip: '93.184.216.34', ports: '80,443,8443', domain: 'demo.example.com' }
                    },
                    {
                        id: null, source: 'GitHub', type: 'developer_identity', confidenceScore: 0.98,
                        rawData: 'Verified organisation repository and security contact linked to demo.example.com.',
                        metadata: { domain: 'demo.example.com', username: 'example-sec', linked: 'github:example-sec' }
                    }
                ],
                sampleFixes: [
                    {
                        id: 'dmarc:demo.example.com',
                        priority: 'high',
                        target: 'demo.example.com',
                        title: 'Upgrade DMARC policy from p=quarantine to p=reject',
                        why: 'Quarantine still delivers spoofed email into spam folders instead of rejecting it at SMTP time.',
                        steps: [
                            'Review aggregate DMARC reports (rua) to confirm all legitimate senders pass SPF/DKIM.',
                            'Update the _dmarc.demo.example.com TXT record to p=reject.'
                        ],
                        snippet: '_dmarc.demo.example.com. TXT "v=DMARC1; p=reject; rua=mailto:dmarc@demo.example.com; adkim=s; aspf=s"'
                    },
                    {
                        id: 'dane:demo.example.com',
                        priority: 'medium',
                        target: 'demo.example.com',
                        title: 'Publish SMTP DANE TLSA records for mail exchangers',
                        why: 'DANE TLSA pins MX TLS certificates in DNSSEC to prevent downgrade attacks on inbound email.',
                        steps: [
                            'Generate a 3 1 1 TLSA hash for your MX server leaf public key.',
                            'Publish the record at _25._tcp.mx.demo.example.com.'
                        ],
                        snippet: '_25._tcp.mx.demo.example.com. TLSA 3 1 1 <sha256-spki-hex>'
                    }
                ]
            };

            if (input) {
                input.value = sampleData.input;
                input.dispatchEvent(new Event('input', { bubbles: true }));
            }

            const sampleBanner = document.getElementById('sample-report-banner');
            if (sampleBanner) {
                const box = document.createElement('div');
                box.className = 'bg-dark-800 border border-brand-500/50 rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs';
                const txt = document.createElement('p');
                txt.className = 'text-slate-200';
                const strong = document.createElement('strong');
                strong.className = 'text-brand-400 mr-1.5';
                strong.textContent = 'SAMPLE REPORT';
                txt.append(strong, document.createTextNode('Instant offline preview for demo.example.com — switch to Surface or Graph to explore, or run any real target above.'));
                const runReal = document.createElement('button');
                runReal.type = 'button';
                runReal.className = 'min-h-6 px-2.5 py-1 text-[11px] bg-brand-600 hover:bg-brand-500 text-white font-semibold rounded-sm transition-colors shrink-0';
                runReal.textContent = 'Scan your own target ↑';
                runReal.addEventListener('click', () => {
                    if (input) { input.value = ''; input.focus(); input.scrollIntoView({ behavior: 'smooth', block: 'center' }); }
                });
                box.append(txt, runReal);
                sampleBanner.replaceChildren(box);
                sampleBanner.classList.remove('hidden');
            }

            lastScanData = sampleData;
            resultsPanel.classList.remove('hidden');
            scanIdDisplay.textContent = 'SAMPLE PREVIEW';
            const ageEl = document.getElementById('scan-age-display');
            if (ageEl) {
                ageEl.textContent = 'Static interactive preview (no network request)';
                ageEl.classList.remove('hidden');
            }
            let badge = document.getElementById('risk-score-badge');
            if (!badge) {
                badge = document.createElement('div');
                badge.id = 'risk-score-badge';
                resultsGrid.parentNode.insertBefore(badge, resultsGrid);
            }
            badge.className = 'text-xs font-semibold uppercase tracking-wide mb-2 text-yellow-400';
            badge.textContent = '⚠ Exposure Risk: Medium — 46/100';

            reRenderGrid();
            renderPostureScorecards(sampleData);
            resultsPanel.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }

        document.getElementById('demo-report-btn')?.addEventListener('click', openSampleDemoReport);

        // Fetches the attack-surface delta vs the previous scan of this target and
        // renders a banner. Owner-only endpoint: 401/404 (anonymous or shared view)
        // just leaves the banner hidden.
        function loadExposureDiff(scanID) {
            const banner = document.getElementById('exposure-diff-banner');
            if (!banner || !scanID) return;
            banner.classList.add('hidden');
            fetch('/api/scans/' + encodeURIComponent(scanID) + '/exposure-diff', { credentials: 'include' })
                .then(r => r.ok ? r.json() : null)
                .then(d => { if (d && d.previous) renderExposureDiff(banner, d); })
                .catch(() => {});
        }

        function renderExposureDiff(banner, d) {
            const delta = d.delta || {};
            const portCount = (delta.newPorts || []).reduce((n, h) => n + (h.ports || []).length, 0);
            const worse = (delta.gradeChanges || []).filter(g => g.from && g.to > g.from);
            const better = (delta.gradeChanges || []).filter(g => !g.from || g.to <= g.from);
            const additions = portCount + (delta.newCVEs || []).length + (delta.newSubdomains || []).length + worse.length;
            const removals = (delta.closedPorts || []).reduce((n, h) => n + (h.ports || []).length, 0)
                + (delta.resolvedCVEs || []).length + (delta.removedSubdomains || []).length + better.length;

            banner.replaceChildren();
            banner.style.cssText = '';
            banner.className = 'bg-dark-800 border rounded-xl p-3.5 ' + (additions > 0 ? 'border-amber-700/60' : 'border-brand-500/40');

            const head = document.createElement('div');
            head.className = 'font-bold text-sm text-white flex items-center gap-2 flex-wrap';
            const when = d.previous && d.previous.scannedAt ? formatRelativeDate(new Date(d.previous.scannedAt * 1000)) : 'previous scan';
            head.textContent = additions > 0
                ? '⚠ Attack-surface changes since ' + when
                : (removals > 0 ? '✓ Surface reduced since ' + when : '✓ No exposure changes since ' + when);
            banner.appendChild(head);

            const list = document.createElement('div');
            list.className = 'flex flex-col gap-1 mt-2 text-xs';
            const line = (text, cls) => {
                const el = document.createElement('div');
                el.className = 'break-words ' + (cls || 'text-slate-300');
                el.textContent = text;
                list.appendChild(el);
            };
            (delta.newPorts || []).forEach(h => line('🔓 New ports — ' + h.ip + ': ' + (h.ports || []).join(', '), 'text-red-400'));
            if ((delta.newCVEs || []).length) line('🐛 New CVEs — ' + delta.newCVEs.slice(0, 6).join(', ') + (delta.newCVEs.length > 6 ? ' +' + (delta.newCVEs.length - 6) : ''), 'text-red-400');
            if ((delta.newSubdomains || []).length) line('🌐 New subdomains — ' + delta.newSubdomains.slice(0, 8).join(', ') + (delta.newSubdomains.length > 8 ? ' +' + (delta.newSubdomains.length - 8) : ''), 'text-amber-400');
            worse.forEach(g => line('📉 ' + g.domain + ' posture ' + g.from + '→' + g.to, 'text-red-400'));
            (delta.closedPorts || []).forEach(h => line('✓ Closed ports — ' + h.ip + ': ' + (h.ports || []).join(', '), 'text-green-400'));
            if ((delta.resolvedCVEs || []).length) line('✓ Resolved CVEs — ' + delta.resolvedCVEs.slice(0, 6).join(', '), 'text-green-400');
            if ((delta.removedSubdomains || []).length) line('✓ Removed subdomains — ' + delta.removedSubdomains.slice(0, 8).join(', '), 'text-green-400');
            better.forEach(g => line('📈 ' + g.domain + ' posture ' + (g.from || '?') + '→' + g.to, 'text-green-400'));

            if (list.children.length) banner.appendChild(list);
            banner.classList.remove('hidden');
        }

        function loadRiskHistory(scanID) {
            const card = document.getElementById('risk-history-card');
            if (!card || !scanID) return;
            card.classList.add('hidden');
            card.replaceChildren();
            fetch('/api/scans/' + encodeURIComponent(scanID) + '/history', { credentials: 'include' })
                .then(r => r.ok ? r.json() : null)
                .then(payload => {
                    if (payload && Array.isArray(payload.points) && payload.points.length >= 2) {
                        renderRiskHistory(card, payload);
                    }
                })
                .catch(() => {});
        }

        function renderRiskHistory(card, payload) {
            const points = payload.points;
            const currentIdx = points.findIndex(p => String(p.scanID).toLowerCase() === String(payload.currentScanID).toLowerCase());
            const activeIdx = currentIdx >= 0 ? currentIdx : points.length - 1;
            const currentPt = points[activeIdx];
            const prevPt = activeIdx > 0 ? points[activeIdx - 1] : points[0];
            const delta = Number(currentPt.riskScore || 0) - Number(prevPt.riskScore || 0);

            card.replaceChildren();
            card.className = 'bg-dark-800 border border-dark-700 rounded-xl p-3.5';

            const top = document.createElement('div');
            top.className = 'flex flex-wrap items-center justify-between gap-2 mb-2';

            const titleWrap = document.createElement('div');
            titleWrap.className = 'flex flex-wrap items-center gap-2';
            const titleEl = document.createElement('span');
            titleEl.className = 'text-xs font-bold text-white uppercase tracking-wide';
            titleEl.textContent = '📈 Historical Risk Trend (' + points.length + ' scans)';
            titleWrap.appendChild(titleEl);

            const deltaBadge = document.createElement('span');
            if (delta > 0) {
                deltaBadge.className = 'text-[11px] font-semibold px-2 py-0.5 rounded-sm bg-dark-900 border border-red-700/60 text-red-400';
                deltaBadge.textContent = '↑ +' + delta + ' pts vs previous';
            } else if (delta < 0) {
                deltaBadge.className = 'text-[11px] font-semibold px-2 py-0.5 rounded-sm bg-dark-900 border border-brand-500/50 text-brand-400';
                deltaBadge.textContent = '↓ −' + Math.abs(delta) + ' pts vs previous';
            } else {
                deltaBadge.className = 'text-[11px] font-semibold px-2 py-0.5 rounded-sm bg-dark-900 border border-dark-600 text-slate-300';
                deltaBadge.textContent = '= 0 pts vs previous';
            }
            titleWrap.appendChild(deltaBadge);
            top.appendChild(titleWrap);

            if (prevPt && String(prevPt.scanID) !== String(currentPt.scanID)) {
                const cmpBtn = document.createElement('button');
                cmpBtn.type = 'button';
                cmpBtn.id = 'history-compare-prev-btn';
                cmpBtn.className = 'min-h-6 text-[11px] px-2.5 py-1 bg-dark-700 hover:bg-dark-600 border border-dark-600 text-slate-200 rounded-sm transition-colors font-semibold';
                cmpBtn.textContent = '⇄ Compare with previous';
                cmpBtn.addEventListener('click', () => openDiffModal(String(prevPt.scanID), String(currentPt.scanID)));
                top.appendChild(cmpBtn);
            }
            card.appendChild(top);

            // Accessible SVG sparkline
            const NS = 'http://www.w3.org/2000/svg';
            const W = 360;
            const H = 64;
            const padX = 16;
            const padY = 10;
            const svg = document.createElementNS(NS, 'svg');
            svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
            svg.setAttribute('role', 'img');
            svg.setAttribute(
                'aria-label',
                `Historical risk score trend across ${points.length} scans: from ${points[0].riskScore} to ${currentPt.riskScore} out of 100`
            );
            svg.setAttribute('class', 'w-full h-16 bg-dark-900 border border-dark-700 rounded-lg');

            const coords = points.map((pt, idx) => {
                const x = points.length === 1
                    ? W / 2
                    : padX + (idx / (points.length - 1)) * (W - padX * 2);
                const clamped = Math.max(0, Math.min(100, Number(pt.riskScore || 0)));
                const y = (H - padY) - (clamped / 100) * (H - padY * 2);
                return { x: Number(x.toFixed(1)), y: Number(y.toFixed(1)), pt };
            });

            // Midline guide (50/100)
            const guide = document.createElementNS(NS, 'line');
            guide.setAttribute('x1', String(padX));
            guide.setAttribute('x2', String(W - padX));
            guide.setAttribute('y1', String(H / 2));
            guide.setAttribute('y2', String(H / 2));
            guide.setAttribute('stroke', '#334155');
            guide.setAttribute('stroke-dasharray', '3 3');
            guide.setAttribute('stroke-width', '1');
            svg.appendChild(guide);

            const polyPoints = coords.map(c => `${c.x},${c.y}`).join(' ');
            const polyline = document.createElementNS(NS, 'polyline');
            polyline.setAttribute('fill', 'none');
            polyline.setAttribute('stroke', '#10b981');
            polyline.setAttribute('stroke-width', '2.2');
            polyline.setAttribute('stroke-linecap', 'round');
            polyline.setAttribute('stroke-linejoin', 'round');
            polyline.setAttribute('points', polyPoints);
            svg.appendChild(polyline);

            coords.forEach((c, idx) => {
                const dot = document.createElementNS(NS, 'circle');
                const isCurrent = idx === activeIdx;
                dot.setAttribute('cx', String(c.x));
                dot.setAttribute('cy', String(c.y));
                dot.setAttribute('r', isCurrent ? '4.5' : '3');
                dot.setAttribute('fill', isCurrent ? '#34d399' : '#0f172a');
                dot.setAttribute('stroke', '#10b981');
                dot.setAttribute('stroke-width', '2');
                svg.appendChild(dot);
            });
            card.appendChild(svg);

            // Interactive scan history chips (click any older point to compare against current)
            const chips = document.createElement('div');
            chips.className = 'flex flex-wrap items-center gap-1.5 mt-2';
            points.slice(-6).forEach(pt => {
                const isCurrent = String(pt.scanID).toLowerCase() === String(currentPt.scanID).toLowerCase();
                const shortDate = pt.scannedAt
                    ? new Date(pt.scannedAt * 1000).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
                    : 'Scan';
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'min-h-6 text-[10px] font-mono px-2 py-0.5 rounded-sm border transition-colors ' + (
                    isCurrent
                        ? 'bg-brand-600 border-brand-500 text-white font-bold cursor-default'
                        : 'bg-dark-900 hover:bg-dark-700 border-dark-700 text-slate-300'
                );
                btn.textContent = shortDate + ' · ' + pt.riskScore + '/100' + (isCurrent ? ' (current)' : '');
                if (!isCurrent) {
                    btn.title = 'Compare this historical scan with the current scan';
                    btn.addEventListener('click', () => openDiffModal(String(pt.scanID), String(currentPt.scanID)));
                } else {
                    btn.disabled = true;
                }
                chips.appendChild(btn);
            });
            card.appendChild(chips);
            card.classList.remove('hidden');
        }

        function renderPostureScorecards(scanData) {
            const container = document.getElementById('posture-scorecards');
            if (!container) return;
            const results = (scanData && scanData.results) || [];
            if (!results.length) {
                container.classList.add('hidden');
                container.replaceChildren();
                return;
            }
            const parseMeta = r => {
                if (!r || !r.metadata) return {};
                if (typeof r.metadata === 'object') return r.metadata;
                try { return JSON.parse(r.metadata) || {}; } catch (_) { return {}; }
            };

            let mailGrade = null;
            let webGrade = null;
            let breachCount = 0;
            let accountCount = 0;
            let infraSignals = 0;

            for (const r of results) {
                const t = String(r.type || '').toLowerCase();
                const m = parseMeta(r);
                if ((r.source === 'MailSecurity' || t === 'email_spoofable' || t === 'email_auth_ok') && m.grade) {
                    mailGrade = String(m.grade);
                }
                if (r.source === 'WebPosture' && t === 'security_headers' && m.grade) {
                    webGrade = String(m.grade);
                }
                if ((t.includes('breach') && t !== 'breach_check') || t.includes('leak') || t.includes('credential') || t.includes('paste')) {
                    breachCount++;
                }
                if (t.includes('account') || t.includes('profile') || t.includes('social')) {
                    accountCount++;
                }
                if (t.includes('subdomain') || t.includes('port') || t.includes('cve') || t === 'exposed_file' || t.includes('certificate')) {
                    infraSignals++;
                }
            }

            const gradeTone = g => {
                if (!g) return 'text-slate-400';
                if (g === 'A' || g === 'B') return 'text-green-400';
                if (g === 'C') return 'text-yellow-400';
                return 'text-red-400';
            };

            const cards = [
                {
                    label: 'MAIL SECURITY',
                    value: mailGrade ? ('Grade ' + mailGrade) : '—',
                    sub: mailGrade ? 'SPF / DMARC / DKIM' : 'No custom domain graded',
                    tone: gradeTone(mailGrade),
                    onClick: () => {
                        const s = document.getElementById('results-search-input');
                        if (s) { s.value = mailGrade ? 'MailSecurity' : ''; reRenderGrid(); }
                    }
                },
                {
                    label: 'WEB HEADERS',
                    value: webGrade ? ('Grade ' + webGrade) : '—',
                    sub: webGrade ? 'HSTS / CSP / Frame' : 'Domain check only',
                    tone: gradeTone(webGrade),
                    onClick: () => {
                        const s = document.getElementById('results-search-input');
                        if (s) { s.value = webGrade ? 'WebPosture' : ''; reRenderGrid(); }
                    }
                },
                {
                    label: 'BREACHES & LEAKS',
                    value: String(breachCount),
                    sub: breachCount > 0 ? 'Click to filter exposures' : 'Zero known breaches',
                    tone: breachCount > 0 ? 'text-red-400' : 'text-green-400',
                    onClick: () => {
                        const s = document.getElementById('results-search-input');
                        if (s) { s.value = breachCount > 0 ? 'breach' : ''; reRenderGrid(); }
                    }
                },
                {
                    label: 'FOOTPRINT & SURFACE',
                    value: `${accountCount} accts · ${infraSignals} infra`,
                    sub: infraSignals > 0 ? 'Open Attack Surface →' : 'Open Identity Graph →',
                    tone: 'text-brand-400',
                    onClick: () => switchResultsTab(infraSignals > 0 ? 'surface' : 'graph')
                },
            ];

            container.replaceChildren();
            for (const c of cards) {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'js-scorecard text-left bg-dark-800 hover:bg-dark-700 border border-dark-700 rounded-xl p-3 transition-colors';
                const top = document.createElement('p');
                top.className = 'text-[10px] text-slate-400 uppercase tracking-wider font-bold';
                top.textContent = c.label;
                const val = document.createElement('p');
                val.className = 'text-base sm:text-lg font-bold mt-0.5 truncate ' + c.tone;
                val.textContent = c.value;
                const sub = document.createElement('p');
                sub.className = 'text-[10px] text-slate-500 mt-0.5 truncate';
                sub.textContent = c.sub;
                btn.append(top, val, sub);
                btn.addEventListener('click', c.onClick);
                container.appendChild(btn);
            }
            container.classList.remove('hidden');
            renderDomainBadgeCard(scanData && scanData.input);
        }

        function normalizePublicDomainForBadge(raw) {
            const candidate = String(raw || '').trim().toLowerCase().replace(/\.+$/, '');
            if (!candidate || candidate.length > 253 || candidate.includes('@') || candidate.includes('/')) return null;
            if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(candidate)) return null;
            const labels = candidate.split('.');
            const tld = labels[labels.length - 1];
            const blocked = new Set(['arpa', 'corp', 'home', 'internal', 'invalid', 'lan', 'local', 'localhost', 'onion', 'private']);
            if (tld.length < 2 || /^\d+$/.test(tld) || blocked.has(tld)) return null;
            return candidate;
        }

        function renderDomainBadgeCard(rawInput) {
            const card = document.getElementById('domain-badge-card');
            if (!card) return;
            const domain = normalizePublicDomainForBadge(rawInput);
            if (!domain) {
                card.classList.add('hidden');
                card.replaceChildren();
                return;
            }
            const origin = window.location.origin || 'https://swift.micutu.com';
            const badgePath = '/api/badge/' + encodeURIComponent(domain) + '.svg';
            const badgeURL = origin + badgePath;
            const targetURL = origin + '/?q=' + encodeURIComponent(domain);
            const mdSnippet = `[![Security Posture](${badgeURL})](${targetURL})`;
            const htmlSnippet = `<a href="${targetURL}"><img src="${badgeURL}" alt="Security posture for ${domain}" width="186" height="20"></a>`;

            const wrap = document.createElement('div');
            wrap.className = 'bg-dark-800 border border-dark-700 rounded-xl px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2.5';

            const left = document.createElement('div');
            left.className = 'flex flex-wrap items-center gap-2.5 min-w-0';
            const title = document.createElement('span');
            title.className = 'text-[10px] font-bold uppercase tracking-wider text-slate-400';
            title.textContent = 'README BADGE';
            const img = document.createElement('img');
            img.src = badgePath;
            img.alt = 'Security posture badge for ' + domain;
            img.width = 186;
            img.height = 20;
            img.loading = 'lazy';
            img.className = 'rounded-xs shrink-0';
            const hint = document.createElement('span');
            hint.className = 'text-[11px] text-slate-400 truncate';
            hint.textContent = 'Live SPF · DMARC · DNSSEC · CAA · MTA-STS · BIMI · DANE grade';
            left.append(title, img, hint);

            const actions = document.createElement('div');
            actions.className = 'flex items-center gap-1.5 shrink-0';
            const copyBtn = (label, snippet) => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'min-h-6 px-2.5 py-1 text-[10px] font-semibold bg-dark-900 hover:bg-dark-700 border border-dark-600 text-slate-200 rounded-sm transition-colors';
                btn.textContent = label;
                btn.addEventListener('click', () => {
                    if (!navigator.clipboard) return;
                    navigator.clipboard.writeText(snippet).then(() => {
                        btn.textContent = 'Copied!';
                        setTimeout(() => { btn.textContent = label; }, 1600);
                    }).catch(() => {});
                });
                return btn;
            };
            actions.append(
                copyBtn('Copy Markdown', mdSnippet),
                copyBtn('Copy HTML', htmlSnippet)
            );

            wrap.append(left, actions);
            card.replaceChildren(wrap);
            card.classList.remove('hidden');
        }

        // Fetches and renders the synthesized identity profile for a scan.
        function loadIdentity(scanID) {
            const panel = document.getElementById('identity-panel');
            if (!panel || !scanID) return;
            const encodedID = encodeURIComponent(scanID);
            const identityRequest = fetch('/api/identity/' + encodedID, { credentials: 'include' })
                .then(r => r.ok ? r.json() : null);
            const timelineRequest = fetch('/api/scans/' + encodedID + '/timeline', { credentials: 'include' })
                .then(r => r.ok ? r.json() : null)
                .catch(() => null);
            Promise.all([identityRequest, timelineRequest])
                .then(([p, timeline]) => {
                    if (!p) { panel.classList.add('hidden'); return; }
                    if (timeline && Array.isArray(timeline.events)) {
                        p.timeline = timeline.events;
                        p.timelineSummary = timeline.summary || null;
                    }
                    lastIdentityProfile = p;
                    renderIdentity(panel, p);
                    if (activeResultsTab === 'graph' && lastScanData) renderD3Graph(lastScanData);
                })
                .catch(() => panel.classList.add('hidden'));
        }

        // All colours are inline: the compiled tailwind.css is purged and would
        // not contain any new utility classes used here.
        function renderIdentity(panel, p) {
            const hasData = p.likelyName || (p.emails || []).length || (p.handles || []).length ||
                            (p.confirmedAccounts || []).length || (p.breaches || []).length || (p.phones || []).length ||
                            (p.exposedIPs || []).length || (p.exposedServices || []).length || (p.vulnerabilities || []).length ||
                            (p.exposedDataClasses || []).length || (p.timeline || []).length || (p.links || []).length;
            if (!hasData) { panel.classList.add('hidden'); return; }
            panel.innerHTML = '';
            panel.style.cssText = 'background:#111827;border:1px solid rgba(99,102,241,.3);border-radius:12px;padding:16px;';

            const head = document.createElement('div');
            head.style.cssText = 'display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;';
            const title = document.createElement('span');
            title.style.cssText = 'font-weight:700;color:#e2e8f0;';
            title.textContent = '🧬 Synthesized Identity';
            head.appendChild(title);
            if (typeof p.riskScore === 'number') {
                const riskColors = { critical: '#f87171', high: '#fb923c', medium: '#facc15', low: '#4ade80' };
                const c = riskColors[(p.riskLevel || '').toLowerCase()] || '#94a3b8';
                const risk = document.createElement('span');
                risk.style.cssText = 'font-size:12px;padding:2px 8px;border-radius:6px;border:1px solid ' + c + '66;color:' + c + ';background:' + c + '1a;';
                risk.textContent = 'Risk ' + p.riskScore + ' · ' + (p.riskLevel || '');
                head.appendChild(risk);
            }
            panel.appendChild(head);

            // What the score is made of, so "High 62" is not a bare number.
            const factors = Array.isArray(p.riskFactors) ? p.riskFactors : [];
            if (factors.length) {
                const why = document.createElement('div');
                why.className = 'js-risk-factors';
                why.style.cssText = 'font-size:12px;color:#94a3b8;margin:-6px 0 12px;';
                why.textContent = 'Risk made of: ' + factors.map(f => {
                    const n = Number(f.findings) || 0;
                    return `${String(f.label ?? '')} ${Number(f.points) || 0} (${n} finding${n === 1 ? '' : 's'})`;
                }).join(' · ');
                panel.appendChild(why);
            }

            // The dossier at a glance: who, which accounts are theirs by how
            // sure the links make us, what leaked. Everything as text.
            const d = p.dossier;
            if (d && d.headline) {
                const box = document.createElement('div');
                box.className = 'js-dossier';
                box.style.cssText = 'background:#0b1220;border:1px solid #1e293b;border-radius:10px;padding:12px;margin-bottom:12px;';
                const headline = document.createElement('div');
                headline.style.cssText = 'font-weight:700;color:#e2e8f0;margin-bottom:6px;';
                headline.textContent = String(d.headline);
                box.appendChild(headline);
                const tier = (label, entries, color) => {
                    if (!Array.isArray(entries) || !entries.length) return;
                    const line = document.createElement('div');
                    line.className = 'js-dossier-tier';
                    line.style.cssText = 'display:flex;flex-wrap:wrap;gap:4px;align-items:center;margin-top:6px;font-size:12px;';
                    const l = document.createElement('span'); l.style.cssText = 'color:#8492a6;min-width:120px;'; l.textContent = label;
                    line.appendChild(l);
                    entries.slice(0, 25).forEach(e => {
                        const c = document.createElement('span');
                        c.style.cssText = 'font-size:11px;padding:1px 8px;border-radius:4px;border:1px solid ' + color + '66;color:' + color + ';background:' + color + '1a;';
                        c.textContent = String(e.label ?? '').slice(0, 80) + ' · ' + (Number(e.score) || 0) + '%';
                        line.appendChild(c);
                    });
                    box.appendChild(line);
                };
                tier('Confirmed (80%+)', d.confirmed, '#4ade80');
                tier('Probable (50–79%)', d.probable, '#facc15');
                tier('Sites and domains', d.sites, '#7dd3fc');
                const notes = [];
                if (Number(d.unconfirmedCount) > 0) notes.push(Number(d.unconfirmedCount) + ' more found by name alone (unconfirmed)');
                if (Number(d.breachCount) > 0) {
                    let leak = Number(d.breachCount) + ' breach' + (Number(d.breachCount) === 1 ? '' : 'es');
                    if (d.latestBreach) leak += ', latest ' + String(d.latestBreach);
                    if (Array.isArray(d.sensitiveData) && d.sensitiveData.length) leak += '; leaked: ' + d.sensitiveData.slice(0, 6).map(String).join(', ');
                    notes.push(leak);
                }
                notes.forEach(text => {
                    const n = document.createElement('div');
                    n.style.cssText = 'margin-top:6px;font-size:12px;color:#94a3b8;';
                    n.textContent = text;
                    box.appendChild(n);
                });
                panel.appendChild(box);
            }

            const grid = document.createElement('div');
            grid.style.cssText = 'display:grid;grid-template-columns:1fr;gap:6px 24px;font-size:14px;';
            if (window.matchMedia && window.matchMedia('(min-width:768px)').matches) grid.style.gridTemplateColumns = '1fr 1fr';

            function chip(text) {
                const c = document.createElement('span');
                c.style.cssText = 'font-size:11px;padding:1px 8px;border-radius:4px;background:#1f2937;border:1px solid #374151;color:#cbd5e1;';
                c.textContent = text; return c;
            }
            function dangerChip(text) {
                const c = document.createElement('span');
                c.style.cssText = 'font-size:11px;padding:1px 8px;border-radius:4px;background:#7f1d1d33;border:1px solid #ef444466;color:#fca5a5;';
                c.textContent = text; return c;
            }
            function row(label, node) {
                const r = document.createElement('div'); r.style.cssText = 'display:flex;gap:8px;align-items:flex-start;';
                const l = document.createElement('span'); l.style.cssText = 'color:#8492a6;flex-shrink:0;min-width:64px;'; l.textContent = label;
                r.appendChild(l); r.appendChild(node); grid.appendChild(r);
            }
            function chipRow(label, items) {
                const wrap = document.createElement('div'); wrap.style.cssText = 'display:flex;flex-wrap:wrap;gap:4px;';
                items.forEach(t => wrap.appendChild(chip(String(t).slice(0, 80))));
                row(label, wrap);
            }
            function textRow(label, text) {
                const n = document.createElement('span'); n.style.cssText = 'color:#e2e8f0;word-break:break-all;'; n.textContent = text;
                row(label, n);
            }

            if (p.likelyName) textRow('Name', p.likelyName);
            if ((p.locations || []).length) textRow('Location', p.locations.join(', '));
            if ((p.organizations || []).length) textRow('Org', p.organizations.join(', '));
            if ((p.emails || []).length) chipRow('Emails', p.emails);
            if ((p.phones || []).length) chipRow('Phones', p.phones);
            if ((p.handles || []).length) chipRow('Handles', p.handles.slice(0, 12).map(h => h.handle + ' (' + (h.platforms || []).length + ')'));
            if ((p.confirmedAccounts || []).length) {
                chipRow('Accounts', Array.from(new Set(p.confirmedAccounts.map(a => a.platform))).slice(0, 16));
            }
            if ((p.breaches || []).length) chipRow('Breaches', p.breaches.slice(0, 12));
            if ((p.exposedDataClasses || []).length) {
                const wrap = document.createElement('div'); wrap.style.cssText = 'display:flex;flex-wrap:wrap;gap:4px;';
                p.exposedDataClasses.slice(0, 16).forEach(dc => wrap.appendChild(dangerChip(dc)));
                row('Exposed data', wrap);
            }
            if ((p.exposedIPs || []).length) chipRow('IPs', p.exposedIPs.slice(0, 8));
            if ((p.exposedServices || []).length) {
                chipRow('Ports', p.exposedServices.slice(0, 8).map(s =>
                    s.ip + (s.ports && s.ports.length ? ' → ' + s.ports.slice(0, 12).join(',') : '')));
            }
            if ((p.vulnerabilities || []).length) {
                const wrap = document.createElement('div'); wrap.style.cssText = 'display:flex;flex-wrap:wrap;gap:4px;';
                p.vulnerabilities.slice(0, 16).forEach(v => wrap.appendChild(dangerChip(v)));
                if (p.vulnerabilities.length > 16) wrap.appendChild(chip('+' + (p.vulnerabilities.length - 16) + ' more'));
                row('CVEs', wrap);
            }

            panel.appendChild(grid);

            // How the identifiers connect, strongest first. A verified link is a
            // platform's own statement; an inferred one is only a shared name.
            const links = Array.isArray(p.links) ? p.links : [];
            if (links.length) {
                const kindStyle = {
                    verified: ['#4ade80', 'verified'], declared: ['#60a5fa', 'declared'],
                    observed: ['#facc15', 'observed'], inferred: ['#94a3b8', 'inferred'],
                };
                const sec = document.createElement('div');
                sec.className = 'js-identity-links';
                sec.style.cssText = 'margin-top:12px;padding-top:10px;border-top:1px solid #1f2937;';
                const heading = document.createElement('div');
                heading.style.cssText = 'color:#cbd5e1;font-size:13px;font-weight:700;margin-bottom:6px;';
                const strong = links.filter(l => l.kind === 'verified' || l.kind === 'declared').length;
                heading.textContent = `🔗 How these are connected · ${strong} confirmed, ${links.length - strong} unconfirmed`;
                sec.appendChild(heading);
                // How likely each account is to be the target's, from the
                // strongest chain of links reaching it.
                const attributions = (Array.isArray(p.attributions) ? p.attributions : [])
                    .filter(a => String(a.node ?? '').includes(': ') || String(a.node ?? '').includes('@'));
                if (attributions.length) {
                    const who = document.createElement('div');
                    who.className = 'js-attributions';
                    who.style.cssText = 'display:flex;flex-wrap:wrap;gap:4px;margin-bottom:8px;';
                    attributions.slice(0, 20).forEach(a => {
                        const score = Math.max(0, Math.min(100, Number(a.score) || 0));
                        const colour = score >= 80 ? '#4ade80' : score >= 50 ? '#facc15' : '#94a3b8';
                        const chip = document.createElement('span');
                        chip.style.cssText = 'font-size:11px;padding:1px 8px;border-radius:4px;border:1px solid ' + colour + '55;color:' + colour + ';';
                        chip.textContent = `${String(a.node)} ${score}%`;
                        chip.title = 'Strongest chain: ' + (Array.isArray(a.path) ? a.path.map(String).join(' → ') : '');
                        who.appendChild(chip);
                    });
                    sec.appendChild(who);
                }
                const list = document.createElement('div');
                list.style.cssText = 'display:grid;gap:4px;';
                const shown = 15;
                links.slice(0, shown).forEach(link => {
                    const [colour, label] = kindStyle[link.kind] || kindStyle.inferred;
                    const item = document.createElement('div');
                    item.style.cssText = 'font-size:12px;line-height:1.4;overflow-wrap:anywhere;';
                    const path = document.createElement('span');
                    path.style.cssText = 'color:#e2e8f0;';
                    path.textContent = `${String(link.from ?? '')} → ${String(link.to ?? '')} `;
                    const badge = document.createElement('span');
                    badge.style.cssText = 'font-size:10px;padding:0 6px;border-radius:4px;border:1px solid ' + colour + '66;color:' + colour + ';';
                    badge.textContent = label;
                    const why = document.createElement('div');
                    why.style.cssText = 'color:#8492a6;font-size:11px;';
                    why.textContent = `${String(link.reason ?? '')} · ${String(link.source ?? '')}`;
                    item.appendChild(path); item.appendChild(badge); item.appendChild(why);
                    list.appendChild(item);
                });
                sec.appendChild(list);
                if (links.length > shown) {
                    const more = document.createElement('div');
                    more.style.cssText = 'color:#8492a6;font-size:11px;margin-top:4px;';
                    more.textContent = `+${links.length - shown} more connection(s) in the exported report.`;
                    sec.appendChild(more);
                }
                panel.appendChild(sec);
            }

            // Evidence-aware chronology. Values are always inserted through
            // textContent: provider-controlled labels/sources never become HTML.
            const timelineEvents = Array.isArray(p.timeline) ? p.timeline.slice(-100) : [];
            if (timelineEvents.length) {
                const sec = document.createElement('div');
                sec.style.cssText = 'margin-top:12px;padding-top:10px;border-top:1px solid #1f2937;';
                const timelineHead = document.createElement('div');
                timelineHead.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px;';
                const headingWrap = document.createElement('div');
                const lbl = document.createElement('div');
                lbl.style.cssText = 'color:#cbd5e1;font-size:13px;font-weight:700;';
                lbl.textContent = '🕓 Timeline intelligence';
                headingWrap.appendChild(lbl);
                const summary = p.timelineSummary || {};
                const summaryText = document.createElement('div');
                summaryText.style.cssText = 'color:#8492a6;font-size:11px;margin-top:2px;';
                const total = Number.isFinite(Number(summary.totalEventCount))
                    ? Number(summary.totalEventCount) : timelineEvents.length;
                const conflicts = Math.max(0, Number(summary.conflictGroups) || 0);
                const recurrence = Math.max(0, Number(summary.breachRecurrenceCount) || 0);
                summaryText.textContent = total + ' events · ' + recurrence + ' recurring breach' +
                    (recurrence === 1 ? '' : 'es') + (conflicts ? ' · ' + conflicts + ' date conflict' + (conflicts === 1 ? '' : 's') : '');
                headingWrap.appendChild(summaryText);
                timelineHead.appendChild(headingWrap);

                const filter = document.createElement('select');
                filter.setAttribute('aria-label', 'Filter timeline by category');
                filter.style.cssText = 'min-height:32px;max-width:100%;background:#0f172a;border:1px solid #374151;border-radius:6px;color:#cbd5e1;font-size:11px;padding:4px 28px 4px 8px;';
                const categories = ['all', ...new Set(timelineEvents.map(ev => String(ev.category || '')).filter(Boolean))];
                categories.forEach(category => {
                    const option = document.createElement('option');
                    option.value = category;
                    option.textContent = category === 'all' ? 'All evidence' : category.charAt(0).toUpperCase() + category.slice(1);
                    filter.appendChild(option);
                });
                timelineHead.appendChild(filter);
                sec.appendChild(timelineHead);

                // Years at a glance: one column per year from the first event to
                // the last (empty years stay visible, so gaps read as gaps), its
                // height the number of events; a breach year carries a marker.
                // A column filters the list to its year.
                const years = document.createElement('div');
                years.className = 'js-timeline-years';
                years.setAttribute('role', 'group');
                years.setAttribute('aria-label', 'Events per year; choose a year to filter the list');
                years.style.cssText = 'display:flex;align-items:flex-end;gap:2px;margin:0 0 10px;overflow-x:auto;padding-bottom:2px;';
                sec.appendChild(years);
                let yearFilter = null;
                const yearOf = ev => {
                    const year = Number(String(ev.date || '').slice(0, 4));
                    return Number.isInteger(year) && year > 1980 && year < 2200 ? year : null;
                };

                const list = document.createElement('div');
                list.style.cssText = 'display:flex;flex-direction:column;gap:6px;';
                sec.appendChild(list);
                const footer = document.createElement('div');
                footer.style.cssText = 'display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-top:8px;';
                const shown = document.createElement('span');
                shown.style.cssText = 'color:#8492a6;font-size:11px;';
                const toggle = document.createElement('button');
                toggle.type = 'button';
                toggle.style.cssText = 'min-height:32px;padding:4px 10px;border-radius:6px;border:1px solid #374151;background:#1f2937;color:#cbd5e1;font-size:11px;';
                let expanded = false;

                const categoryStyles = {
                    account: ['👤', '#a5b4fc'], breach: ['⚠', '#fca5a5'],
                    domain: ['🌐', '#67e8f9'], certificate: ['🔐', '#c4b5fd'],
                    archive: ['🗄', '#fcd34d']
                };
                function renderYears(inCategory) {
                    years.replaceChildren();
                    const counts = new Map();
                    const breaches = new Map();
                    inCategory.forEach(ev => {
                        const year = yearOf(ev);
                        if (year === null) return;
                        counts.set(year, (counts.get(year) || 0) + 1);
                        if (ev.category === 'breach') breaches.set(year, (breaches.get(year) || 0) + 1);
                    });
                    const known = [...counts.keys()];
                    years.classList.toggle('hidden', known.length < 2);
                    if (known.length < 2) return;
                    const last = Math.max(...known);
                    const first = Math.max(Math.min(...known), last - 59);
                    const peak = Math.max(...counts.values());
                    for (let year = first; year <= last; year++) {
                        const count = counts.get(year) || 0;
                        const breachCount = breaches.get(year) || 0;
                        const column = document.createElement('button');
                        column.type = 'button';
                        column.className = 'js-timeline-year';
                        column.dataset.year = String(year);
                        const selected = yearFilter === year;
                        const description = year + ': ' + count + ' event' + (count === 1 ? '' : 's') +
                            (breachCount ? ', ' + breachCount + ' breach' + (breachCount === 1 ? '' : 'es') : '');
                        column.title = description;
                        column.setAttribute('aria-label', description);
                        column.setAttribute('aria-pressed', selected ? 'true' : 'false');
                        column.disabled = count === 0;
                        column.style.cssText = 'flex:1 0 14px;max-width:32px;min-height:44px;display:flex;flex-direction:column;' +
                            'align-items:center;justify-content:flex-end;gap:2px;padding:0;background:none;border:0;' +
                            'cursor:' + (count ? 'pointer' : 'default') + ';opacity:' + (yearFilter === null || selected ? '1' : '0.45') + ';';
                        const bar = document.createElement('span');
                        bar.setAttribute('aria-hidden', 'true');
                        const height = count ? Math.max(4, Math.round(36 * count / peak)) : 1;
                        bar.style.cssText = 'display:block;width:100%;height:' + height + 'px;border-radius:4px 4px 0 0;background:' +
                            (count ? (selected ? '#a5b4fc' : '#6366f1') : '#334155') + ';';
                        column.appendChild(bar);
                        const mark = document.createElement('span');
                        mark.setAttribute('aria-hidden', 'true');
                        mark.style.cssText = 'font-size:9px;line-height:10px;height:10px;color:#fca5a5;';
                        mark.textContent = breachCount ? '⚠' : '';
                        column.appendChild(mark);
                        column.addEventListener('click', () => {
                            yearFilter = yearFilter === year ? null : year;
                            expanded = false;
                            renderTimelineRows();
                        });
                        years.appendChild(column);
                    }
                    const axis = document.createElement('div');
                    axis.setAttribute('aria-hidden', 'true');
                    axis.style.cssText = 'flex:0 0 auto;align-self:flex-end;color:#8492a6;font-size:10px;padding:0 0 12px 6px;white-space:nowrap;font-variant-numeric:tabular-nums;';
                    axis.textContent = first + '–' + last + (breaches.size ? ' · ⚠ breach' : '');
                    years.appendChild(axis);
                }
                function renderTimelineRows() {
                    list.replaceChildren();
                    const category = filter.value;
                    const inCategory = timelineEvents.filter(ev => category === 'all' || ev.category === category);
                    if (yearFilter !== null && !inCategory.some(ev => yearOf(ev) === yearFilter)) yearFilter = null;
                    renderYears(inCategory);
                    const filtered = inCategory.filter(ev => yearFilter === null || yearOf(ev) === yearFilter);
                    const visible = expanded ? filtered : filtered.slice(-12);
                    visible.forEach(ev => {
                        const style = categoryStyles[ev.category] || ['•', '#cbd5e1'];
                    const line = document.createElement('div');
                        line.style.cssText = 'display:grid;grid-template-columns:minmax(72px,90px) minmax(0,1fr);gap:8px;align-items:start;padding:7px 8px;border:1px solid #1f2937;border-radius:8px;background:#0f172a80;font-size:12px;';
                    const d = document.createElement('span');
                        d.style.cssText = 'color:#94a3b8;font-variant-numeric:tabular-nums;word-break:break-word;';
                        d.textContent = String(ev.date || '').slice(0, 10);
                        const body = document.createElement('div');
                        body.style.cssText = 'min-width:0;';
                        const titleLine = document.createElement('div');
                        titleLine.style.cssText = 'display:flex;align-items:flex-start;gap:5px;flex-wrap:wrap;color:' + style[1] + ';word-break:break-word;';
                        const titleText = document.createElement('span');
                        titleText.style.cssText = 'min-width:0;';
                        titleText.textContent = style[0] + ' ' + String(ev.label || '').slice(0, 160);
                        titleLine.appendChild(titleText);
                        const confidence = Math.max(0, Math.min(100, Math.round((Number(ev.confidence) || 0) * 100)));
                        const confidenceBadge = document.createElement('span');
                        confidenceBadge.style.cssText = 'flex-shrink:0;border:1px solid #475569;border-radius:999px;padding:0 5px;color:#94a3b8;font-size:10px;';
                        confidenceBadge.textContent = confidence + '%';
                        titleLine.appendChild(confidenceBadge);
                        if (ev.conflicting) {
                            const conflictBadge = document.createElement('span');
                            conflictBadge.style.cssText = 'flex-shrink:0;border:1px solid #f59e0b66;border-radius:999px;padding:0 5px;color:#fcd34d;font-size:10px;';
                            conflictBadge.textContent = 'conflict';
                            titleLine.appendChild(conflictBadge);
                        }
                        body.appendChild(titleLine);
                        const sources = Array.isArray(ev.sources) ? ev.sources.slice(0, 4).map(source => String(source).slice(0, 80)) : [];
                        if (sources.length) {
                            const provenance = document.createElement('div');
                            provenance.style.cssText = 'color:#8492a6;font-size:10px;margin-top:2px;word-break:break-word;';
                            provenance.textContent = 'Sources: ' + sources.join(', ') +
                                (Number(ev.evidenceCount) > 1 ? ' · ' + Number(ev.evidenceCount) + ' observations' : '');
                            body.appendChild(provenance);
                        }
                        if (ev.conflicting && Array.isArray(ev.conflictDates)) {
                            const conflictDetail = document.createElement('div');
                            conflictDetail.style.cssText = 'color:#d97706;font-size:10px;margin-top:2px;word-break:break-word;';
                            conflictDetail.textContent = 'Reported dates: ' + ev.conflictDates.slice(0, 8).map(String).join(', ');
                            body.appendChild(conflictDetail);
                        }
                        line.appendChild(d); line.appendChild(body); list.appendChild(line);
                    });
                    shown.textContent = 'Showing ' + visible.length + ' of ' + filtered.length +
                        (yearFilter !== null ? ' from ' + yearFilter : '') +
                        (timelineEvents.length < total ? ' recent events (' + total + ' total)' : '');
                    toggle.classList.toggle('hidden', filtered.length <= 12);
                    toggle.textContent = expanded ? 'Show recent 12' : 'Show all loaded';
                }
                filter.addEventListener('change', () => { expanded = false; renderTimelineRows(); });
                toggle.addEventListener('click', () => { expanded = !expanded; renderTimelineRows(); });
                footer.appendChild(shown);
                footer.appendChild(toggle);
                sec.appendChild(footer);
                renderTimelineRows();
                panel.appendChild(sec);
            }

            panel.classList.remove('hidden');
        }

        // `remember: false` keeps a scan the viewer does not own (a shared
        // report) out of their local history.
        function displayResults(data, { remember = true } = {}) {
            setScanningState(false);
            lastScanData = data;
            renderUnavailableSources(data.unavailableSources);
            renderSkippedChecks(data);
            resultsPanel.classList.remove('hidden');
            scanIdDisplay.textContent = data.scanID;

            // Scan age indicator
            const ageEl = document.getElementById('scan-age-display');
            if (data.completedAt) {
                ageEl.textContent = 'Scanned ' + formatRelativeDate(new Date(data.completedAt * 1000));
                ageEl.classList.remove('hidden');
            } else {
                ageEl.classList.add('hidden');
            }

            reRenderGrid();
            renderPostureScorecards(data);
            loadIdentity(data.scanID);
            loadExposureDiff(data.scanID);
            loadRiskHistory(data.scanID);
            if (remember) saveToHistory(data.scanID, data.input, data.results ? data.results.length : 0);
            // Refresh graph / surface if the user has that tab open.
            if (activeResultsTab === 'graph') renderD3Graph(data);
            if (activeResultsTab === 'surface') renderAttackSurface(data);
        }

        // Per-session SSE streaming. The server assigns a durable per-scan event
        // ID; native EventSource reconnects with Last-Event-ID and the Set below
        // makes rendering idempotent if a proxy replays the final frame.
        function startStreaming(scanID) {
            if (activeEventSource) activeEventSource.close();
            const token = Symbol();
            activeScanToken = token;

            // Show results panel early so cards appear live.
            resultsPanel.classList.remove('hidden');
            scanIdDisplay.textContent = scanID;
            emptyState.classList.add('hidden');
            resultsGrid.classList.remove('hidden');
            const idPanel = document.getElementById('identity-panel');
            if (idPanel) idPanel.classList.add('hidden'); // hide stale profile until the new scan settles

            // Show and reset the progress bar
            document.getElementById('scan-progress').classList.remove('hidden');
            document.getElementById('progress-bar-fill').style.width = '0%';
            document.getElementById('progress-count-label').textContent = '0 / 18';
            document.getElementById('progress-plugin-label').textContent = 'Starting scan…';

            if (typeof EventSource === 'undefined') {
                startPolling(scanID);
                return;
            }

            let receivedResults = 0;
            const seenEventIDs = new Set();
            let reconnectFallbackTimer = null;
            const evSource = new EventSource('/api/stream/' + encodeURIComponent(scanID));
            activeEventSource = evSource;

            evSource.onopen = () => {
                if (token !== activeScanToken) { evSource.close(); return; }
                if (reconnectFallbackTimer) {
                    clearTimeout(reconnectFallbackTimer);
                    reconnectFallbackTimer = null;
                }
            };

            evSource.addEventListener('result', (e) => {
                if (token !== activeScanToken) { evSource.close(); return; }
                if (e.lastEventId && seenEventIDs.has(e.lastEventId)) return;
                try {
                    const result = JSON.parse(e.data);
                    if (e.lastEventId) seenEventIDs.add(e.lastEventId);
                    // Apply live confidence + type filter during streaming.
                    const passConf = !confidenceFilterActive || result.confidenceScore >= 0.7;
                    const passType = !activeTypeFilter || result.type === activeTypeFilter;
                    if (passConf && passType) {
                        resultsGrid.appendChild(createResultCard(result));
                    }
                    receivedResults++;
                } catch (_) {}
            });

            evSource.addEventListener('progress', (e) => {
                if (token !== activeScanToken) { evSource.close(); return; }
                try {
                    const p = JSON.parse(e.data);
                    const pct = p.total > 0 ? Math.round((p.done / p.total) * 100) : 0;
                    document.getElementById('progress-bar-fill').style.width = pct + '%';
                    document.getElementById('progress-count-label').textContent = p.done + ' / ' + p.total;
                    if (p.lastPlugin) {
                        document.getElementById('progress-plugin-label').textContent = '✓ ' + p.lastPlugin;
                    }
                } catch (_) {}
            });

            // A named server error is terminal for this stream. Transport
            // failures use EventSource's reserved `error` event below.
            evSource.addEventListener('stream-error', (e) => {
                evSource.close();
                if (activeEventSource === evSource) activeEventSource = null;
                if (reconnectFallbackTimer) {
                    clearTimeout(reconnectFallbackTimer);
                    reconnectFallbackTimer = null;
                }
                if (token !== activeScanToken) return;
                setScanningState(false);
                logStatus('Live results are temporarily unavailable. Refresh and retry.', 'text-red-500');
            });

            evSource.addEventListener('done', (e) => {
                evSource.close();
                if (activeEventSource === evSource) activeEventSource = null;
                if (reconnectFallbackTimer) clearTimeout(reconnectFallbackTimer);
                if (token !== activeScanToken) return;
                try {
                    const info = JSON.parse(e.data);
                    setScanningState(false);
                    document.getElementById('scan-progress').classList.add('hidden');
                    if (info.status === 'failed') {
                        logStatus('Scan finished with errors. Partial results shown.', 'text-red-500');
                    } else if (info.status === 'timeout') {
                        logStatus('Scan timed out. Partial results shown.', 'text-yellow-500');
                    } else {
                        const riskLabel = info.riskLevel ? ` · Risk: ${info.riskLevel} (${info.riskScore}/100)` : '';
                        logStatus('Scan completed: ' + info.count + ' result(s)' + riskLabel + '.');
                    }
                    // Show risk badge above results grid
                    if (info.riskLevel) {
                        const riskColors = { Low: 'text-green-400', Medium: 'text-yellow-400', High: 'text-orange-400', Critical: 'text-red-500' };
                        const cls = riskColors[info.riskLevel] || 'text-slate-400';
                        let badge = document.getElementById('risk-score-badge');
                        if (!badge) {
                            badge = document.createElement('div');
                            badge.id = 'risk-score-badge';
                            badge.className = 'text-xs font-semibold uppercase tracking-wide mb-2';
                            resultsGrid.parentNode.insertBefore(badge, resultsGrid);
                        }
                        badge.className = `text-xs font-semibold uppercase tracking-wide mb-2 ${cls}`;
                        badge.textContent = `⚠ Exposure Risk: ${info.riskLevel} — ${info.riskScore}/100`;
                        badge.classList.remove('hidden');
                    }
                    if (receivedResults === 0) {
                        emptyState.classList.remove('hidden');
                        resultsGrid.classList.add('hidden');
                    }
                    renderUnavailableSources(info.unavailableSources);
                    // Fetch full scan data for export/share/history and post-scan enrichments.
                    fetch('/api/results/' + encodeURIComponent(scanID))
                        .then(r => r.json())
                        .then(d => {
                            lastScanData = d;
                            renderSkippedChecks(d);
                            const ageEl = document.getElementById('scan-age-display');
                            if (ageEl && d.completedAt) {
                                ageEl.textContent = 'Scanned ' + formatRelativeDate(new Date(d.completedAt * 1000));
                                ageEl.classList.remove('hidden');
                            }
                            reRenderGrid();
                            renderPostureScorecards(d);
                            if (activeResultsTab === 'graph') renderD3Graph(d);
                            if (activeResultsTab === 'surface') renderAttackSurface(d);
                            saveToHistory(d.scanID, d.input, d.results ? d.results.length : 0);
                        })
                        .catch(() => {});
                    // Synthesized identity profile & exposure diff.
                    loadIdentity(scanID);
                    loadExposureDiff(scanID);
                    loadRiskHistory(scanID);
                } catch (_) {}
            });

            evSource.onerror = () => {
                if (token !== activeScanToken) { evSource.close(); return; }
                if (reconnectFallbackTimer) return;
                logStatus('Stream interrupted — reconnecting from the last result…', 'text-yellow-500');
                // EventSource retries automatically (the server advertises 2s).
                // Fall back only if it could not reopen within a bounded window.
                reconnectFallbackTimer = setTimeout(() => {
                    reconnectFallbackTimer = null;
                    if (token !== activeScanToken) { evSource.close(); return; }
                    if (evSource.readyState === EventSource.OPEN) return;
                    evSource.close();
                    if (activeEventSource === evSource) activeEventSource = null;
                    logStatus('Streaming unavailable — switching to polling.');
                    startPolling(scanID);
                }, 7000);
            };
        }

        // Per-session polling: each call returns a unique token; callbacks discard themselves
        // if the token no longer matches (i.e. a newer scan has taken over the UI).
        function startPolling(scanID) {
            if (activeEventSource) {
                activeEventSource.close();
                activeEventSource = null;
            }
            const token = Symbol();
            activeScanToken = token;
            let count = 0;

            async function doPoll() {
                if (token !== activeScanToken) return;
                count++;
                logStatus(`Polling... (attempt ${count}/${MAX_POLLS})`);
                try {
                    const response = await fetch(`/api/results/${encodeURIComponent(scanID)}`);
                    if (!response.ok) throw new Error(`HTTP ${response.status}`);
                    const data = await response.json();
                    if (token !== activeScanToken) return;
                    logStatus(`Status: ${data.status} | ${data.results.length} result(s) found.`);
                    if (data.status === 'completed' || data.status === 'failed') {
                        displayResults(data);
                        if (data.status === 'failed') {
                            logStatus('Scan finished with errors. Partial results may be shown.', 'text-red-500');
                        } else {
                            logStatus('Scan completed successfully.');
                        }
                    } else if (count < MAX_POLLS) {
                        setTimeout(doPoll, POLL_INTERVAL_MS);
                    } else {
                        setScanningState(false);
                        logStatus('Scan taking longer than expected. Refresh to check.', 'text-yellow-500');
                    }
                } catch (error) {
                    if (token !== activeScanToken) return;
                    logStatus('Poll error: ' + error.message, 'text-red-500');
                    if (count < MAX_POLLS) {
                        setTimeout(doPoll, POLL_INTERVAL_MS);
                    } else {
                        setScanningState(false);
                        logStatus('Scan timed out.', 'text-red-500');
                    }
                }
            }
            setTimeout(doPoll, POLL_INTERVAL_MS);
        }

        // Load an existing scan by ID — only GETs results, never POSTs a new scan.
        async function loadScanByID(scanID) {
            activeScanToken = Symbol();
            resetResultsView();
            setScanningState(true);
            logStatus('Loading scan ' + scanID + '...');
            try {
                const response = await fetch('/api/results/' + encodeURIComponent(scanID));
                if (!response.ok) throw new Error('HTTP ' + response.status);
                const data = await response.json();
                if (data.input) input.value = data.input;
                if (data.status === 'completed' || data.status === 'failed') {
                    displayResults(data);
                } else {
                    logStatus('Scan still running — streaming live updates...');
                    startStreaming(scanID);
                }
            } catch (err) {
                setScanningState(false);
                logStatus('Failed to load scan: ' + err.message, 'text-red-500');
            }
        }

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const target = input.value.trim();
            if (!target) return;
            activeScanToken = Symbol();
            resetResultsView();
            setScanningState(true);
            logStatus('Initiating scan against target: ' + target);
            try {
                const selectedPlugins = getSelectedPlugins();
                const scanBody = { input: target };
                if (selectedPlugins) scanBody.plugins = selectedPlugins;
                const response = await fetch('/api/scan', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(scanBody)
                });
                if (!response.ok) {
                    const errText = await response.text().catch(() => response.status);
                    throw new Error(String(errText));
                }
                const data = await response.json();
                logStatus('Scan queued with ID: ' + data.scanID);
                // Optionally schedule repeat scans.
                const scheduleCheck = document.getElementById('schedule-check');
                if (scheduleCheck && scheduleCheck.checked && currentUser) {
                    const interval = document.getElementById('schedule-interval').value;
                    try {
                        const scheduled = await fetch('/api/scheduled-scans', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            credentials: 'include',
                            body: JSON.stringify({ input: target, interval })
                        });
                        if (scheduled.ok) {
                            logStatus('Scheduled ' + interval + ' scan created.');
                        } else {
                            const failure = await scheduled.json().catch(() => ({}));
                            logStatus('Not scheduled: ' + String(failure.reason || 'HTTP ' + scheduled.status), 'text-yellow-400');
                        }
                    } catch (_) {
                        logStatus('Not scheduled: network error.', 'text-yellow-400');
                    }
                }
                startStreaming(data.scanID);
                renderSkippedChecks(data);
            } catch (error) {
                logStatus('Error initiating scan: ' + error.message, 'text-red-500');
                setScanningState(false);
            }
        });

        // ─── SCAN HISTORY ─────────────────────────────────────────────────────────
        const HISTORY_KEY = 'dft_history';
        const MAX_HISTORY = 20;

        function saveToHistory(scanID, target, resultCount) {
            try {
                let history = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
                if (!Array.isArray(history)) history = [];
                history = history.filter(h => h && h.scanID !== scanID);
                history.unshift({ scanID, target: String(target || ''), resultCount: Number(resultCount) || 0, ts: Date.now() });
                if (history.length > MAX_HISTORY) history.length = MAX_HISTORY;
                localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
            } catch (_) {}
            renderHistory();
        }

        function renderHistory() {
            let history = [];
            try {
                history = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
                if (!Array.isArray(history)) history = [];
            } catch (_) { history = []; }
            const panel = document.getElementById('history-panel');
            const list = document.getElementById('history-list');
            if (!history.length) { panel.classList.add('hidden'); return; }
            panel.classList.remove('hidden');
            list.innerHTML = '';
            history.forEach(h => {
                if (!h || typeof h.scanID !== 'string') return;
                const btn = document.createElement('button');
                btn.className = 'flex items-center justify-between w-full text-left px-3 py-2 rounded-lg hover:bg-dark-700 transition-colors';
                const left = document.createElement('span');
                left.className = 'flex items-center gap-2 min-w-0';
                const dot = document.createElement('span');
                dot.className = 'w-1.5 h-1.5 rounded-full bg-brand-500 flex-shrink-0';
                const targetEl = document.createElement('span');
                targetEl.className = 'text-white text-sm truncate max-w-[160px] sm:max-w-xs';
                targetEl.textContent = String(h.target || '');
                left.appendChild(dot);
                left.appendChild(targetEl);
                const right = document.createElement('span');
                right.className = 'flex items-center gap-3 flex-shrink-0 ml-2';
                const badge = document.createElement('span');
                badge.className = 'text-xs text-brand-500';
                badge.textContent = (h.resultCount || 0) + ' hit' + (h.resultCount !== 1 ? 's' : '');
                const time = document.createElement('span');
                time.className = 'text-xs text-slate-500';
                time.textContent = new Date(h.ts || 0).toLocaleDateString();
                right.appendChild(badge);
                right.appendChild(time);
                btn.appendChild(left);
                btn.appendChild(right);
                btn.addEventListener('click', () => loadScanByID(String(h.scanID)));
                list.appendChild(btn);
            });
        }

        document.getElementById('clear-history-btn').addEventListener('click', () => {
            try { localStorage.removeItem(HISTORY_KEY); } catch (_) {}
            renderHistory();
        });

        // ─── CONFIDENCE FILTER ────────────────────────────────────────────────────
        const confidenceFilterBtn = document.getElementById('confidence-filter-btn');
        const confFilterLabel = document.getElementById('conf-filter-label');
        confidenceFilterBtn.addEventListener('click', () => {
            confidenceFilterActive = !confidenceFilterActive;
            confidenceFilterBtn.setAttribute('aria-pressed', String(confidenceFilterActive));
            if (confidenceFilterActive) {
                confidenceFilterBtn.classList.add('border-green-500/50', 'text-green-400');
                confidenceFilterBtn.classList.remove('text-slate-400');
                confFilterLabel.textContent = 'ALL RESULTS';
            } else {
                confidenceFilterBtn.classList.remove('border-green-500/50', 'text-green-400');
                confidenceFilterBtn.classList.add('text-slate-400');
                confFilterLabel.textContent = 'HIGH CONF';
            }
            reRenderGrid();
        });

        // ─── FORCE RESCAN ─────────────────────────────────────────────────────────
        document.getElementById('force-rescan-btn').addEventListener('click', async () => {
            const target = input.value.trim();
            if (!target) return;
            activeScanToken = Symbol();
            resetResultsView();
            setScanningState(true);
            logStatus('Force rescanning: ' + target);
            try {
                const selectedPlugins = getSelectedPlugins();
                const rescanBody = { input: target, force: true };
                if (selectedPlugins) rescanBody.plugins = selectedPlugins;
                const response = await fetch('/api/scan', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(rescanBody)
                });
                if (!response.ok) {
                    const errText = await response.text().catch(() => String(response.status));
                    throw new Error(errText);
                }
                const data = await response.json();
                logStatus('New scan queued: ' + data.scanID);
                startStreaming(data.scanID);
                renderSkippedChecks(data);
            } catch (error) {
                logStatus('Error: ' + error.message, 'text-red-500');
                setScanningState(false);
            }
        });

        // ─── EXPORT JSON ──────────────────────────────────────────────────────────
        document.getElementById('export-json-btn').addEventListener('click', () => {
            if (!lastScanData) return;
            const blob = new Blob([JSON.stringify(lastScanData, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'footprint-' + lastScanData.scanID + '.json';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        });

        // ─── EXPORT GRAPHML ───────────────────────────────────────────────────────
        // Server-rendered relationship graph of the synthesized identity; the
        // attachment response downloads without navigating away.
        document.getElementById('export-graph-btn').addEventListener('click', () => {
            if (!lastScanData) return;
            const a = document.createElement('a');
            a.href = '/api/export/' + encodeURIComponent(lastScanData.scanID) + '/graph';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
        });

        // ─── EXPORT STIX 2.1 ──────────────────────────────────────────────────────
        document.getElementById('export-stix-btn')?.addEventListener('click', () => {
            if (!lastScanData) return;
            const a = document.createElement('a');
            a.href = '/api/export/' + encodeURIComponent(lastScanData.scanID) + '/stix';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
        });

        // ─── EXPORT SARIF 2.1 ─────────────────────────────────────────────────────
        document.getElementById('export-sarif-btn')?.addEventListener('click', () => {
            if (!lastScanData) return;
            const a = document.createElement('a');
            a.href = '/api/export/' + encodeURIComponent(lastScanData.scanID) + '/sarif';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
        });

        // ─── EXPORT REPORT (print-ready HTML; Ctrl+P → PDF) ───────────────────────
        // Opens the server-rendered report in a new tab. The raw Markdown is still
        // available at /api/export/:id/report for scripting.
        document.getElementById('export-report-btn').addEventListener('click', () => {
            if (!lastScanData) return;
            window.open('/api/export/' + encodeURIComponent(lastScanData.scanID) + '/report.html', '_blank', 'noopener');
        });

        // ─── EXPORT PDF ───────────────────────────────────────────────────────────
        document.getElementById('export-pdf-btn').addEventListener('click', () => window.print());

        // ─── SHARE LINK ───────────────────────────────────────────────────────────
        const shareModal = document.getElementById('share-modal');
        const shareButton = document.getElementById('share-btn');
        const shareList = document.getElementById('share-list');
        const SHARE_DEFAULT_EXPIRY = '604800';

        function closeShareModal() {
            shareModal.classList.add('hidden');
            document.body.classList.remove('overflow-hidden');
            shareButton.focus();
        }

        function formatShareDate(epochSeconds) {
            const value = Number(epochSeconds);
            if (!Number.isFinite(value)) return 'Unknown';
            return new Intl.DateTimeFormat(undefined, {
                dateStyle: 'medium', timeStyle: 'short'
            }).format(new Date(value * 1000));
        }

        function renderShareLinks(shares) {
            shareList.replaceChildren();
            if (!Array.isArray(shares) || shares.length === 0) {
                const empty = document.createElement('p');
                empty.className = 'text-[10px] text-slate-500 py-1';
                empty.textContent = 'No share links for this scan.';
                shareList.appendChild(empty);
                return;
            }

            for (const share of shares) {
                const row = document.createElement('div');
                row.className = 'flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-dark-900 border border-dark-700 rounded-lg px-3 py-2';

                const details = document.createElement('div');
                details.className = 'min-w-0';
                const expiry = Number(share.expiresAt);
                const hasExpiry = share.expiresAt !== null && share.expiresAt !== undefined && Number.isFinite(expiry);
                const expired = hasExpiry && expiry * 1000 <= Date.now();
                const headline = document.createElement('p');
                headline.className = expired ? 'text-[10px] text-red-400' : hasExpiry ? 'text-[10px] text-slate-300' : 'text-[10px] text-amber-400';
                headline.textContent = expired
                    ? `Expired ${formatShareDate(expiry)}`
                    : hasExpiry ? `Expires ${formatShareDate(expiry)}` : 'No expiry (legacy link)';

                const metadata = document.createElement('p');
                metadata.className = 'text-[9px] text-slate-500 mt-0.5';
                const views = Number.isFinite(Number(share.viewCount)) ? Number(share.viewCount) : 0;
                const maxV = share.maxViews != null && Number.isFinite(Number(share.maxViews)) ? Number(share.maxViews) : null;
                const viewsText = maxV !== null
                    ? `${views}/${maxV} view${maxV === 1 ? ' (burn)' : 's'}`
                    : `${views} view${views === 1 ? '' : 's'}`;
                const created = share.createdAt !== null && share.createdAt !== undefined && Number.isFinite(Number(share.createdAt))
                    ? `Created ${formatShareDate(share.createdAt)} · ` : '';
                metadata.textContent = `${created}${viewsText}${share.hasPassword ? ' · Password protected' : ''}`;
                details.append(headline, metadata);
                row.appendChild(details);

                const shareID = typeof share.id === 'string' ? share.id : '';
                if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(shareID)) {
                    const revoke = document.createElement('button');
                    revoke.type = 'button';
                    revoke.className = 'w-full sm:w-auto flex-shrink-0 text-[10px] px-3 py-1.5 rounded bg-red-900/40 text-red-300 hover:bg-red-800/60 transition-colors';
                    revoke.textContent = 'Revoke';
                    revoke.addEventListener('click', () => revokeShareLink(shareID, revoke));
                    row.appendChild(revoke);
                } else {
                    const legacy = document.createElement('span');
                    legacy.className = 'text-[9px] text-amber-500';
                    legacy.textContent = 'Revocation unavailable until backend update';
                    row.appendChild(legacy);
                }
                shareList.appendChild(row);
            }
        }

        async function loadShareLinks() {
            if (!lastScanData) return;
            shareList.textContent = 'Loading links…';
            try {
                const response = await fetch('/api/scans/' + encodeURIComponent(lastScanData.scanID) + '/shares', {
                    credentials: 'include'
                });
                if (!response.ok) throw new Error('HTTP ' + response.status);
                renderShareLinks(await response.json());
            } catch (error) {
                shareList.textContent = 'Could not load share links: ' + String(error && error.message || error);
            }
        }

        async function revokeShareLink(shareID, button) {
            if (!confirm('Revoke this share link immediately?')) return;
            button.disabled = true;
            button.textContent = 'Revoking…';
            try {
                const response = await fetch('/api/shares/' + encodeURIComponent(shareID), {
                    method: 'DELETE', credentials: 'include'
                });
                if (!response.ok) throw new Error('HTTP ' + response.status);
                showToast('Share link revoked.');
                await loadShareLinks();
            } catch (error) {
                showToast('Could not revoke share: ' + String(error && error.message || error), 'error');
                button.disabled = false;
                button.textContent = 'Revoke';
            }
        }

        shareButton.addEventListener('click', () => {
            if (!lastScanData) return;
            document.getElementById('share-result').classList.add('hidden');
            document.getElementById('share-url-output').value = '';
            document.getElementById('share-expiry-output').textContent = '';
            document.getElementById('share-password-input').value = '';
            document.getElementById('share-expires-select').value = SHARE_DEFAULT_EXPIRY;
            const mvSel = document.getElementById('share-max-views-select');
            if (mvSel) mvSel.value = '';
            shareModal.classList.remove('hidden');
            document.body.classList.add('overflow-hidden');
            loadShareLinks();
            requestAnimationFrame(() => document.getElementById('share-expires-select').focus());
        });
        document.getElementById('share-modal-close').addEventListener('click', () => {
            closeShareModal();
        });
        shareModal.addEventListener('click', (event) => {
            if (event.target === shareModal) closeShareModal();
        });
        shareModal.addEventListener('keydown', (event) => {
            if (event.key === 'Escape') {
                event.preventDefault();
                closeShareModal();
                return;
            }
            if (event.key !== 'Tab') return;
            const focusable = [...shareModal.querySelectorAll('button:not([disabled]), input:not([disabled]), select:not([disabled])')];
            if (!focusable.length) return;
            const first = focusable[0], last = focusable[focusable.length - 1];
            if (event.shiftKey && document.activeElement === first) {
                event.preventDefault(); last.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
                event.preventDefault(); first.focus();
            }
        });
        document.getElementById('share-refresh-btn').addEventListener('click', loadShareLinks);
        document.getElementById('share-create-btn').addEventListener('click', async () => {
            if (!lastScanData) return;
            const expiresIn = document.getElementById('share-expires-select').value;
            const maxViewsRaw = document.getElementById('share-max-views-select')?.value || '';
            const password = document.getElementById('share-password-input').value.trim();
            const btn = document.getElementById('share-create-btn');
            if (password) {
                const passwordBytes = new TextEncoder().encode(password).length;
                if (passwordBytes < 8 || passwordBytes > 72) {
                    showToast('Share password must be 8–72 UTF-8 bytes.', 'error');
                    return;
                }
            }
            btn.textContent = 'Creating…';
            btn.disabled = true;
            try {
                const body = { expiresIn: parseInt(expiresIn, 10) };
                if (maxViewsRaw) body.maxViews = parseInt(maxViewsRaw, 10);
                if (password) body.password = password;
                const resp = await fetch('/api/scans/' + encodeURIComponent(lastScanData.scanID) + '/share', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify(body)
                });
                if (!resp.ok) throw new Error('HTTP ' + resp.status);
                const data = await resp.json();
                document.getElementById('share-url-output').value = data.url;
                const expText = Number.isFinite(Number(data.expiresAt))
                    ? 'Expires ' + formatShareDate(data.expiresAt) : '';
                const burnText = data.maxViews === 1
                    ? ' · Burn after reading (1 view)'
                    : data.maxViews ? ' · Limit: ' + data.maxViews + ' views' : '';
                document.getElementById('share-expiry-output').textContent = expText + burnText;
                document.getElementById('share-result').classList.remove('hidden');
                await loadShareLinks();
            } catch(err) {
                showToast('Failed to create share link: ' + String(err && err.message || err), 'error');
            } finally {
                btn.textContent = 'Generate Share Link';
                btn.disabled = false;
            }
        });
        document.getElementById('share-copy-btn').addEventListener('click', () => {
            const urlOut = document.getElementById('share-url-output');
            urlOut.select();
            document.execCommand('copy');
            copyToClipboard(urlOut.value, document.getElementById('share-copy-btn'));
        });

        // ─── E2: PLUGIN SELECTOR ─────────────────────────────────────────────────
        let availablePlugins = [];
        async function loadPlugins() {
            try {
                const resp = await fetch('/api/plugins');
                if (!resp.ok) return;
                availablePlugins = await resp.json();
                const container = document.getElementById('plugin-checkboxes');
                container.innerHTML = '';
                availablePlugins.forEach(p => {
                    const label = document.createElement('label');
                    const off = p.available === false;
                    label.className = 'flex items-center gap-1 text-[10px] select-none '
                        + (off ? 'text-slate-600 cursor-not-allowed' : 'text-slate-400 cursor-pointer hover:text-slate-200');
                    label.title = off ? `${p.description || ''} (not configured on this server)` : (p.description || '');
                    label.innerHTML = `<input type="checkbox" class="plugin-checkbox" value="${escapeHtml(p.name)}" style="accent-color:#10b981"${off ? ' disabled' : ''}> ${escapeHtml(p.name)}${off ? ' · not configured' : ''}`;
                    container.appendChild(label);
                });
            } catch(e) {}
        }
        function getSelectedPlugins() {
            const checked = [...document.querySelectorAll('.plugin-checkbox:checked')].map(cb => cb.value);
            return checked.length > 0 ? checked : null;
        }
        document.getElementById('advanced-toggle-btn').addEventListener('click', () => {
            const panel = document.getElementById('advanced-panel');
            const chevron = document.getElementById('advanced-chevron');
            panel.classList.toggle('hidden');
            const open = !panel.classList.contains('hidden');
            document.getElementById('advanced-toggle-btn').setAttribute('aria-expanded', String(open));
            chevron.style.transform = open ? 'rotate(180deg)' : '';
        });

        async function runScanPreflight() {
            const card = document.getElementById('preflight-card');
            if (!card) return;
            const rawTarget = input.value.trim();
            if (!rawTarget) {
                card.classList.remove('hidden');
                card.textContent = 'Enter a target above first to preview eligible OSINT checks and privacy scope.';
                input.focus();
                return;
            }
            card.classList.remove('hidden');
            card.textContent = 'Analyzing target scope…';
            try {
                const payload = { input: rawTarget };
                const selected = getSelectedPlugins();
                if (selected) payload.plugins = selected;
                const res = await fetch('/api/scan/preflight', {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) {
                    card.textContent = 'Preflight check rejected: ' + String(data.reason || ('HTTP ' + res.status));
                    return;
                }
                card.replaceChildren();
                const header = document.createElement('div');
                header.className = 'flex flex-wrap items-center justify-between gap-2 mb-1.5';
                const left = document.createElement('div');
                left.className = 'flex flex-wrap items-center gap-2';
                const kindBadge = document.createElement('span');
                kindBadge.className = 'text-[10px] font-bold uppercase px-2 py-0.5 rounded-sm bg-dark-800 border border-dark-600 text-brand-400';
                kindBadge.textContent = String(data.targetKind || 'target').toUpperCase();
                const normSpan = document.createElement('span');
                normSpan.className = 'font-mono font-bold text-white break-all';
                normSpan.textContent = String(data.normalizedTarget || rawTarget);
                left.append(kindBadge, normSpan);

                const statsSpan = document.createElement('span');
                statsSpan.className = 'text-[11px] text-slate-400 font-mono';
                statsSpan.textContent = `${Number(data.eligiblePluginCount) || 0} modules · ~${Number(data.estimatedDurationSeconds) || 5}s`;
                header.append(left, statsSpan);
                card.appendChild(header);

                const notice = document.createElement('p');
                notice.className = 'text-[11px] text-slate-400 mb-1.5';
                notice.textContent = String(data.privacyNotice || '');
                card.appendChild(notice);

                if (Array.isArray(data.withheldPlugins) && data.withheldPlugins.length) {
                    const wh = document.createElement('p');
                    wh.className = 'text-[11px] text-amber-400 mb-1.5';
                    wh.textContent = `Withheld (${data.skipReason || 'policy'}): ${data.withheldPlugins.join(', ')}`;
                    card.appendChild(wh);
                }

                const actions = document.createElement('div');
                actions.className = 'flex flex-wrap items-center gap-2 mt-2';
                if (data.cachedScanAvailable && data.cachedScanID) {
                    const cachedBtn = document.createElement('button');
                    cachedBtn.type = 'button';
                    cachedBtn.className = 'min-h-6 px-2.5 py-1 rounded-sm bg-brand-600 hover:bg-brand-500 text-white text-[11px] font-bold';
                    cachedBtn.textContent = 'Open Fresh Cached Scan';
                    cachedBtn.addEventListener('click', () => loadScanByID(String(data.cachedScanID)));
                    actions.appendChild(cachedBtn);
                }
                if (Array.isArray(data.eligiblePlugins) && data.eligiblePlugins.length) {
                    const det = document.createElement('details');
                    det.className = 'w-full mt-1';
                    const sum = document.createElement('summary');
                    sum.className = 'cursor-pointer text-[11px] text-slate-400 hover:text-slate-200';
                    sum.textContent = `Show ${data.eligiblePlugins.length} eligible modules`;
                    const modList = document.createElement('p');
                    modList.className = 'mt-1 text-[10px] font-mono text-slate-400 break-words';
                    modList.textContent = data.eligiblePlugins.join(', ');
                    det.append(sum, modList);
                    actions.appendChild(det);
                }
                if (actions.childNodes.length) card.appendChild(actions);
            } catch {
                card.textContent = 'Network error while running scan preflight.';
            }
        }
        document.getElementById('preflight-btn')?.addEventListener('click', runScanPreflight);

        // ─── STATS DASHBOARD ──────────────────────────────────────────────────────
        async function loadStats() {
            try {
                const resp = await fetch('/api/stats');
                if (!resp.ok) return;
                const s = await resp.json();
                document.getElementById('stat-total').textContent   = s.totalScans   ?? '—';
                document.getElementById('stat-24h').textContent     = s.scansLast24h ?? '—';
                document.getElementById('stat-7d').textContent      = s.scansLast7d  ?? '—';
                document.getElementById('stat-results').textContent = s.totalResults ?? '—';

                const chartEl = document.getElementById('stats-bar-chart');
                const sourcesSection = document.getElementById('stats-sources');
                chartEl.innerHTML = '';
                if (s.topSources && s.topSources.length > 0) {
                    sourcesSection.classList.remove('hidden');
                    const max = s.topSources[0].hitCount || 1;
                    s.topSources.forEach(src => {
                        const pct = Math.max(4, Math.round((src.hitCount / max) * 100));
                        const row = document.createElement('div');
                        row.className = 'flex items-center gap-2';
                        const label = document.createElement('span');
                        label.className = 'text-xs text-slate-400 w-28 flex-shrink-0 truncate';
                        label.textContent = String(src.source || '');
                        const bar = document.createElement('div');
                        bar.className = 'flex-grow bg-dark-900 rounded overflow-hidden h-4 relative border border-dark-700';
                        const fill = document.createElement('div');
                        fill.className = 'h-full bg-brand-600/70 rounded transition-all duration-700';
                        fill.style.width = pct + '%';
                        const count = document.createElement('span');
                        count.className = 'text-xs text-slate-300 w-8 text-right flex-shrink-0';
                        count.textContent = src.hitCount;
                        bar.appendChild(fill);
                        row.appendChild(label);
                        row.appendChild(bar);
                        row.appendChild(count);
                        chartEl.appendChild(row);
                    });
                }
            } catch (_) {}
        }

        document.getElementById('refresh-stats-btn').addEventListener('click', loadStats);

        // ─── D3 FORCE-DIRECTED GRAPH TAB ─────────────────────────────────────────
        let graphSimulation = null;
        let graphMode = 'connections';
        document.querySelectorAll('#graph-mode [data-graph-mode]').forEach(button => {
            button.addEventListener('click', () => {
                graphMode = button.dataset.graphMode;
                if (lastScanData) renderD3Graph(lastScanData);
            });
        });

        function setGraphLegend(items) {
            const legend = document.getElementById('graph-legend');
            if (!legend) return;
            legend.replaceChildren(...items.map(([colour, label, dashed]) => {
                const item = document.createElement('span');
                item.className = 'flex items-center gap-1';
                const swatch = document.createElement('span');
                swatch.style.cssText = dashed
                    ? `display:inline-block;width:14px;border-top:2px dashed ${colour};`
                    : `display:inline-block;width:8px;height:8px;border-radius:9999px;background:${colour};`;
                item.append(swatch, document.createTextNode(label));
                return item;
            }));
            document.querySelectorAll('#graph-mode [data-graph-mode]').forEach(button => {
                const active = button.dataset.graphMode === graphMode;
                button.setAttribute('aria-pressed', String(active));
                button.style.color = active ? '#e2e8f0' : '#8492a6';
                button.style.borderColor = active ? '#10b981' : '';
            });
        }

        const linkStyle = {
            verified: { colour: '#4ade80', dash: null, width: 2.5 },
            declared: { colour: '#60a5fa', dash: null, width: 2 },
            observed: { colour: '#facc15', dash: '6,3', width: 1.5 },
            inferred: { colour: '#64748b', dash: '3,4', width: 1 },
        };

        // How the identifiers connect: one node per identifier, one edge per
        // link, coloured by how strong the link is. Values only ever reach the
        // page as SVG text or textContent.
        function renderConnectionsGraph(scanData, links) {
            const d3 = window.d3;
            const svgEl = document.getElementById('social-graph-svg');
            const W = svgEl.parentElement.clientWidth || 700;
            const H = 520;
            const svg = d3.select(svgEl);
            svg.selectAll('*').remove();
            if (graphSimulation) { graphSimulation.stop(); graphSimulation = null; }
            setGraphLegend([
                ['#10b981', 'Target'], ['#4ade80', 'verified', true], ['#60a5fa', 'declared', true],
                ['#facc15', 'observed', true], ['#64748b', 'inferred', true],
            ]);

            const target = String(scanData.input || '').toLowerCase();
            const attribution = new Map(((lastIdentityProfile && lastIdentityProfile.attributions) || [])
                .map(a => [String(a.node), a]));
            const byId = new Map();
            const node = id => {
                if (!byId.has(id)) {
                    const kind = id === target ? 'target' : id.includes('@') && !id.includes(': ') ? 'email' : 'account';
                    byId.set(id, { id, label: id, ntype: kind, links: [] });
                }
                return byId.get(id);
            };
            const edges = links.slice(0, 80).map(l => {
                const from = node(String(l.from ?? '')), to = node(String(l.to ?? ''));
                const edge = { source: from.id, target: to.id, kind: l.kind, reason: String(l.reason ?? ''), via: String(l.source ?? '') };
                from.links.push(edge); to.links.push(edge);
                return edge;
            });
            const nodes = [...byId.values()];

            svg.append('rect').attr('width', W).attr('height', H).attr('fill', '#0f172a');
            const g = svg.append('g');
            svg.call(d3.zoom().scaleExtent([0.1, 6]).on('zoom', ev => g.attr('transform', ev.transform)))
               .on('dblclick.zoom', null);
            const tooltip = document.getElementById('graph-tooltip');
            const showTip = (ev, text) => {
                tooltip.textContent = text;
                tooltip.style.display = 'block';
                const r = svgEl.getBoundingClientRect();
                tooltip.style.left = (ev.clientX - r.left + 12) + 'px';
                tooltip.style.top = (ev.clientY - r.top - 8) + 'px';
            };

            const edgeEl = g.append('g').selectAll('line').data(edges).enter().append('line')
                .attr('class', d => 'js-link js-link-' + d.kind)
                .attr('stroke', d => (linkStyle[d.kind] || linkStyle.inferred).colour)
                .attr('stroke-width', d => (linkStyle[d.kind] || linkStyle.inferred).width)
                .attr('stroke-dasharray', d => (linkStyle[d.kind] || linkStyle.inferred).dash)
                .attr('stroke-opacity', 0.9)
                .on('mouseover', (ev, d) => showTip(ev, `${d.kind}: ${d.reason} (${d.via})`))
                .on('mouseout', () => { tooltip.style.display = 'none'; });

            const nodeColour = d => d.ntype === 'target' ? '#10b981' : d.ntype === 'email' ? '#f472b6' : '#93c5fd';
            const nodeR = d => d.ntype === 'target' ? 18 : 9;
            const nodeEl = g.append('g').selectAll('g').data(nodes).enter().append('g')
                .attr('class', 'js-node').attr('cursor', 'pointer')
                .call(d3.drag()
                    .on('start', (ev, d) => { if (!ev.active) graphSimulation.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
                    .on('drag', (ev, d) => { d.fx = ev.x; d.fy = ev.y; })
                    .on('end', (ev, d) => { if (!ev.active) graphSimulation.alphaTarget(0); d.fx = null; d.fy = null; }))
                .on('mouseover', (ev, d) => showTip(ev, d.label))
                .on('mouseout', () => { tooltip.style.display = 'none'; })
                .on('click', (ev, d) => {
                    ev.stopPropagation();
                    const panel = document.getElementById('graph-detail-panel');
                    document.getElementById('graph-detail-title').textContent = d.label;
                    const owned = attribution.get(d.id);
                    const header = d.ntype === 'target' ? 'The scan target.\n\n'
                        : owned ? `Belongs to the target: ${Number(owned.score) || 0}%\nVia: ${(owned.path || []).map(String).join(' → ')}\n\n`
                        : 'Not connected to the target.\n\n';
                    document.getElementById('graph-detail-body').textContent = header + d.links.map(e => {
                        const other = e.source === d.id || e.source.id === d.id ? (e.target.id || e.target) : (e.source.id || e.source);
                        return `${e.kind.toUpperCase()} · ${other}\n  ${e.reason} (${e.via})`;
                    }).join('\n\n');
                    panel.classList.remove('hidden');
                });
            // Faint when the chain to the target is weak: a same-name guess
            // should not look as solid as a verified account.
            nodeEl.attr('opacity', d => d.ntype === 'target' ? 1
                : Math.max(0.35, (Number((attribution.get(d.id) || {}).score) || 0) / 100));
            nodeEl.append('circle').attr('r', nodeR)
                .attr('fill', '#0f172a').attr('stroke', nodeColour).attr('stroke-width', d => d.ntype === 'target' ? 3 : 2);
            nodeEl.append('text')
                .attr('text-anchor', 'middle').attr('dy', d => d.ntype === 'target' ? 32 : -14)
                .attr('fill', nodeColour).attr('font-size', '9px').attr('font-family', 'monospace')
                .attr('pointer-events', 'none')
                .text(d => d.label.length > 28 ? d.label.slice(0, 27) + '…' : d.label);

            graphSimulation = d3.forceSimulation(nodes)
                .force('link', d3.forceLink(edges).id(d => d.id)
                    .distance(d => d.kind === 'verified' ? 90 : d.kind === 'inferred' ? 170 : 120))
                .force('charge', d3.forceManyBody().strength(-260))
                .force('center', d3.forceCenter(W / 2, H / 2))
                .force('collision', d3.forceCollide(d => nodeR(d) + 18))
                .on('tick', () => {
                    edgeEl.attr('x1', d => d.source.x).attr('y1', d => d.source.y)
                          .attr('x2', d => d.target.x).attr('y2', d => d.target.y);
                    nodeEl.attr('transform', d => `translate(${d.x},${d.y})`);
                });
            svg.on('click', () => document.getElementById('graph-detail-panel').classList.add('hidden'));
        }

        function switchResultsTab(tab) {
            activeResultsTab = tab;
            const resContent = document.getElementById('results-tab-content');
            const grContent  = document.getElementById('graph-tab-content');
            const mapContent = document.getElementById('map-tab-content');
            const surfContent = document.getElementById('surface-tab-content');
            const tabRes     = document.getElementById('tab-results');
            const tabGrp     = document.getElementById('tab-graph');
            const tabMap     = document.getElementById('tab-map');
            const tabSurf    = document.getElementById('tab-surface');
            if (!resContent || !grContent || !tabRes || !tabGrp) return;
            // Hide all, deactivate all tabs
            resContent.classList.add('hidden'); resContent.classList.remove('flex');
            grContent.classList.add('hidden');  grContent.classList.remove('flex');
            if (mapContent) { mapContent.classList.add('hidden'); mapContent.classList.remove('flex'); }
            if (surfContent) { surfContent.classList.add('hidden'); surfContent.classList.remove('flex'); }
            [tabRes, tabGrp, tabMap, tabSurf].forEach(t => {
                if (t) {
                    t.classList.remove('border-brand-500', 'text-brand-400');
                    t.classList.add('border-transparent', 'text-slate-500');
                    t.setAttribute('aria-selected', 'false');
                    t.setAttribute('tabindex', '-1');
                }
            });
            const activateTabEl = (el) => {
                if (!el) return;
                el.classList.add('border-brand-500', 'text-brand-400');
                el.classList.remove('border-transparent', 'text-slate-500');
                el.setAttribute('aria-selected', 'true');
                el.setAttribute('tabindex', '0');
            };
            if (tab === 'surface') {
                if (surfContent) { surfContent.classList.remove('hidden'); surfContent.classList.add('flex'); }
                activateTabEl(tabSurf);
                if (lastScanData) renderAttackSurface(lastScanData);
            } else if (tab === 'graph') {
                grContent.classList.remove('hidden');
                grContent.classList.add('flex');
                activateTabEl(tabGrp);
                if (lastScanData) renderD3Graph(lastScanData);
            } else if (tab === 'map') {
                if (mapContent) { mapContent.classList.remove('hidden'); mapContent.classList.add('flex'); }
                activateTabEl(tabMap);
                initLeafletMap();
            } else {
                resContent.classList.remove('hidden');
                resContent.classList.add('flex');
                activateTabEl(tabRes);
            }
        }

        const resultsTabsOrder = [
            ['results', document.getElementById('tab-results')],
            ['graph', document.getElementById('tab-graph')],
            ['map', document.getElementById('tab-map')],
            ['surface', document.getElementById('tab-surface')],
        ];
        resultsTabsOrder.forEach(([tabName, el], idx) => {
            if (!el) return;
            el.addEventListener('click', () => switchResultsTab(tabName));
            el.addEventListener('keydown', (ev) => {
                let nextIdx = -1;
                if (ev.key === 'ArrowRight') nextIdx = (idx + 1) % resultsTabsOrder.length;
                else if (ev.key === 'ArrowLeft') nextIdx = (idx - 1 + resultsTabsOrder.length) % resultsTabsOrder.length;
                else if (ev.key === 'Home') nextIdx = 0;
                else if (ev.key === 'End') nextIdx = resultsTabsOrder.length - 1;
                if (nextIdx >= 0) {
                    ev.preventDefault();
                    const [nextName, nextEl] = resultsTabsOrder[nextIdx];
                    switchResultsTab(nextName);
                    nextEl?.focus();
                }
            });
        });

        document.getElementById('toggle-graph-btn').addEventListener('click', () => {
            if (resultsPanel.classList.contains('hidden')) return;
            switchResultsTab(activeResultsTab === 'graph' ? 'results' : 'graph');
        });

        // ─── ATTACK SURFACE TAB ──────────────────────────────────────────────────
        // Host-centric rollup of the infrastructure findings: each IP with its
        // hostnames, open ports and CVEs; web-posture grade per domain; discovered
        // subdomains. Built entirely from the results payload (inline-styled because
        // the precompiled tailwind build is purged of arbitrary classes).
        // "What to fix": the server turns the scan's security findings into a
        // prioritised list. Readable to whoever can read the scan; anything else
        // (a shared view, an error) just leaves the list out.
        function loadRemediation(box, scanID) {
            if (!box || !scanID) return;
            if (lastScanData && lastScanData.isSample && Array.isArray(lastScanData.sampleFixes)) {
                renderRemediation(box, lastScanData.sampleFixes, null);
                return;
            }
            fetch('/api/scans/' + encodeURIComponent(scanID) + '/remediation', { credentials: 'include' })
                .then(r => r.ok ? r.json() : null)
                .then(fixes => { if (box.isConnected && Array.isArray(fixes)) renderRemediation(box, fixes, scanID); })
                .catch(() => {});
        }

        function renderRemediation(box, fixes, scanID) {
            box.textContent = '';
            if (!fixes.length) return;
            const colors = { critical: '#ef4444', high: '#f97316', medium: '#facc15', low: '#94a3b8' };
            const statusLabels = {
                open: { text: 'Open', border: '#475569', color: '#cbd5e1' },
                investigating: { text: 'Investigating', border: '#38bdf8', color: '#7dd3fc' },
                mitigated: { text: 'Mitigated', border: '#10b981', color: '#6ee7b7' },
                accepted_risk: { text: 'Accepted risk', border: '#f59e0b', color: '#fcd34d' }
            };
            const suppressedCount = fixes.filter(f => f.decision && f.decision.active && (f.decision.status === 'mitigated' || f.decision.status === 'accepted_risk')).length;
            const activeCount = fixes.length - suppressedCount;
            const head = document.createElement('div');
            head.style.cssText = 'display:flex;align-items:baseline;gap:8px;margin:6px 0 2px;flex-wrap:wrap;';
            const title = document.createElement('span'); title.className = 'text-white'; title.style.cssText = 'font-weight:700;color:#e2e8f0;font-size:14px;';
            title.textContent = 'What to fix'; head.appendChild(title);
            const sub = document.createElement('span'); sub.className = 'text-slate-400'; sub.style.cssText = 'color:#8492a6;font-size:12px;';
            sub.textContent = activeCount + (activeCount === 1 ? ' active fix' : ' active fixes')
                + (suppressedCount ? ' · ' + suppressedCount + ' mitigated/accepted' : ', most urgent first');
            head.appendChild(sub);
            box.appendChild(head);

            fixes.forEach(f => {
                const priority = Object.prototype.hasOwnProperty.call(colors, f.priority) ? f.priority : 'low';
                const dec = f.decision && f.decision.active ? f.decision : null;
                const decStatus = dec && Object.prototype.hasOwnProperty.call(statusLabels, dec.status) ? dec.status : 'open';
                const isSuppressed = decStatus === 'mitigated' || decStatus === 'accepted_risk';

                const c = document.createElement('details');
                c.className = 'js-fix';
                c.dataset.priority = priority;
                c.dataset.decisionStatus = decStatus;
                c.style.cssText = 'background:#111827;border:1px solid #1f2937;border-left:3px solid ' + colors[priority]
                    + ';border-radius:12px;padding:12px 14px;' + (isSuppressed ? 'opacity:0.72;' : '');
                if (priority === 'critical' && !isSuppressed) c.open = true;

                const summary = document.createElement('summary');
                summary.style.cssText = 'cursor:pointer;display:flex;align-items:baseline;gap:8px;flex-wrap:wrap;';
                const badge = document.createElement('span');
                badge.style.cssText = 'font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;padding:1px 6px;border-radius:4px;border:1px solid ' + colors[priority] + '66;color:' + colors[priority] + ';';
                badge.textContent = priority; summary.appendChild(badge);
                const name = document.createElement('span'); name.style.cssText = 'font-weight:600;color:#e2e8f0;word-break:break-word;';
                name.textContent = String(f.title || ''); summary.appendChild(name);
                if (dec && decStatus !== 'open') {
                    const stMeta = statusLabels[decStatus];
                    const stPill = document.createElement('span');
                    stPill.style.cssText = 'font-size:10px;font-weight:600;padding:1px 6px;border-radius:4px;border:1px solid ' + stMeta.border + '88;color:' + stMeta.color + ';';
                    let pillText = stMeta.text;
                    if (dec.expiresAt) {
                        pillText += ' until ' + new Date(dec.expiresAt * 1000).toLocaleDateString();
                    }
                    stPill.textContent = pillText;
                    summary.appendChild(stPill);
                }
                c.appendChild(summary);

                const why = document.createElement('p'); why.style.cssText = 'font-size:12px;color:#94a3b8;margin:8px 0 0;';
                why.textContent = String(f.why || ''); c.appendChild(why);
                if (dec && dec.note) {
                    const noteP = document.createElement('p');
                    noteP.style.cssText = 'font-size:11px;color:#cbd5e1;margin:6px 0 0;padding:6px 8px;background:#0b1220;border:1px solid #1f2937;border-radius:6px;';
                    noteP.textContent = 'Triage note: ' + String(dec.note);
                    c.appendChild(noteP);
                }
                if (Array.isArray(f.steps) && f.steps.length) {
                    const ol = document.createElement('ol'); ol.style.cssText = 'font-size:12px;color:#cbd5e1;margin:8px 0 0;padding-left:18px;list-style:decimal;';
                    f.steps.forEach(s => { const li = document.createElement('li'); li.style.marginTop = '2px'; li.textContent = String(s); ol.appendChild(li); });
                    c.appendChild(ol);
                }
                if (f.snippet) {
                    const pre = document.createElement('pre');
                    pre.style.cssText = 'margin:8px 0 0;padding:8px 10px;background:#0b1220;border:1px solid #1f2937;border-radius:8px;font-size:11px;color:#e2e8f0;white-space:pre-wrap;word-break:break-all;';
                    pre.textContent = String(f.snippet); c.appendChild(pre);
                    const copy = document.createElement('button'); copy.type = 'button';
                    copy.style.cssText = 'margin-top:6px;font-size:11px;color:#7dd3fc;background:none;border:none;padding:0;cursor:pointer;';
                    copy.textContent = 'Copy';
                    copy.setAttribute('aria-label', 'Copy the snippet: ' + String(f.title || ''));
                    copy.addEventListener('click', () => {
                        if (!navigator.clipboard) return;
                        navigator.clipboard.writeText(String(f.snippet)).then(() => { copy.textContent = 'Copied'; }).catch(() => {});
                    });
                    c.appendChild(copy);
                }

                if (currentUser && scanID && f.id) {
                    const bar = document.createElement('div');
                    bar.className = 'js-triage-bar';
                    bar.style.cssText = 'margin-top:10px;padding-top:8px;border-top:1px solid #1f2937;display:flex;flex-wrap:wrap;gap:6px;align-items:center;';

                    const stSelect = document.createElement('select');
                    stSelect.setAttribute('aria-label', 'Triage status for ' + String(f.title || f.id));
                    stSelect.style.cssText = 'background:#0f172a;border:1px solid #334155;color:#e2e8f0;font-size:11px;border-radius:4px;padding:3px 6px;';
                    [
                        ['open', 'Open'],
                        ['investigating', 'Investigating'],
                        ['mitigated', 'Mitigated'],
                        ['accepted_risk', 'Accept risk']
                    ].forEach(([val, lbl]) => {
                        const opt = document.createElement('option');
                        opt.value = val;
                        opt.textContent = lbl;
                        if (val === decStatus) opt.selected = true;
                        stSelect.appendChild(opt);
                    });

                    const expSelect = document.createElement('select');
                    expSelect.setAttribute('aria-label', 'Snooze duration for ' + String(f.title || f.id));
                    expSelect.style.cssText = 'background:#0f172a;border:1px solid #334155;color:#e2e8f0;font-size:11px;border-radius:4px;padding:3px 6px;';
                    [
                        ['', 'No expiry'],
                        ['30', 'Snooze 30d'],
                        ['90', 'Snooze 90d'],
                        ['180', 'Snooze 180d']
                    ].forEach(([val, lbl]) => {
                        const opt = document.createElement('option');
                        opt.value = val;
                        opt.textContent = lbl;
                        expSelect.appendChild(opt);
                    });

                    const noteInput = document.createElement('input');
                    noteInput.type = 'text';
                    noteInput.maxLength = 240;
                    noteInput.placeholder = 'Justification / note (optional)';
                    noteInput.value = dec && dec.note ? String(dec.note) : '';
                    noteInput.setAttribute('aria-label', 'Triage note for ' + String(f.title || f.id));
                    noteInput.style.cssText = 'flex:1 1 160px;min-width:140px;background:#0f172a;border:1px solid #334155;color:#e2e8f0;font-size:11px;border-radius:4px;padding:3px 8px;';

                    const saveBtn = document.createElement('button');
                    saveBtn.type = 'button';
                    saveBtn.textContent = 'Save triage';
                    saveBtn.style.cssText = 'font-size:11px;padding:3px 8px;border-radius:4px;background:#0369a1;color:#fff;border:none;cursor:pointer;font-weight:600;';
                    saveBtn.addEventListener('click', async () => {
                        saveBtn.disabled = true;
                        try {
                            const payload = {
                                fingerprint: String(f.id),
                                status: stSelect.value,
                                note: noteInput.value.trim() || null
                            };
                            if (expSelect.value) payload.expiresInDays = parseInt(expSelect.value, 10);
                            const r = await fetch('/api/scans/' + encodeURIComponent(scanID) + '/decisions', {
                                method: 'PUT',
                                headers: { 'Content-Type': 'application/json' },
                                credentials: 'include',
                                body: JSON.stringify(payload)
                            });
                            if (r.ok) loadRemediation(box, scanID);
                        } finally {
                            saveBtn.disabled = false;
                        }
                    });
                    bar.append(stSelect, expSelect, noteInput, saveBtn);

                    if (dec && dec.id) {
                        const clearBtn = document.createElement('button');
                        clearBtn.type = 'button';
                        clearBtn.textContent = 'Clear';
                        clearBtn.style.cssText = 'font-size:11px;padding:3px 7px;border-radius:4px;background:#1e293b;color:#cbd5e1;border:1px solid #334155;cursor:pointer;';
                        clearBtn.addEventListener('click', async () => {
                            clearBtn.disabled = true;
                            try {
                                const r = await fetch('/api/findings/decisions/' + encodeURIComponent(dec.id), {
                                    method: 'DELETE',
                                    credentials: 'include'
                                });
                                if (r.ok) loadRemediation(box, scanID);
                            } finally {
                                clearBtn.disabled = false;
                            }
                        });
                        bar.appendChild(clearBtn);
                    }
                    c.appendChild(bar);
                }

                box.appendChild(c);
            });
        }

        function renderAttackSurface(scanData) {
            const root = document.getElementById('surface-tab-content');
            if (!root) return;
            root.innerHTML = '';
            const fixesBox = document.createElement('div');
            fixesBox.id = 'surface-fixes';
            fixesBox.style.cssText = 'display:flex;flex-direction:column;gap:12px;';
            root.appendChild(fixesBox);
            loadRemediation(fixesBox, scanData && scanData.scanID);
            const results = (scanData && scanData.results) || [];
            const splitCsv = s => (s || '').split(',').map(x => x.trim()).filter(Boolean);

            const hosts = {};    // ip -> { names:Set, ports:Set, cves:Set, geo:'' }
            const posture = {};  // domain -> { grade, missing, present, https, server }
            const subs = new Set();
            const takeovers = [];
            const history = [];
            const trackers = {};
            const tracker = d => trackers[d] || (trackers[d] = { ids: [], shared: [] });
            const tenants = {};
            const certified = [];
            const host = ip => hosts[ip] || (hosts[ip] = { names: new Set(), ports: new Set(), cves: new Set(), geo: '', line: '', hidden: '' });
            const dom = d => posture[d] || (posture[d] = {});

            results.forEach(r => {
                const m = r.metadata || {};
                if (m.ip) {
                    const h = host(m.ip);
                    splitCsv(m.ports).forEach(p => h.ports.add(p));
                    if (m.port) h.ports.add(String(m.port));
                    splitCsv(m.cves).forEach(c => h.cves.add(c));
                    splitCsv(m.hostnames).forEach(n => h.names.add(n));
                    if (m.subdomain) h.names.add(m.subdomain);
                    if (r.type === 'cohosted_domain') splitCsv(m.domains).forEach(n => h.names.add(n));
                    if (r.type === 'ip_connection' && m.connection) h.line = m.connection;
                    if (r.type === 'anonymizer') h.hidden = (m.connection || 'Proxy') + (m.service ? ' · ' + m.service : '');
                    if (r.type === 'tor_exit') h.hidden = 'Tor exit';
                    if (r.type === 'ip_geolocation') {
                        const bits = [m.country, m.org].filter(Boolean);
                        if (bits.length) h.geo = bits.join(' · ');
                    }
                }
                if ((r.type === 'subdomain' || r.type === 'subdomain_ip') && m.subdomain) subs.add(m.subdomain);
                if (r.type === 'subdomain_takeover' && m.subdomain) takeovers.push({ sub: m.subdomain, service: m.service, cname: m.cname });
                if (r.type === 'dns_history' && m.domain) history.push({ domain: m.domain, addresses: splitCsv(m.addresses), origins: splitCsv(m.possibleOrigins) });
                if (r.type === 'tracking_id' && m.domain) tracker(m.domain).ids = splitCsv(m.ids);
                if (r.type === 'shared_tracker' && m.domain && m.username) tracker(m.domain).shared.push({ id: m.username, domains: splitCsv(m.domains), linked: !!m.linked });
                if (r.type === 'shared_certificate' && m.domain) certified.push({ domain: m.domain, others: splitCsv(m.domains), linked: !!m.linked });
                if (r.type === 'microsoft_tenant' && m.domain) {
                    const t = tenants[m.tenantID || m.domain] || (tenants[m.tenantID || m.domain] = { scanned: [], domains: new Set(), m });
                    t.scanned.push(m.domain);
                    splitCsv(m.domains).forEach(x => t.domains.add(x));
                }
                if (m.domain && r.type === 'security_headers') {
                    const d = dom(m.domain); d.grade = m.grade; d.missing = m.missing; d.present = m.present; d.https = m.https;
                }
                if (m.domain && r.type === 'insecure_transport') dom(m.domain).https = 'no';
                if (m.domain && r.type === 'tech_stack' && m.server) dom(m.domain).server = m.server;
                if (m.domain && r.type === 'domain_services' && m.services) dom(m.domain).services = m.services;
            });

            const ipList = Object.keys(hosts);
            const domList = Object.keys(posture);
            const trackerList = Object.keys(trackers);
            const tenantList = Object.keys(tenants);
            if (!ipList.length && !domList.length && !subs.size && !takeovers.length && !history.length && !trackerList.length && !tenantList.length && !certified.length) {
                const empty = document.createElement('div');
                empty.className = 'text-slate-400';
                empty.style.cssText = 'text-align:center;padding:40px 16px;color:#8492a6;border:1px dashed #334155;border-radius:12px;';
                empty.textContent = 'No infrastructure surface — scan a domain or IP to map exposed hosts, ports and CVEs.';
                root.appendChild(empty);
                return;
            }

            const card = () => { const c = document.createElement('div'); c.style.cssText = 'background:#111827;border:1px solid #1f2937;border-radius:12px;padding:14px;'; return c; };
            const chipWrap = () => { const w = document.createElement('div'); w.style.cssText = 'display:flex;flex-wrap:wrap;gap:4px;margin-top:4px;'; return w; };
            const gradeColor = g => ({ A:'#4ade80', B:'#a3e635', C:'#facc15', D:'#fb923c', E:'#f87171', F:'#ef4444' }[g] || '#94a3b8');
            function chip(text, kind) {
                const styles = {
                    base: 'background:#1f2937;border:1px solid #374151;color:#cbd5e1;',
                    port: 'background:#0c4a6e33;border:1px solid #0ea5e966;color:#7dd3fc;',
                    cve:  'background:#7f1d1d33;border:1px solid #ef444466;color:#fca5a5;'
                };
                const c = document.createElement('span');
                c.style.cssText = 'font-size:11px;padding:1px 8px;border-radius:4px;font-family:monospace;' + (styles[kind] || styles.base);
                c.textContent = text; return c;
            }
            function sectionTitle(t, sub) {
                const h = document.createElement('div'); h.style.cssText = 'display:flex;align-items:baseline;gap:8px;margin:6px 0 2px;';
                const s = document.createElement('span'); s.className = 'text-white'; s.style.cssText = 'font-weight:700;color:#e2e8f0;font-size:14px;'; s.textContent = t; h.appendChild(s);
                if (sub) { const c = document.createElement('span'); c.className = 'text-slate-400'; c.style.cssText = 'color:#8492a6;font-size:12px;'; c.textContent = sub; h.appendChild(c); }
                return h;
            }
            function labelled(text, color) {
                const l = document.createElement('div'); l.style.cssText = 'font-size:11px;color:' + (color || '#8492a6') + ';margin-top:8px;'; l.textContent = text; return l;
            }

            if (takeovers.length) {
                root.appendChild(sectionTitle('Subdomain Takeover Risk', takeovers.length + (takeovers.length === 1 ? ' subdomain' : ' subdomains')));
                takeovers.forEach(t => {
                    const c = card(); c.classList.add('js-takeover'); c.style.borderColor = '#ef444466';
                    const name = document.createElement('div'); name.style.cssText = 'font-family:monospace;font-weight:700;color:#fca5a5;word-break:break-all;'; name.textContent = t.sub; c.appendChild(name);
                    const why = document.createElement('div'); why.style.cssText = 'font-size:12px;color:#94a3b8;margin-top:4px;word-break:break-all;';
                    why.textContent = 'Points to ' + String(t.cname || '?') + (t.service && t.service !== 'unknown' ? ' (' + t.service + ')' : '') + ', where nothing is claimed: whoever claims it serves content here.';
                    c.appendChild(why); root.appendChild(c);
                });
            }

            if (ipList.length) {
                root.appendChild(sectionTitle('Exposed Hosts', ipList.length + (ipList.length === 1 ? ' host' : ' hosts')));
                ipList.sort().forEach(ip => {
                    const h = hosts[ip]; const c = card();
                    const head = document.createElement('div'); head.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;';
                    const ipEl = document.createElement('span'); ipEl.style.cssText = 'font-family:monospace;font-weight:700;color:#e2e8f0;'; ipEl.textContent = ip; head.appendChild(ipEl);
                    if (h.geo) { const g = document.createElement('span'); g.style.cssText = 'font-size:12px;color:#94a3b8;'; g.textContent = h.geo; head.appendChild(g); }
                    if (h.hidden || h.line) { const t = chip(h.hidden || h.line, h.hidden ? 'cve' : 'base'); t.classList.add('js-host-line'); head.appendChild(t); }
                    c.appendChild(head);
                    if (h.names.size) { const n = document.createElement('div'); n.style.cssText = 'font-size:12px;color:#94a3b8;margin-top:4px;word-break:break-all;'; n.textContent = Array.from(h.names).slice(0, 12).join(', '); c.appendChild(n); }
                    if (h.ports.size) { c.appendChild(labelled('OPEN PORTS')); const w = chipWrap(); Array.from(h.ports).sort((a, b) => (+a || 0) - (+b || 0)).forEach(p => w.appendChild(chip(p, 'port'))); c.appendChild(w); }
                    if (h.cves.size) { c.appendChild(labelled(h.cves.size + ' KNOWN CVE' + (h.cves.size === 1 ? '' : 's'), '#fca5a5')); const w = chipWrap(); Array.from(h.cves).sort().slice(0, 30).forEach(cv => w.appendChild(chip(cv, 'cve'))); c.appendChild(w); }
                    root.appendChild(c);
                });
            }

            if (domList.length) {
                root.appendChild(sectionTitle('Web Posture', null));
                domList.sort().forEach(d => {
                    const p = posture[d]; const c = card();
                    const head = document.createElement('div'); head.style.cssText = 'display:flex;align-items:center;gap:10px;flex-wrap:wrap;';
                    if (p.grade) { const col = gradeColor(p.grade); const b = document.createElement('span'); b.style.cssText = 'font-weight:800;font-size:16px;width:28px;height:28px;display:inline-flex;align-items:center;justify-content:center;border-radius:6px;color:' + col + ';border:1px solid ' + col + '66;background:' + col + '1a;'; b.textContent = p.grade; head.appendChild(b); }
                    const de = document.createElement('span'); de.style.cssText = 'font-family:monospace;color:#e2e8f0;font-weight:700;word-break:break-all;'; de.textContent = d; head.appendChild(de);
                    if (p.https === 'no') { const w = document.createElement('span'); w.style.cssText = 'font-size:11px;padding:1px 8px;border-radius:4px;background:#7f1d1d33;border:1px solid #ef444466;color:#fca5a5;'; w.textContent = 'NO HTTPS'; head.appendChild(w); }
                    c.appendChild(head);
                    if (p.server) { const s = document.createElement('div'); s.style.cssText = 'font-size:12px;color:#94a3b8;margin-top:6px;'; s.textContent = 'Server: ' + p.server; c.appendChild(s); }
                    const missing = splitCsv(p.missing);
                    if (missing.length) { c.appendChild(labelled('MISSING HEADERS')); const w = chipWrap(); missing.forEach(mi => w.appendChild(chip(mi, 'cve'))); c.appendChild(w); }
                    const services = splitCsv(p.services);
                    if (services.length) { c.appendChild(labelled('SERVICES IN USE')); const w = chipWrap(); services.forEach(sv => w.appendChild(chip(sv))); c.appendChild(w); }
                    root.appendChild(c);
                });
            }

            if (history.length) {
                root.appendChild(sectionTitle('DNS History', 'where each domain pointed before'));
                history.forEach(h => {
                    const c = card(); c.classList.add('js-dns-history');
                    const d = document.createElement('div'); d.style.cssText = 'font-family:monospace;font-weight:700;color:#e2e8f0;word-break:break-all;'; d.textContent = h.domain; c.appendChild(d);
                    const w = chipWrap(); h.addresses.slice(0, 15).forEach(a => w.appendChild(chip(a, h.origins.includes(a) ? 'cve' : 'base'))); c.appendChild(w);
                    if (h.origins.length) c.appendChild(labelled('POSSIBLE ORIGIN BEHIND THE CDN: ' + h.origins.join(', '), '#fca5a5'));
                    root.appendChild(c);
                });
            }

            if (tenantList.length) {
                // Microsoft verified each domain in a tenant by its DNS: one owner.
                root.appendChild(sectionTitle('Microsoft 365 Tenant', 'the organisation and the other domains it owns'));
                tenantList.sort().forEach(key => {
                    const t = tenants[key]; const m = t.m; const c = card(); c.classList.add('js-tenant');
                    const head = document.createElement('div'); head.style.cssText = 'font-weight:700;color:#e2e8f0;word-break:break-word;';
                    head.textContent = m.org || t.scanned[0]; c.appendChild(head);
                    const facts = [m.org ? t.scanned.join(', ') : null, m.namespace === 'Federated' && m.federation ? 'signs in through ' + m.federation : (m.namespace ? m.namespace.toLowerCase() + ' accounts' : null),
                        m.tenantName ? 'tenant ' + m.tenantName : null, m.domainCount ? m.domainCount + ' domains' : null].filter(Boolean);
                    const f = document.createElement('div'); f.style.cssText = 'font-size:12px;color:#94a3b8;margin-top:4px;word-break:break-all;'; f.textContent = facts.join(' · '); c.appendChild(f);
                    if (m.tenantID) { const id = document.createElement('div'); id.style.cssText = 'font-size:11px;color:#8492a6;margin-top:2px;font-family:monospace;word-break:break-all;'; id.textContent = m.tenantID + (m.region ? ' (' + m.region + ')' : ''); c.appendChild(id); }
                    const others = Array.from(t.domains).filter(x => !t.scanned.includes(x));
                    if (others.length) {
                        c.appendChild(labelled('OTHER DOMAINS IN THE TENANT'));
                        const w = chipWrap(); w.classList.add('js-tenant-domains'); others.slice(0, 40).forEach(x => w.appendChild(chip(x, 'port'))); c.appendChild(w);
                    }
                    root.appendChild(c);
                });
            }

            if (certified.length) {
                root.appendChild(sectionTitle('Shared Certificates', 'other domains on the same TLS certificates'));
                certified.forEach(x => {
                    const c = card(); c.classList.add('js-shared-cert');
                    const d = document.createElement('div'); d.style.cssText = 'font-family:monospace;font-weight:700;color:#e2e8f0;word-break:break-all;'; d.textContent = x.domain; c.appendChild(d);
                    c.appendChild(labelled(x.linked ? 'WHOEVER ASKED FOR THEM CONTROLLED THESE TOO' : 'NAMED ALONGSIDE IT'));
                    const w = chipWrap(); x.others.slice(0, 40).forEach(o => w.appendChild(chip(o, 'port'))); c.appendChild(w);
                    root.appendChild(c);
                });
            }

            if (trackerList.length) {
                // The same analytics or ad account ID on two sites is one owner's.
                const trackerLabel = id => {
                    const u = String(id).toUpperCase();
                    if (u.startsWith('UA-')) return 'Google Analytics';
                    if (u.startsWith('GTM-')) return 'Google Tag Manager';
                    if (u.startsWith('G-')) return 'Google Analytics 4';
                    if (u.startsWith('PUB-')) return 'Google AdSense';
                    if (u.startsWith('FBPIXEL-')) return 'Meta Pixel';
                    return 'Tracking';
                };
                root.appendChild(sectionTitle('Tracking IDs', 'the same ID on another site means the same owner'));
                trackerList.sort().forEach(d => {
                    const t = trackers[d]; const c = card(); c.classList.add('js-tracking');
                    const name = document.createElement('div'); name.style.cssText = 'font-family:monospace;font-weight:700;color:#e2e8f0;word-break:break-all;'; name.textContent = d; c.appendChild(name);
                    const ids = t.ids.length ? t.ids : t.shared.map(s => s.id);
                    const w = chipWrap(); ids.forEach(id => w.appendChild(chip(trackerLabel(id) + ' ' + id, 'port'))); c.appendChild(w);
                    t.shared.forEach(s => {
                        const shown = s.domains.slice(0, 15);
                        c.appendChild(labelled(s.linked
                            ? s.id + ' IS ALSO ON ' + s.domains.length + (s.domains.length === 1 ? ' SITE' : ' SITES') + ': LIKELY THE SAME OWNER'
                            : s.id + ' IS ON MANY SITES: AN AGENCY\'S OR A PLATFORM\'S, NOT ONE OWNER\'S', s.linked ? '#fca5a5' : null));
                        const o = chipWrap(); o.classList.add('js-tracking-shared'); shown.forEach(x => o.appendChild(chip(x, s.linked ? 'cve' : 'base'))); c.appendChild(o);
                    });
                    root.appendChild(c);
                });
            }

            if (subs.size) {
                root.appendChild(sectionTitle('Subdomains', subs.size + ' discovered'));
                const c = card(); const w = chipWrap(); w.style.marginTop = '0';
                Array.from(subs).sort().slice(0, 60).forEach(s => w.appendChild(chip(s, 'base')));
                c.appendChild(w);
                if (subs.size > 60) { const more = document.createElement('div'); more.style.cssText = 'font-size:11px;color:#8492a6;margin-top:6px;'; more.textContent = '+' + (subs.size - 60) + ' more'; c.appendChild(more); }
                root.appendChild(c);
            }
        }

        // A first visit is a scan, which needs neither d3 (92 KB compressed) nor
        // qrcode; each loads the first time its feature opens. A failed load is
        // forgotten, so opening the feature again retries it.
        const lazyScripts = new Map();
        function loadScriptOnce(src) {
            if (!lazyScripts.has(src)) {
                lazyScripts.set(src, new Promise((resolve, reject) => {
                    const script = document.createElement('script');
                    script.src = src;
                    script.addEventListener('load', resolve);
                    script.addEventListener('error', () => {
                        lazyScripts.delete(src);
                        script.remove();
                        reject(new Error('Could not load ' + src));
                    });
                    document.head.appendChild(script);
                }));
            }
            return lazyScripts.get(src);
        }

        const lazyStylesheets = new Map();
        function loadStylesheetOnce(href) {
            if (!lazyStylesheets.has(href)) {
                lazyStylesheets.set(href, new Promise((resolve, reject) => {
                    const link = document.createElement('link');
                    link.rel = 'stylesheet';
                    link.href = href;
                    link.addEventListener('load', resolve);
                    link.addEventListener('error', () => {
                        lazyStylesheets.delete(href);
                        link.remove();
                        reject(new Error('Could not load ' + href));
                    });
                    document.head.appendChild(link);
                }));
            }
            return lazyStylesheets.get(href);
        }

        // Investigation boards draw with d3 and only open on request, so both
        // load then, d3 first: render() in investigation.js draws nothing
        // without it. dark-web.js reaches the boards through this too.
        function loadInvestigationBoards() {
            return loadScriptOnce('/d3.min.js?v=f2094bbf6141')
                .then(() => loadScriptOnce('/investigation.js?v=94f2be584454'))
                .then(() => window.InvestigationBoards);
        }
        document.getElementById('boards-toggle-btn')?.addEventListener('click', () => {
            loadInvestigationBoards().then(boards => boards.open()).catch(() => {});
        });
        document.getElementById('seed-board-btn')?.addEventListener('click', () => {
            loadInvestigationBoards().then(boards => boards.seedFromScan(lastScanData)).catch(() => {});
        });

        async function renderD3Graph(scanData) {
            if (!window.d3) {
                try { await loadScriptOnce('/d3.min.js?v=f2094bbf6141'); } catch { return; }
            }
            const results = (scanData && scanData.results) || [];
            const noData       = document.getElementById('graph-no-data');
            const canvasWrap   = document.getElementById('graph-canvas-wrapper');
            if (!results.length) {
                noData.classList.remove('hidden');
                canvasWrap.classList.add('hidden');
                canvasWrap.classList.remove('flex');
                return;
            }
            noData.classList.add('hidden');
            canvasWrap.classList.remove('hidden');
            canvasWrap.classList.add('flex');

            const identityLinks = lastIdentityProfile && Array.isArray(lastIdentityProfile.links)
                ? lastIdentityProfile.links : [];
            if (graphMode === 'connections' && identityLinks.length) {
                renderConnectionsGraph(scanData, identityLinks);
                return;
            }
            setGraphLegend([['#10b981', 'Target'], ['#3b82f6', 'Source'], ['#10b981', 'High conf (≥80%)'],
                            ['#f59e0b', 'Med conf (50–79%)'], ['#ef4444', 'Low conf (<50%)']]);

            const svgEl = document.getElementById('social-graph-svg');
            const cont  = svgEl.parentElement;
            const W = cont.clientWidth || 700;
            const H = 520;
            const d3 = window.d3;
            const svg = d3.select(svgEl);
            svg.selectAll('*').remove();
            if (graphSimulation) { graphSimulation.stop(); graphSimulation = null; }

            const targetLabel = scanData.input || 'Target';

            // Build nodes: target + sources + findings
            const nodes = [{ id: '__target__', label: targetLabel, ntype: 'target', rawData: targetLabel }];
            const sourceNames = new Set();
            results.forEach(r => sourceNames.add(r.source || 'Unknown'));
            sourceNames.forEach(src => nodes.push({
                id: '__src__' + src, label: src, ntype: 'source', sourceId: src, rawData: src
            }));
            results.forEach((r, i) => {
                const rd = r.rawData || '';
                nodes.push({
                    id: '__f__' + i,
                    label: rd.length > 40 ? rd.slice(0, 39) + '…' : rd,
                    ntype: 'finding',
                    confidence: r.confidenceScore || 0,
                    sourceId: r.source || 'Unknown',
                    rawData: rd,
                    fullResult: r
                });
            });

            // Build links
            const links = [];
            sourceNames.forEach(src => links.push({ source: '__target__', target: '__src__' + src }));
            results.forEach((r, i) => links.push({ source: '__src__' + (r.source || 'Unknown'), target: '__f__' + i }));

            const nodeColor = d => {
                if (d.ntype === 'target') return '#10b981';
                if (d.ntype === 'source') return '#3b82f6';
                const c = d.confidence || 0;
                return c >= 0.8 ? '#10b981' : c >= 0.5 ? '#f59e0b' : '#ef4444';
            };
            const nodeR = d => d.ntype === 'target' ? 22 : d.ntype === 'source' ? 13 : 6;

            // Background rect
            svg.append('rect').attr('width', W).attr('height', H).attr('fill', '#0f172a');
            const g = svg.append('g');

            // Zoom + pan
            const zoom = d3.zoom().scaleExtent([0.1, 6])
                .on('zoom', ev => g.attr('transform', ev.transform));
            svg.call(zoom).on('dblclick.zoom', null);

            const tooltip = document.getElementById('graph-tooltip');

            // Links
            const linkEl = g.append('g').selectAll('line').data(links).enter().append('line')
                .attr('stroke', d => {
                    const sNode = nodes.find(n => n.id === (typeof d.source === 'object' ? d.source.id : d.source));
                    return (sNode && sNode.ntype === 'target') ? '#1e3a5f' : '#1e293b';
                })
                .attr('stroke-width', 1).attr('stroke-opacity', 0.8);

            // Node groups
            const nodeEl = g.append('g').selectAll('g').data(nodes).enter().append('g')
                .attr('cursor', 'pointer')
                .call(d3.drag()
                    .on('start', (ev, d) => { if (!ev.active) graphSimulation.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
                    .on('drag',  (ev, d) => { d.fx = ev.x; d.fy = ev.y; })
                    .on('end',   (ev, d) => { if (!ev.active) graphSimulation.alphaTarget(0); d.fx = null; d.fy = null; })
                )
                .on('mouseover', (ev, d) => {
                    if (d.ntype === 'finding' && d.rawData) {
                        tooltip.textContent = d.rawData;
                        tooltip.style.display = 'block';
                        const r = svgEl.getBoundingClientRect();
                        tooltip.style.left = (ev.clientX - r.left + 12) + 'px';
                        tooltip.style.top  = (ev.clientY - r.top  -  8) + 'px';
                    }
                })
                .on('mousemove', (ev, d) => {
                    if (d.ntype === 'finding') {
                        const r = svgEl.getBoundingClientRect();
                        tooltip.style.left = (ev.clientX - r.left + 12) + 'px';
                        tooltip.style.top  = (ev.clientY - r.top  -  8) + 'px';
                    }
                })
                .on('mouseout', () => { tooltip.style.display = 'none'; })
                .on('click', (ev, d) => { ev.stopPropagation(); showNodeDetail(d); });

            // Circles
            nodeEl.append('circle')
                .attr('r', d => nodeR(d))
                .attr('fill', d => d.ntype === 'target' ? '#0b1a2e' : '#0f172a')
                .attr('stroke', d => nodeColor(d))
                .attr('stroke-width', d => d.ntype === 'target' ? 3 : d.ntype === 'source' ? 2 : 1.5);

            // Target glow ring
            nodeEl.filter(d => d.ntype === 'target').append('circle')
                .attr('r', 30).attr('fill', '#10b981').attr('fill-opacity', 0.07)
                .attr('pointer-events', 'none');

            // Labels
            nodeEl.append('text')
                .attr('text-anchor', 'middle')
                .attr('dy', d => d.ntype === 'target' ? 5 : d.ntype === 'source' ? -19 : -10)
                .attr('fill', d => d.ntype === 'target' ? '#10b981' : d.ntype === 'source' ? '#93c5fd' : '#475569')
                .attr('font-size', d => d.ntype === 'target' ? '10px' : d.ntype === 'source' ? '9px' : '8px')
                .attr('font-family', 'monospace')
                .attr('pointer-events', 'none')
                .text(d => {
                    const max = d.ntype === 'target' ? 16 : d.ntype === 'source' ? 14 : 22;
                    return d.label.length > max ? d.label.slice(0, max - 1) + '…' : d.label;
                });

            // Force simulation
            graphSimulation = d3.forceSimulation(nodes)
                .force('link', d3.forceLink(links).id(d => d.id)
                    .distance(d => (d.source.ntype === 'target' ? 140 : 80)))
                .force('charge',    d3.forceManyBody().strength(d => d.ntype === 'finding' ? -40 : -200))
                .force('center',    d3.forceCenter(W / 2, H / 2))
                .force('collision', d3.forceCollide(d => nodeR(d) + 10))
                .on('tick', () => {
                    linkEl
                        .attr('x1', d => d.source.x).attr('y1', d => d.source.y)
                        .attr('x2', d => d.target.x).attr('y2', d => d.target.y);
                    nodeEl.attr('transform', d => `translate(${d.x},${d.y})`);
                });

            // Download as PNG
            document.getElementById('download-graph-btn').onclick = () => {
                const serializer = new XMLSerializer();
                const src = serializer.serializeToString(svgEl);
                const canvas = document.createElement('canvas');
                canvas.width = W; canvas.height = H;
                const ctx = canvas.getContext('2d');
                const img = new Image();
                img.onload = () => {
                    ctx.fillStyle = '#0f172a';
                    ctx.fillRect(0, 0, W, H);
                    ctx.drawImage(img, 0, 0);
                    const a = document.createElement('a');
                    a.download = 'graph-' + (scanData.input || 'export') + '.png';
                    a.href = canvas.toDataURL('image/png');
                    document.body.appendChild(a); a.click(); document.body.removeChild(a);
                };
                img.src = 'data:image/svg+xml;base64,' + btoa(unescape(encodeURIComponent(src)));
            };

            // Click on SVG background closes detail panel
            svg.on('click', () => {
                document.getElementById('graph-detail-panel').classList.add('hidden');
            });
        }

        function showNodeDetail(d) {
            const panel = document.getElementById('graph-detail-panel');
            const title = document.getElementById('graph-detail-title');
            const body  = document.getElementById('graph-detail-body');
            panel.classList.remove('hidden');
            if (d.ntype === 'target') {
                title.textContent = 'TARGET';
                body.textContent  = d.rawData;
            } else if (d.ntype === 'source') {
                title.textContent = 'SOURCE: ' + d.label;
                const cnt = lastScanData && lastScanData.results
                    ? lastScanData.results.filter(r => r.source === d.sourceId).length : 0;
                body.textContent = cnt + ' finding' + (cnt !== 1 ? 's' : '') + ' from this source.';
            } else {
                const r = d.fullResult || {};
                title.textContent = (d.sourceId || '') + ' · Finding';
                const lines = ['Confidence: ' + ((d.confidence || 0) * 100).toFixed(0) + '%'];
                if (r.type) lines.push('Type: ' + r.type);
                lines.push('', d.rawData || '');
                body.textContent = lines.join('\n');
            }
        }

        document.getElementById('graph-detail-close').addEventListener('click', () => {
            document.getElementById('graph-detail-panel').classList.add('hidden');
        });

        // ─── AUTH ─────────────────────────────────────────────────────────────────
        let currentUser = null;

        async function loadAuthState() {
            try {
                const res = await fetch('/api/auth/me', { credentials: 'include' });
                if (res.ok) {
                    currentUser = await res.json();
                    document.getElementById('auth-logged-out').classList.add('hidden');
                    document.getElementById('auth-logged-in').classList.remove('hidden');
                    document.getElementById('auth-username-text').textContent = currentUser.username;
                    if (currentUser.isAdmin) {
                        document.getElementById('auth-admin-badge').classList.remove('hidden');
                        document.getElementById('admin-scans-btn').classList.remove('hidden');
                    }
                    // Show scheduled-scan option in search form.
                    document.getElementById('repeat-section').classList.remove('hidden');
                    // Pre-fill webhook URL & signing status in settings.
                    if (currentUser.webhookURL) {
                        document.getElementById('webhook-url-input').value = currentUser.webhookURL;
                    }
                    refreshWebhookSigningUI();
                    // Load user tags.
                    loadUserTags();
                    // Start notification polling.
                    loadNotifications();
                    if (!window._notifInterval) {
                        window._notifInterval = setInterval(loadNotifications, 30000);
                    }
                    // Account security UI (2FA state + email-verification banner).
                    refreshTwoFactorUI();
                    const banner = document.getElementById('email-verify-banner');
                    if (currentUser.emailVerified === false) {
                        banner.classList.remove('hidden'); banner.classList.add('flex');
                    } else {
                        banner.classList.add('hidden'); banner.classList.remove('flex');
                    }
                } else {
                    currentUser = null;
                    document.getElementById('auth-logged-out').classList.remove('hidden');
                    document.getElementById('auth-logged-in').classList.add('hidden');
                    document.getElementById('email-verify-banner').classList.add('hidden');
                }
            } catch (e) {
                document.getElementById('auth-logged-out').classList.remove('hidden');
            }
        }

        // ─── Account security: 2FA + email verification ───────────────────────────
        function twofaMsg(text, ok) {
            const el = document.getElementById('twofa-msg');
            el.textContent = text; el.classList.remove('hidden');
            el.className = 'text-[10px] mt-1 ' + (ok ? 'text-brand-400' : 'text-red-400');
        }
        function showTwofaBlock(id) {
            ['twofa-enable-block','twofa-setup-block','twofa-recovery-block','twofa-disable-block']
                .forEach(b => document.getElementById(b).classList.add('hidden'));
            if (id) document.getElementById(id).classList.remove('hidden');
        }
        function refreshTwoFactorUI() {
            if (!currentUser) return;
            const status = document.getElementById('twofa-status');
            if (status) {
                status.replaceChildren();
                const dot = document.createElement('span');
                if (currentUser.twoFactorEnabled) {
                    dot.className = 'text-brand-400 font-semibold';
                    dot.textContent = '● Enabled';
                    status.appendChild(dot);
                    status.appendChild(document.createTextNode(' — your account is protected by 2FA.'));
                    if (typeof currentUser.recoveryCodesRemaining === 'number') {
                        const rem = document.createElement('span');
                        rem.className = 'ml-1.5 font-mono ' + (currentUser.recoveryCodesRemaining <= 2 ? 'text-amber-400 font-semibold' : 'text-slate-400');
                        rem.textContent = `(${currentUser.recoveryCodesRemaining} recovery code${currentUser.recoveryCodesRemaining === 1 ? '' : 's'} remaining)`;
                        status.appendChild(rem);
                    }
                    showTwofaBlock('twofa-disable-block');
                } else {
                    dot.className = 'text-slate-500';
                    dot.textContent = '○ Disabled';
                    status.appendChild(dot);
                    status.appendChild(document.createTextNode(' — add a second factor for stronger protection.'));
                    showTwofaBlock('twofa-enable-block');
                }
            }
            document.getElementById('pw-totp-row')?.classList.toggle('hidden', !currentUser.twoFactorEnabled);
            document.getElementById('twofa-msg')?.classList.add('hidden');
        }
        // ─── STEP-UP RE-AUTHENTICATION ────────────────────────────────────────────
        let pendingReauthResolver = null;
        function closeReauthModal(confirmed) {
            const modal = document.getElementById('reauth-modal');
            if (modal) modal.classList.add('hidden');
            const passInput = document.getElementById('reauth-password-input');
            const codeInput = document.getElementById('reauth-code-input');
            const errEl = document.getElementById('reauth-error-msg');
            if (passInput) passInput.value = '';
            if (codeInput) codeInput.value = '';
            if (errEl) { errEl.textContent = ''; errEl.classList.add('hidden'); }
            if (pendingReauthResolver) {
                const resolve = pendingReauthResolver;
                pendingReauthResolver = null;
                resolve(Boolean(confirmed));
            }
        }
        function requestStepUpReauth() {
            const modal = document.getElementById('reauth-modal');
            if (!modal) return Promise.resolve(false);
            const totpGroup = document.getElementById('reauth-totp-group');
            if (totpGroup) {
                totpGroup.classList.toggle('hidden', !(currentUser && currentUser.twoFactorEnabled));
            }
            const passkeyBtn = document.getElementById('reauth-passkey-btn');
            if (passkeyBtn) {
                passkeyBtn.classList.toggle('hidden', typeof window.PublicKeyCredential !== 'function');
            }
            modal.classList.remove('hidden');
            setTimeout(() => document.getElementById('reauth-password-input')?.focus(), 20);
            return new Promise(resolve => {
                pendingReauthResolver = resolve;
            });
        }
        document.getElementById('reauth-modal-close')?.addEventListener('click', () => closeReauthModal(false));
        document.getElementById('reauth-cancel-btn')?.addEventListener('click', () => closeReauthModal(false));
        document.getElementById('reauth-modal')?.addEventListener('click', (e) => {
            if (e.target === document.getElementById('reauth-modal')) closeReauthModal(false);
        });
        document.getElementById('reauth-form')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const password = document.getElementById('reauth-password-input')?.value || '';
            const code = document.getElementById('reauth-code-input')?.value.trim() || '';
            const errEl = document.getElementById('reauth-error-msg');
            const submitBtn = document.getElementById('reauth-submit-btn');
            if (!password) return;
            if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = 'CONFIRMING…'; }
            try {
                const payload = { password };
                if (code) payload.code = code;
                const res = await fetch('/api/auth/reauth', {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                if (res.ok) {
                    closeReauthModal(true);
                    return;
                }
                const data = await res.json().catch(() => ({}));
                const reason = String(data.reason || ('HTTP ' + res.status));
                if (/two-factor/i.test(reason)) {
                    document.getElementById('reauth-totp-group')?.classList.remove('hidden');
                }
                if (errEl) {
                    errEl.textContent = reason;
                    errEl.classList.remove('hidden');
                }
            } catch {
                if (errEl) {
                    errEl.textContent = 'Network error while confirming credentials.';
                    errEl.classList.remove('hidden');
                }
            } finally {
                if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = 'CONFIRM & CONTINUE'; }
            }
        });
        document.getElementById('reauth-passkey-btn')?.addEventListener('click', async () => {
            const btn = document.getElementById('reauth-passkey-btn');
            const errEl = document.getElementById('reauth-error-msg');
            if (!btn || typeof window.PublicKeyCredential !== 'function') return;
            btn.disabled = true;
            btn.textContent = 'Verifying…';
            if (errEl) errEl.classList.add('hidden');
            try {
                const optRes = await fetch('/api/auth/passkeys/reauth/options', {
                    method: 'POST',
                    credentials: 'include'
                });
                const opts = await optRes.json().catch(() => ({}));
                if (!optRes.ok) {
                    if (errEl) {
                        errEl.textContent = opts.reason || 'No passkeys available on this account.';
                        errEl.classList.remove('hidden');
                    }
                    return;
                }
                const publicKey = {
                    challenge: webauthnB64urlToBytes(opts.challenge),
                    rpId: opts.rpId,
                    timeout: opts.timeout || 60000,
                    userVerification: opts.userVerification || 'preferred',
                    allowCredentials: (opts.allowCredentials || []).map(d => {
                        const item = { type: 'public-key', id: webauthnB64urlToBytes(d.id) };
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
                        credentialID: webauthnBytesToB64url(cred.rawId),
                        authenticatorData: webauthnBytesToB64url(cred.response.authenticatorData),
                        clientDataJSON: webauthnBytesToB64url(cred.response.clientDataJSON),
                        signature: webauthnBytesToB64url(cred.response.signature)
                    })
                });
                if (verRes.ok) {
                    closeReauthModal(true);
                    return;
                }
                const verErr = await verRes.json().catch(() => ({}));
                if (errEl) {
                    errEl.textContent = verErr.reason || 'Passkey verification failed.';
                    errEl.classList.remove('hidden');
                }
            } catch (err) {
                if (errEl) {
                    errEl.textContent = (err && err.name === 'NotAllowedError')
                        ? 'Passkey prompt cancelled.'
                        : 'Passkey verification failed.';
                    errEl.classList.remove('hidden');
                }
            } finally {
                btn.disabled = false;
                btn.textContent = 'Use Passkey';
            }
        });

        async function fetchWithStepUp(url, options) {
            const res = await fetch(url, options);
            if (res.status !== 401 || !currentUser) return res;
            const cloned = res.clone();
            const data = await cloned.json().catch(() => ({}));
            if (!/recent authentication/i.test(String(data.reason || ''))) return res;
            const confirmed = await requestStepUpReauth();
            if (!confirmed) return res;
            return fetch(url, options);
        }

        document.getElementById('twofa-start-btn')?.addEventListener('click', async () => {
            try {
                const res = await fetchWithStepUp('/api/auth/2fa/setup', { method: 'POST', credentials: 'include' });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) return twofaMsg(data.reason || 'Setup failed.', false);
                document.getElementById('twofa-secret').textContent = data.secret;
                document.getElementById('twofa-uri').textContent = data.otpauthURI;
                const safeOtpUri = /^otpauth:\/\/totp\//i.test(String(data.otpauthURI || '')) ? data.otpauthURI : '#';
                document.getElementById('twofa-uri-link').href = safeOtpUri;
                // Render a QR from the otpauth URI using the first-party qrcode.js
                // (fully offline — no network). White padding provides the quiet zone.
                try {
                    await loadScriptOnce('/qrcode.js?v=18ae399f8118');
                    const qr = qrcode(0, 'M');
                    qr.addData(data.otpauthURI);
                    qr.make();
                    document.getElementById('twofa-qr').innerHTML = qr.createSvgTag(4, 8);
                } catch (e) {
                    document.getElementById('twofa-qr').style.display = 'none';
                }
                showTwofaBlock('twofa-setup-block');
                document.getElementById('twofa-confirm-code').focus();
            } catch { twofaMsg('Network error.', false); }
        });
        document.getElementById('twofa-cancel-btn')?.addEventListener('click', refreshTwoFactorUI);
        document.getElementById('twofa-confirm-btn')?.addEventListener('click', async () => {
            const code = document.getElementById('twofa-confirm-code').value.trim();
            try {
                const res = await fetchWithStepUp('/api/auth/2fa/enable', {
                    method: 'POST', credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ code })
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) return twofaMsg(data.reason || 'Incorrect code.', false);
                const codes = Array.isArray(data.recoveryCodes) ? data.recoveryCodes : [];
                document.getElementById('twofa-recovery-codes').textContent = codes.join('\n');
                showTwofaBlock('twofa-recovery-block');
                if (currentUser) {
                    currentUser.twoFactorEnabled = true;
                    currentUser.recoveryCodesRemaining = codes.length || 10;
                }
                document.getElementById('pw-totp-row')?.classList.remove('hidden');
            } catch { twofaMsg('Network error.', false); }
        });
        document.getElementById('twofa-recovery-done-btn')?.addEventListener('click', refreshTwoFactorUI);
        document.getElementById('twofa-regen-btn')?.addEventListener('click', async () => {
            const password = document.getElementById('twofa-disable-pass')?.value || '';
            const code = document.getElementById('twofa-disable-code')?.value.trim() || '';
            if (!password || !code) return twofaMsg('Enter your current password and a live 6-digit authenticator code to regenerate recovery codes.', false);
            try {
                const res = await fetchWithStepUp('/api/auth/2fa/recovery-codes', {
                    method: 'POST', credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password, code })
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) return twofaMsg(data.reason || 'Could not regenerate recovery codes.', false);
                document.getElementById('twofa-disable-pass').value = '';
                document.getElementById('twofa-disable-code').value = '';
                const codes = Array.isArray(data.recoveryCodes) ? data.recoveryCodes : [];
                document.getElementById('twofa-recovery-codes').textContent = codes.join('\n');
                if (currentUser) currentUser.recoveryCodesRemaining = codes.length || 10;
                showTwofaBlock('twofa-recovery-block');
                twofaMsg('✓ Fresh recovery codes generated — previous codes are now invalid.', true);
            } catch { twofaMsg('Network error.', false); }
        });
        document.getElementById('twofa-disable-btn')?.addEventListener('click', async () => {
            const password = document.getElementById('twofa-disable-pass').value;
            const code = document.getElementById('twofa-disable-code').value.trim();
            if (!password || !code) return twofaMsg('Enter your password and a current second-factor code.', false);
            try {
                const res = await fetchWithStepUp('/api/auth/2fa/disable', {
                    method: 'POST', credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password, code })
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) return twofaMsg(data.reason || 'Failed.', false);
                document.getElementById('twofa-disable-pass').value = '';
                document.getElementById('twofa-disable-code').value = '';
                if (currentUser) {
                    currentUser.twoFactorEnabled = false;
                    currentUser.recoveryCodesRemaining = null;
                }
                refreshTwoFactorUI();
            } catch { twofaMsg('Network error.', false); }
        });
        document.getElementById('resend-verify-btn')?.addEventListener('click', async () => {
            const msg = document.getElementById('resend-verify-msg');
            try {
                const res = await fetch('/api/auth/resend-verification', { method: 'POST', credentials: 'include' });
                msg.textContent = res.ok ? '✓ Sent — check your inbox.' : 'Could not send.';
            } catch { msg.textContent = 'Network error.'; }
            msg.classList.remove('hidden');
        });

        document.getElementById('logout-btn').addEventListener('click', async () => {
            await fetch('/api/auth/logout', { method: 'POST', credentials: 'include' });
            currentUser = null;
            userTags = [];
            clearInterval(window._notifInterval);
            window._notifInterval = null;
            document.getElementById('auth-logged-out').classList.remove('hidden');
            document.getElementById('auth-logged-in').classList.add('hidden');
            document.getElementById('my-scans-panel').classList.add('hidden');
            document.getElementById('settings-panel').classList.add('hidden');
            document.getElementById('repeat-section').classList.add('hidden');
        });

        document.getElementById('my-scans-toggle-btn').addEventListener('click', async () => {
            const panel = document.getElementById('my-scans-panel');
            if (!panel.classList.contains('hidden')) {
                panel.classList.add('hidden');
                return;
            }
            panel.classList.remove('hidden');
            myScansCurrentURL = '/api/my-scans';
            myScansCurrentPage = 1;
            await loadMyScans(myScansCurrentURL, 'MY SCANS');
            loadScheduledScans();
        });

        document.getElementById('close-my-scans-btn').addEventListener('click', () => {
            document.getElementById('my-scans-panel').classList.add('hidden');
        });

        document.getElementById('settings-toggle-btn').addEventListener('click', () => {
            const panel = document.getElementById('settings-panel');
            const wasHidden = panel.classList.contains('hidden');
            panel.classList.toggle('hidden');
            if (wasHidden && currentUser) {
                loadAPIKeys();
                loadPasskeys();
                loadVerifiedTargets();
                loadExportJobs();
                loadActiveSessions();
                const retSel = document.getElementById('retention-select');
                if (retSel && currentUser.retentionDays) {
                    retSel.value = String(currentUser.retentionDays);
                }
                if (currentUser) {
                    // Notification credentials are never returned by the server for security.
                    // Show "configured" placeholder when a value is already saved.
                    const discordInput = document.getElementById('discord-webhook-input');
                    const telegramTokenInput = document.getElementById('telegram-token-input');
                    const telegramChatInput = document.getElementById('telegram-chatid-input');
                    const slackInput = document.getElementById('slack-webhook-input');
                    const verboseCheck = document.getElementById('notif-verbose-alerts');
                    if (discordInput) discordInput.placeholder = currentUser.discordConfigured ? '(configured — enter new value to change)' : 'https://discord.com/api/webhooks/...';
                    if (telegramTokenInput) telegramTokenInput.placeholder = currentUser.telegramConfigured ? '(configured — enter new value to change)' : 'bot token';
                    if (telegramChatInput) telegramChatInput.value = currentUser.telegramChatID || '';
                    if (slackInput) slackInput.placeholder = currentUser.slackConfigured ? '(configured — enter new value to change)' : 'https://hooks.slack.com/services/...';
                    if (verboseCheck) verboseCheck.checked = Boolean(currentUser.verboseAlerts);
                }
            }
        });

        // ─── PASSWORD ROTATION & ACTIVE SESSIONS ─────────────────────────────────
        function passwordChangeMsg(text, cls) {
            const el = document.getElementById('change-password-msg');
            if (!el) return;
            el.textContent = text;
            el.className = 'text-[10px] mt-1 ' + (cls || 'text-slate-400');
            el.classList.toggle('hidden', !text);
        }

        function evaluatePasswordHint(pw) {
            const bytes = new TextEncoder().encode(pw || '').length;
            if (!bytes) return { text: '', cls: 'text-slate-500' };
            if (bytes < 8) return { text: 'Too short (min 8 characters)', cls: 'text-red-400' };
            if (bytes > 72) return { text: 'Too long (max 72 UTF-8 bytes)', cls: 'text-red-400' };
            let classes = 0;
            if (/[a-z]/.test(pw)) classes++;
            if (/[A-Z]/.test(pw)) classes++;
            if (/[0-9]/.test(pw)) classes++;
            if (/[^A-Za-z0-9]/.test(pw)) classes++;
            if (bytes >= 14 && classes >= 3) return { text: 'Strong passphrase', cls: 'text-green-400' };
            if (bytes >= 10 && classes >= 2) return { text: 'Good strength', cls: 'text-brand-400' };
            return { text: 'Add mixed case, numbers, or symbols', cls: 'text-amber-400' };
        }

        document.getElementById('pw-new-input')?.addEventListener('input', (e) => {
            const hintEl = document.getElementById('pw-strength-hint');
            if (!hintEl) return;
            const res = evaluatePasswordHint(e.target.value);
            hintEl.textContent = res.text;
            hintEl.className = 'text-[10px] ' + res.cls;
        });

        document.getElementById('change-password-form')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const currentPassword = document.getElementById('pw-current-input')?.value || '';
            const newPassword = document.getElementById('pw-new-input')?.value || '';
            const code = document.getElementById('pw-totp-input')?.value.trim() || '';
            const btn = document.getElementById('change-password-btn');
            if (!currentPassword || !newPassword) {
                passwordChangeMsg('Enter both your current password and a new password.', 'text-red-400');
                return;
            }
            if (btn) { btn.disabled = true; btn.textContent = 'Updating…'; }
            try {
                const payload = { currentPassword, newPassword };
                if (code) payload.code = code;
                const res = await fetchWithStepUp('/api/auth/password', {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const data = await res.json().catch(() => ({}));
                if (!res.ok) {
                    passwordChangeMsg(String(data.reason || ('HTTP ' + res.status)), 'text-red-400');
                    return;
                }
                currentUser = data;
                document.getElementById('pw-current-input').value = '';
                document.getElementById('pw-new-input').value = '';
                if (document.getElementById('pw-totp-input')) document.getElementById('pw-totp-input').value = '';
                if (document.getElementById('pw-strength-hint')) document.getElementById('pw-strength-hint').textContent = '';
                passwordChangeMsg('✓ Password updated, current session rotated, and other devices signed out.', 'text-green-400');
                loadActiveSessions();
            } catch {
                passwordChangeMsg('Network error while updating password.', 'text-red-400');
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = 'Update Password'; }
            }
        });

        async function loadActiveSessions() {
            const list = document.getElementById('active-sessions-list');
            if (!list) return;
            if (!currentUser) {
                list.textContent = 'Sign in to view active sessions.';
                return;
            }
            list.textContent = 'Loading active sessions…';
            try {
                const res = await fetch('/api/auth/sessions', { credentials: 'include' });
                if (!res.ok) {
                    list.textContent = 'Could not load active sessions.';
                    return;
                }
                const sessions = await res.json();
                list.replaceChildren();
                if (!Array.isArray(sessions) || !sessions.length) {
                    list.textContent = 'No active sessions reported.';
                    return;
                }
                sessions.forEach(sess => {
                    const row = document.createElement('div');
                    row.className = 'flex flex-wrap items-center justify-between gap-2 bg-dark-900 border border-dark-700 rounded-sm px-2.5 py-1.5 js-session-row';
                    const left = document.createElement('div');
                    left.className = 'min-w-0 flex flex-col';
                    const top = document.createElement('div');
                    top.className = 'flex flex-wrap items-center gap-1.5';
                    const idChip = document.createElement('span');
                    idChip.className = 'font-mono text-[11px] text-slate-200';
                    const shortID = String(sess.id || '').slice(0, 8);
                    idChip.textContent = 'Session ' + (shortID || '—');
                    top.appendChild(idChip);
                    if (sess.isCurrent) {
                        const badge = document.createElement('span');
                        badge.className = 'text-[9px] uppercase font-bold px-1.5 py-0.5 rounded-sm bg-brand-600 text-white';
                        badge.textContent = 'This device';
                        top.appendChild(badge);
                    }
                    if (sess.isRecentAuth) {
                        const stepBadge = document.createElement('span');
                        stepBadge.className = 'text-[9px] font-mono px-1.5 py-0.5 rounded-sm bg-dark-800 border border-dark-600 text-green-400';
                        stepBadge.textContent = 'step-up active';
                        top.appendChild(stepBadge);
                    }
                    const meta = document.createElement('span');
                    meta.className = 'text-[10px] text-slate-500';
                    meta.textContent = `Started ${timeAgo(sess.startedAt) || 'recently'} · Active ${timeAgo(sess.lastSeenAt) || 'just now'}`;
                    left.append(top, meta);
                    row.appendChild(left);

                    if (!sess.isCurrent && sess.id) {
                        const revBtn = document.createElement('button');
                        revBtn.type = 'button';
                        revBtn.className = 'min-h-6 text-[10px] px-2.5 py-0.5 rounded-sm bg-red-700 hover:bg-red-600 text-white font-semibold shrink-0';
                        revBtn.textContent = 'Revoke';
                        revBtn.setAttribute('aria-label', 'Revoke session ' + shortID);
                        revBtn.addEventListener('click', async () => {
                            revBtn.disabled = true;
                            try {
                                const delRes = await fetchWithStepUp('/api/auth/sessions/' + encodeURIComponent(String(sess.id)), {
                                    method: 'DELETE',
                                    credentials: 'include'
                                });
                                if (!delRes.ok) {
                                    showToast(await apiReason(delRes), 'error');
                                    revBtn.disabled = false;
                                    return;
                                }
                                showToast('✓ Session revoked.');
                                loadActiveSessions();
                            } catch {
                                showToast('Network error while revoking session.', 'error');
                                revBtn.disabled = false;
                            }
                        });
                        row.appendChild(revBtn);
                    }
                    list.appendChild(row);
                });
            } catch {
                list.textContent = 'Could not load active sessions.';
            }
        }

        document.getElementById('refresh-sessions-btn')?.addEventListener('click', loadActiveSessions);
        document.getElementById('revoke-other-sessions-btn')?.addEventListener('click', async () => {
            const btn = document.getElementById('revoke-other-sessions-btn');
            if (btn) btn.disabled = true;
            try {
                const res = await fetchWithStepUp('/api/auth/sessions/revoke-others', {
                    method: 'POST',
                    credentials: 'include'
                });
                if (!res.ok) {
                    showToast(await apiReason(res), 'error');
                    return;
                }
                const data = await res.json().catch(() => ({}));
                const n = Number(data.revokedCount) || 0;
                showToast(n > 0 ? `✓ Signed out ${n} other session${n === 1 ? '' : 's'}.` : '✓ No other active sessions found.');
                loadActiveSessions();
            } catch {
                showToast('Network error while revoking sessions.', 'error');
            } finally {
                if (btn) btn.disabled = false;
            }
        });

        document.getElementById('close-settings-btn').addEventListener('click', () => {
            document.getElementById('settings-panel').classList.add('hidden');
        });

        document.getElementById('save-webhook-btn').addEventListener('click', async () => {
            const url = document.getElementById('webhook-url-input').value.trim();
            const msg = document.getElementById('webhook-save-msg');
            try {
                const res = await fetchWithStepUp('/api/auth/webhook', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify({ webhookURL: url || null })
                });
                if (res.ok) {
                    msg.textContent = '✓ Saved';
                    msg.className = 'text-[10px] mt-1 text-green-400';
                } else {
                    msg.textContent = '✗ Failed';
                    msg.className = 'text-[10px] mt-1 text-red-400';
                }
            } catch {
                msg.textContent = '✗ Error';
                msg.className = 'text-[10px] mt-1 text-red-400';
            }
            msg.classList.remove('hidden');
            setTimeout(() => msg.classList.add('hidden'), 3000);
        });

        function refreshWebhookSigningUI() {
            const statusEl = document.getElementById('webhook-signing-status');
            const revokeBtn = document.getElementById('revoke-webhook-secret-btn');
            if (!statusEl || !currentUser) return;
            if (currentUser.webhookSigningConfigured) {
                let text = 'HMAC-SHA256 signing: active';
                if (currentUser.webhookSigningGraceUntil) {
                    const until = new Date(currentUser.webhookSigningGraceUntil * 1000).toLocaleString();
                    text += ' (previous key grace until ' + until + ')';
                }
                statusEl.textContent = text;
                statusEl.className = 'text-[10px] text-green-400';
                if (revokeBtn) revokeBtn.classList.remove('hidden');
            } else {
                statusEl.textContent = 'HMAC-SHA256 signing: not configured';
                statusEl.className = 'text-[10px] text-slate-400';
                if (revokeBtn) revokeBtn.classList.add('hidden');
            }
        }

        document.getElementById('rotate-webhook-secret-btn')?.addEventListener('click', async () => {
            const msg = document.getElementById('webhook-secret-msg');
            const banner = document.getElementById('webhook-secret-created-banner');
            const valueEl = document.getElementById('webhook-secret-created-value');
            try {
                const res = await fetchWithStepUp('/api/auth/webhook/secret/rotate', {
                    method: 'POST',
                    credentials: 'include'
                });
                if (!res.ok) {
                    const err = await res.json().catch(() => ({}));
                    if (msg) {
                        msg.textContent = err.reason || 'Failed to generate signing secret.';
                        msg.className = 'text-[10px] mt-1 text-red-400';
                        msg.classList.remove('hidden');
                    }
                    return;
                }
                const data = await res.json();
                if (currentUser) {
                    currentUser.webhookSigningConfigured = true;
                    currentUser.webhookSigningGraceUntil = data.graceUntil || null;
                    refreshWebhookSigningUI();
                }
                if (valueEl && banner) {
                    valueEl.textContent = data.secret;
                    banner.classList.remove('hidden');
                }
                if (msg) {
                    msg.textContent = data.graceUntil
                        ? 'Secret rotated. Previous secret remains accepted for 24 hours.'
                        : 'Webhook signing secret generated.';
                    msg.className = 'text-[10px] mt-1 text-green-400';
                    msg.classList.remove('hidden');
                }
            } catch {
                if (msg) {
                    msg.textContent = 'Network error while rotating signing secret.';
                    msg.className = 'text-[10px] mt-1 text-red-400';
                    msg.classList.remove('hidden');
                }
            }
        });

        document.getElementById('webhook-secret-copy-btn')?.addEventListener('click', async () => {
            const val = document.getElementById('webhook-secret-created-value')?.textContent || '';
            if (!val) return;
            try {
                await navigator.clipboard.writeText(val);
                const btn = document.getElementById('webhook-secret-copy-btn');
                if (btn) {
                    btn.textContent = 'Copied';
                    setTimeout(() => { btn.textContent = 'Copy'; }, 2000);
                }
            } catch {}
        });

        document.getElementById('webhook-secret-dismiss-btn')?.addEventListener('click', () => {
            const banner = document.getElementById('webhook-secret-created-banner');
            const val = document.getElementById('webhook-secret-created-value');
            if (val) val.textContent = '';
            if (banner) banner.classList.add('hidden');
        });

        document.getElementById('revoke-webhook-secret-btn')?.addEventListener('click', async () => {
            const msg = document.getElementById('webhook-secret-msg');
            try {
                const res = await fetchWithStepUp('/api/auth/webhook/secret', {
                    method: 'DELETE',
                    credentials: 'include'
                });
                if (res.ok) {
                    if (currentUser) {
                        currentUser.webhookSigningConfigured = false;
                        currentUser.webhookSigningGraceUntil = null;
                        refreshWebhookSigningUI();
                    }
                    document.getElementById('webhook-secret-created-banner')?.classList.add('hidden');
                    if (msg) {
                        msg.textContent = 'Webhook signing secret revoked.';
                        msg.className = 'text-[10px] mt-1 text-slate-400';
                        msg.classList.remove('hidden');
                    }
                }
            } catch {}
        });

        // ─── D3: NOTIFICATION CHANNEL SETTINGS ───────────────────────────────────
        document.getElementById('save-notification-settings-btn').addEventListener('click', async () => {
            const btn = document.getElementById('save-notification-settings-btn');
            const msg = document.getElementById('notif-settings-msg');
            btn.textContent = 'Saving…';
            btn.disabled = true;
            try {
                const body = {
                    discordWebhookURL: document.getElementById('discord-webhook-input').value.trim() || null,
                    telegramBotToken:  document.getElementById('telegram-token-input').value.trim() || null,
                    telegramChatID:    document.getElementById('telegram-chatid-input').value.trim() || null,
                    slackWebhookURL:   document.getElementById('slack-webhook-input').value.trim() || null,
                    verboseAlerts:     Boolean(document.getElementById('notif-verbose-alerts')?.checked),
                };
                const resp = await fetchWithStepUp('/api/auth/settings', {
                    method: 'PATCH',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify(body)
                });
                if (!resp.ok) throw new Error('HTTP ' + resp.status);
                const user = await resp.json();
                currentUser = user;
                msg.textContent = '✓ Saved';
                msg.className = 'text-[10px] mt-1 text-green-400';
                msg.classList.remove('hidden');
                setTimeout(() => msg.classList.add('hidden'), 2500);
            } catch(err) {
                msg.textContent = '✗ Failed: ' + err.message;
                msg.className = 'text-[10px] mt-1 text-red-400';
                msg.classList.remove('hidden');
            } finally {
                btn.textContent = 'Save Channels';
                btn.disabled = false;
            }
        });
        // Asks the server to read, with the saved bot token, which chats wrote to
        // the bot; one chat is saved at once, several are listed to pick from.
        document.getElementById('telegram-detect-btn').addEventListener('click', async () => {
            const btn = document.getElementById('telegram-detect-btn');
            const msg = document.getElementById('notif-settings-msg');
            const field = document.getElementById('telegram-chatid-input');
            btn.textContent = 'Detecting…';
            btn.disabled = true;
            try {
                const resp = await fetchWithStepUp('/api/auth/notifications/telegram/detect', { method: 'POST', credentials: 'include' });
                const data = await resp.json().catch(() => ({}));
                if (!resp.ok) throw new Error(String(data.reason || ('HTTP ' + resp.status)));
                const chats = Array.isArray(data.chats) ? data.chats : [];
                if (data.saved) {
                    field.value = String(data.saved);
                    msg.textContent = '✓ Chat ' + String(chats[0] && chats[0].name || data.saved) + ' saved';
                } else {
                    field.value = String(chats[0] && chats[0].id || '');
                    msg.textContent = 'Several chats found — the latest is filled in; Save to keep it: '
                        + chats.slice(0, 5).map(c => String(c.name || c.id) + ' (' + String(c.id) + ')').join(', ');
                }
                msg.className = 'text-[10px] mt-1 text-green-400';
            } catch (err) {
                msg.textContent = '✗ ' + err.message;
                msg.className = 'text-[10px] mt-1 text-red-400';
            } finally {
                msg.classList.remove('hidden');
                btn.textContent = 'Detect';
                btn.disabled = false;
            }
        });

        document.getElementById('test-notification-btn').addEventListener('click', async () => {
            const btn = document.getElementById('test-notification-btn');
            btn.textContent = 'Sending…';
            btn.disabled = true;
            try {
                const resp = await fetch('/api/auth/notifications/test', {
                    method: 'POST',
                    credentials: 'include'
                });
                const msg = document.getElementById('notif-settings-msg');
                const result = await resp.json().catch(() => null);
                if (!result) throw new Error('Invalid server response');
                const succeeded = result.succeeded || [];
                const failed = result.failed || [];
                const skipped = result.skipped || [];
                const parts = [];
                if (succeeded.length) parts.push('delivered: ' + succeeded.join(', '));
                if (failed.length) parts.push('failed: ' + failed.join(', '));
                if (skipped.length) parts.push('not configured: ' + skipped.join(', '));
                msg.textContent = (failed.length ? '⚠ ' : succeeded.length ? '✓ ' : '✗ ') + parts.join(' · ');
                msg.className = 'text-[10px] mt-1 ' + (failed.length ? 'text-amber-400' : succeeded.length ? 'text-green-400' : 'text-red-400');
                msg.classList.remove('hidden');
                setTimeout(() => msg.classList.add('hidden'), 2500);
            } catch(err) {
                alert('Test failed: ' + err.message);
            } finally {
                btn.textContent = 'Test';
                btn.disabled = false;
            }
        });

        document.getElementById('create-tag-btn').addEventListener('click', async () => {
            const name = document.getElementById('new-tag-name').value.trim();
            const colour = document.getElementById('new-tag-colour').value;
            if (!name) return;
            const res = await fetch('/api/tags', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify({ name, colour })
            });
            if (res.ok) {
                document.getElementById('new-tag-name').value = '';
                loadUserTags();
            }
        });

        document.getElementById('refresh-scheduled-btn').addEventListener('click', loadScheduledScans);

        document.getElementById('admin-scans-btn').addEventListener('click', async () => {
            myScansCurrentURL = '/api/admin/scans';
            myScansCurrentPage = 1;
            await loadMyScans(myScansCurrentURL, 'ALL SCANS (ADMIN)');
        });

        let myScansCurrentURL = '/api/my-scans';
        let myScansCurrentPage = 1;
        let myScansCurrentPages = 1;
        let myScansCurrentTitle = 'MY SCANS';
        let userTags = [];
        let scanTagsData = {};

        document.getElementById('my-scans-search').addEventListener('input', () => {
            myScansCurrentPage = 1;
            loadMyScans(myScansCurrentURL, myScansCurrentTitle);
        });

        document.getElementById('tag-filter').addEventListener('change', () => {
            myScansCurrentPage = 1;
            loadMyScans(myScansCurrentURL, myScansCurrentTitle);
        });

        document.getElementById('my-scans-prev').addEventListener('click', () => {
            if (myScansCurrentPage > 1) {
                myScansCurrentPage--;
                loadMyScans(myScansCurrentURL, myScansCurrentTitle);
            }
        });

        document.getElementById('my-scans-next').addEventListener('click', () => {
            if (myScansCurrentPage < myScansCurrentPages) {
                myScansCurrentPage++;
                loadMyScans(myScansCurrentURL, myScansCurrentTitle);
            }
        });

        async function loadMyScans(url, title) {
            myScansCurrentURL = url;
            myScansCurrentTitle = title;
            document.getElementById('my-scans-title').textContent = title;
            const list = document.getElementById('my-scans-list');
            list.innerHTML = '<p class="text-slate-500 text-xs">Loading...</p>';
            const q = document.getElementById('my-scans-search').value.trim();
            const tagFilter = document.getElementById('tag-filter').value;
            let fetchURL = url + '?page=' + myScansCurrentPage + '&limit=20' + (q ? '&q=' + encodeURIComponent(q) : '');
            // Apply client-side tag filter by fetching tags per scan after render.
            try {
                const res = await fetch(fetchURL, { credentials: 'include' });
                if (!res.ok) { list.innerHTML = '<p class="text-red-400 text-xs">Failed to load.</p>'; return; }
                const data = await res.json();
                let items = data.items || [];

                // Apply tag filter client-side (only for own scans).
                if (tagFilter && url === '/api/my-scans') {
                    const taggedScanIDs = new Set();
                    try {
                        const tRes = await fetch('/api/tags/' + encodeURIComponent(tagFilter) + '/scans', { credentials: 'include' });
                        if (tRes.ok) { const ids = await tRes.json(); ids.forEach(id => taggedScanIDs.add(id)); }
                    } catch {}
                    items = items.filter(s => taggedScanIDs.has(s.scanID));
                }

                myScansCurrentPages = data.pages || 1;

                // Update pagination
                const paginationEl = document.getElementById('my-scans-pagination');
                const pageInfo = document.getElementById('my-scans-page-info');
                const prevBtn = document.getElementById('my-scans-prev');
                const nextBtn = document.getElementById('my-scans-next');
                if (data.pages > 1 || data.total > 0) {
                    paginationEl.classList.remove('hidden');
                    pageInfo.textContent = 'Page ' + myScansCurrentPage + ' of ' + myScansCurrentPages + ' (' + data.total + ' total)';
                    prevBtn.disabled = myScansCurrentPage <= 1;
                    nextBtn.disabled = myScansCurrentPage >= myScansCurrentPages;
                } else {
                    paginationEl.classList.add('hidden');
                }

                if (!items.length) { list.innerHTML = '<p class="text-slate-500 text-xs">No scans yet.</p>'; return; }
                list.innerHTML = '';
                items.forEach((s, idx) => {
                    let prevSameTarget = null;
                    if (s.status === 'completed' && typeof s.riskScore === 'number' && s.input) {
                        const norm = String(s.input).toLowerCase();
                        for (let j = idx + 1; j < items.length; j++) {
                            const cand = items[j];
                            if (cand.status === 'completed' && typeof cand.riskScore === 'number' && String(cand.input || '').toLowerCase() === norm) {
                                prevSameTarget = cand;
                                break;
                            }
                        }
                    }
                    const date = s.createdAt ? new Date(s.createdAt * 1000).toLocaleString() : '—';
                    const statusColor = s.status === 'completed' ? 'text-green-400' : s.status === 'failed' ? 'text-red-400' : 'text-yellow-400';
                    const riskColors = { Low: 'text-green-400 border-green-800', Medium: 'text-yellow-400 border-yellow-800', High: 'text-orange-400 border-orange-800', Critical: 'text-red-500 border-red-800' };
                    const riskCls = (s.status === 'completed' && s.riskLevel) ? (riskColors[s.riskLevel] || 'text-slate-400 border-slate-700') : null;
                    const wrapper = document.createElement('div');
                    wrapper.id = 'scan-card-' + s.scanID;
                    wrapper.className = 'bg-dark-900 rounded border border-dark-700';
                    const div = document.createElement('div');
                    div.className = 'flex flex-wrap sm:flex-nowrap items-center justify-between px-3 py-2 gap-2';
                    const inputEl = document.createElement('span');
                    inputEl.className = 'text-slate-300 font-mono text-xs flex-grow truncate';
                    inputEl.textContent = s.input || '';
                    const statusEl = document.createElement('span');
                    statusEl.className = 'text-[10px] ' + statusColor + ' uppercase flex-shrink-0';
                    statusEl.textContent = s.status;
                    const hitsEl = document.createElement('span');
                    hitsEl.className = 'text-[10px] text-brand-500 flex-shrink-0';
                    hitsEl.textContent = (s.resultCount || 0) + ' hit' + (s.resultCount !== 1 ? 's' : '');
                    const dateEl = document.createElement('span');
                    dateEl.className = 'text-[10px] text-slate-600 flex-shrink-0';
                    dateEl.textContent = date;
                    div.appendChild(inputEl);
                    if (riskCls) {
                        const riskEl = document.createElement('span');
                        riskEl.className = `text-[10px] border rounded px-1 flex-shrink-0 ${riskCls}`;
                        riskEl.textContent = s.riskLevel + ' ' + s.riskScore;
                        div.appendChild(riskEl);
                        if (prevSameTarget) {
                            const rDelta = Number(s.riskScore) - Number(prevSameTarget.riskScore);
                            const trendEl = document.createElement('span');
                            trendEl.className = 'text-[10px] font-mono px-1 rounded flex-shrink-0 ' + (
                                rDelta > 0 ? 'text-red-400' : rDelta < 0 ? 'text-brand-400' : 'text-slate-400'
                            );
                            trendEl.textContent = rDelta > 0 ? ('↑+' + rDelta) : rDelta < 0 ? ('↓−' + Math.abs(rDelta)) : '=0';
                            trendEl.title = 'Risk delta vs previous scan on this page';
                            div.appendChild(trendEl);
                        }
                    }
                    div.appendChild(statusEl);
                    div.appendChild(hitsEl);
                    div.appendChild(dateEl);
                    if (s.scanID) {
                        const viewBtn = document.createElement('button');
                        viewBtn.className = 'text-[10px] text-brand-400 hover:text-brand-300 flex-shrink-0 underline';
                        viewBtn.textContent = 'VIEW';
                        viewBtn.addEventListener('click', () => loadScanByID(s.scanID));
                        div.appendChild(viewBtn);
                        if (s.status === 'completed') {
                            const pdfBtn = document.createElement('a');
                            pdfBtn.className = 'text-[10px] text-slate-400 hover:text-slate-200 flex-shrink-0 underline';
                            pdfBtn.textContent = 'PDF';
                            pdfBtn.href = '/api/report/' + encodeURIComponent(s.scanID);
                            pdfBtn.target = '_blank';
                            pdfBtn.rel = 'noopener noreferrer';
                            div.appendChild(pdfBtn);
                            const jsonBtn = document.createElement('a');
                            jsonBtn.className = 'text-[10px] text-slate-400 hover:text-slate-200 flex-shrink-0 underline';
                            jsonBtn.textContent = 'JSON';
                            jsonBtn.href = '/api/export/' + encodeURIComponent(s.scanID);
                            jsonBtn.download = '';
                            div.appendChild(jsonBtn);
                            if (currentUser) {
                                const tagBtn = document.createElement('button');
                                tagBtn.className = 'text-[10px] text-slate-400 hover:text-brand-400 flex-shrink-0';
                                tagBtn.textContent = '🏷';
                                tagBtn.title = 'Manage tags';
                                tagBtn.addEventListener('click', () => openTagDropdown(s.scanID, tagBtn));
                                div.appendChild(tagBtn);

                                // Compare button for diff
                                const cmpBtn = document.createElement('button');
                                cmpBtn.className = 'text-[10px] flex-shrink-0 px-1.5 py-0.5 rounded border transition-colors';
                                const updateCmpBtn = () => {
                                    if (diffSelectA && diffSelectA.scanID === s.scanID) {
                                        cmpBtn.textContent = '✕ A';
                                        cmpBtn.className = 'text-[10px] flex-shrink-0 px-1.5 py-0.5 rounded border transition-colors border-brand-500/60 text-brand-400';
                                    } else if (diffSelectA) {
                                        cmpBtn.textContent = 'vs B';
                                        cmpBtn.className = 'text-[10px] flex-shrink-0 px-1.5 py-0.5 rounded border transition-colors border-green-600/60 text-green-400';
                                    } else {
                                        cmpBtn.textContent = '⇄';
                                        cmpBtn.className = 'text-[10px] flex-shrink-0 px-1.5 py-0.5 rounded border transition-colors border-dark-600 text-slate-500 hover:text-brand-400 hover:border-brand-500/50';
                                    }
                                };
                                updateCmpBtn();
                                cmpBtn.title = 'Compare (diff) with another scan';
                                cmpBtn.addEventListener('click', () => {
                                    if (diffSelectA && diffSelectA.scanID === s.scanID) {
                                        diffSelectA = null;
                                        // Reset all compare buttons
                                        document.querySelectorAll('[data-cmp-btn]').forEach(b => {
                                            b.textContent = '⇄';
                                            b.className = 'text-[10px] flex-shrink-0 px-1.5 py-0.5 rounded border transition-colors border-dark-600 text-slate-500 hover:text-brand-400 hover:border-brand-500/50';
                                        });
                                    } else if (diffSelectA) {
                                        openDiffModal(diffSelectA.scanID, s.scanID);
                                        diffSelectA = null;
                                        document.querySelectorAll('[data-cmp-btn]').forEach(b => {
                                            b.textContent = '⇄';
                                            b.className = 'text-[10px] flex-shrink-0 px-1.5 py-0.5 rounded border transition-colors border-dark-600 text-slate-500 hover:text-brand-400 hover:border-brand-500/50';
                                        });
                                    } else {
                                        diffSelectA = { scanID: s.scanID };
                                        document.querySelectorAll('[data-cmp-btn]').forEach(b => {
                                            if (b.dataset.cmpBtn === String(s.scanID)) {
                                                b.textContent = '✕ A';
                                                b.className = 'text-[10px] flex-shrink-0 px-1.5 py-0.5 rounded border transition-colors border-brand-500/60 text-brand-400';
                                            } else {
                                                b.textContent = 'vs B';
                                                b.className = 'text-[10px] flex-shrink-0 px-1.5 py-0.5 rounded border transition-colors border-green-600/60 text-green-400';
                                            }
                                        });
                                    }
                                });
                                cmpBtn.dataset.cmpBtn = s.scanID;
                                div.appendChild(cmpBtn);
                            }
                        }
                    }
                    wrapper.appendChild(div);
                    // Tag display row
                    const tagContainer = document.createElement('div');
                    tagContainer.id = 'tags-' + s.scanID;
                    tagContainer.className = 'tag-container flex gap-1 flex-wrap px-3 pb-2';
                    wrapper.appendChild(tagContainer);
                    list.appendChild(wrapper);
                    // Load tags for this scan.
                    if (s.scanID && currentUser) loadScanTags(s.scanID);
                });
            } catch(e) {
                list.innerHTML = '<p class="text-red-400 text-xs">Error loading scans.</p>';
            }
        }

        // ─── TAGS ─────────────────────────────────────────────────────────────────
        async function loadUserTags() {
            try {
                const res = await fetch('/api/tags', { credentials: 'include' });
                if (!res.ok) return;
                userTags = await res.json();
                const sel = document.getElementById('tag-filter');
                sel.innerHTML = '<option value="">All tags</option>';
                userTags.forEach(t => {
                    const opt = document.createElement('option');
                    opt.value = t.id;
                    opt.textContent = t.name;
                    sel.appendChild(opt);
                });
                renderTagsList();
            } catch {}
        }

        function safeTagColour(c) {
            return /^#[0-9a-fA-F]{6}$/.test(String(c || '')) ? String(c) : '#10b981';
        }

        function renderTagsList() {
            const container = document.getElementById('tags-list');
            if (!container) return;
            container.innerHTML = '';
            if (!userTags.length) { container.textContent = 'No tags yet.'; return; }
            userTags.forEach(t => {
                const chip = document.createElement('span');
                chip.className = 'flex items-center gap-1 px-2 py-0.5 rounded text-[10px] text-white';
                chip.style.background = safeTagColour(t.colour);
                chip.textContent = t.name;
                const del = document.createElement('button');
                del.textContent = '×';
                del.className = 'ml-1 opacity-70 hover:opacity-100';
                del.addEventListener('click', async () => {
                    await fetch('/api/tags/' + encodeURIComponent(t.id), { method: 'DELETE', credentials: 'include' });
                    loadUserTags();
                });
                chip.appendChild(del);
                container.appendChild(chip);
            });
        }

        async function loadScanTags(scanID) {
            try {
                const res = await fetch('/api/scans/' + encodeURIComponent(scanID) + '/tags', { credentials: 'include' });
                if (!res.ok) return;
                const tags = await res.json();
                scanTagsData[scanID] = tags;
                renderScanTags(scanID);
            } catch {}
        }

        function renderScanTags(scanID) {
            const container = document.getElementById('tags-' + scanID);
            if (!container) return;
            container.innerHTML = '';
            (scanTagsData[scanID] || []).forEach(t => {
                const chip = document.createElement('span');
                chip.className = 'px-1.5 py-0.5 rounded text-[9px] text-white';
                chip.style.background = safeTagColour(t.colour);
                chip.textContent = t.name;
                container.appendChild(chip);
            });
        }

        function openTagDropdown(scanID, anchor) {
            closeAllTagDropdowns();
            const dropdown = document.createElement('div');
            dropdown.id = 'tag-dropdown';
            dropdown.className = 'absolute z-50 bg-dark-800 border border-dark-700 rounded shadow-xl p-2 min-w-[140px] text-xs';
            dropdown.style.cssText = 'position:fixed;';
            const rect = anchor.getBoundingClientRect();
            dropdown.style.top = (rect.bottom + 4) + 'px';
            dropdown.style.left = Math.max(8, Math.min(rect.left, window.innerWidth - 164)) + 'px';
            const applied = new Set((scanTagsData[scanID] || []).map(t => t.id));
            if (!userTags.length) {
                dropdown.innerHTML = '<p class="text-slate-500">No tags. Create in Settings.</p>';
            } else {
                userTags.forEach(t => {
                    const row = document.createElement('div');
                    row.className = 'flex items-center gap-1.5 cursor-pointer hover:bg-dark-700 rounded px-1 py-0.5 select-none';
                    const dot = document.createElement('span');
                    dot.className = 'w-2 h-2 rounded-full flex-shrink-0';
                    dot.style.background = safeTagColour(t.colour);
                    const lbl = document.createElement('span');
                    lbl.textContent = t.name;
                    lbl.className = applied.has(t.id) ? 'text-white font-bold' : 'text-slate-300';
                    row.appendChild(dot);
                    row.appendChild(lbl);
                    if (applied.has(t.id)) {
                        const check = document.createElement('span');
                        check.textContent = '✓';
                        check.className = 'ml-auto text-green-400';
                        row.appendChild(check);
                    }
                    row.addEventListener('click', async () => {
                        if (applied.has(t.id)) {
                            await fetch('/api/scans/' + encodeURIComponent(scanID) + '/tags/' + encodeURIComponent(t.id), { method: 'DELETE', credentials: 'include' });
                        } else {
                            await fetch('/api/scans/' + encodeURIComponent(scanID) + '/tags/' + encodeURIComponent(t.id), { method: 'POST', credentials: 'include' });
                        }
                        await loadScanTags(scanID);
                        closeAllTagDropdowns();
                    });
                    dropdown.appendChild(row);
                });
            }
            document.body.appendChild(dropdown);
            setTimeout(() => document.addEventListener('click', closeAllTagDropdowns, { once: true }), 0);
        }

        function closeAllTagDropdowns() {
            const d = document.getElementById('tag-dropdown');
            if (d) d.remove();
        }

        // ─── SCHEDULED SCANS ──────────────────────────────────────────────────────
        function summarizeAlertPolicy(policy) {
            if (!policy) return 'Any new';
            const parts = [];
            if (policy.minRiskScore != null) parts.push('Risk ≥ ' + policy.minRiskScore);
            if (policy.alertOnAnyNew) {
                parts.push('Any new');
            } else {
                if (policy.alertOnNewPort) parts.push('Ports');
                if (policy.alertOnNewCVE) parts.push('CVEs');
                if (policy.alertOnNewBreach) parts.push('Breaches');
            }
            return parts.length ? parts.join(' · ') : 'Urgent fixes';
        }

        async function loadScheduledScans() {
            const el = document.getElementById('scheduled-scans-list');
            if (!el || !currentUser) return;
            el.textContent = 'Loading…';
            try {
                const res = await fetch('/api/scheduled-scans', { credentials: 'include' });
                if (!res.ok) { el.textContent = 'Failed to load.'; return; }
                const items = await res.json();
                if (!items.length) { el.textContent = 'No scheduled scans.'; return; }
                el.textContent = '';
                items.forEach(ss => {
                    const wrap = document.createElement('div');
                    wrap.className = 'bg-dark-900 rounded px-2 py-1.5 border border-dark-700 text-[10px] flex flex-col gap-1.5';

                    const row = document.createElement('div');
                    row.className = 'flex flex-wrap items-center gap-2';
                    const input = document.createElement('span');
                    input.className = 'font-mono text-slate-300 flex-grow truncate';
                    input.textContent = ss.input;
                    const intv = document.createElement('span');
                    intv.className = 'text-slate-500';
                    intv.textContent = ss.interval;
                    const policyBadge = document.createElement('span');
                    policyBadge.className = 'text-[9px] px-1.5 py-0.5 rounded bg-dark-800 border border-dark-700 text-slate-400';
                    policyBadge.textContent = summarizeAlertPolicy(ss.alertPolicy);
                    const policyBtn = document.createElement('button');
                    policyBtn.type = 'button';
                    policyBtn.className = 'text-brand-400 hover:text-brand-300';
                    policyBtn.textContent = 'Policy';
                    const toggle = document.createElement('button');
                    toggle.type = 'button';
                    toggle.className = ss.isActive ? 'text-green-400 hover:text-yellow-400' : 'text-slate-600 hover:text-green-400';
                    toggle.textContent = ss.isActive ? '● ON' : '○ OFF';
                    toggle.addEventListener('click', async () => {
                        await fetch('/api/scheduled-scans/' + encodeURIComponent(ss.id) + '/toggle', { method: 'PATCH', credentials: 'include' });
                        loadScheduledScans();
                    });
                    const del = document.createElement('button');
                    del.type = 'button';
                    del.className = 'text-slate-600 hover:text-red-400';
                    del.setAttribute('aria-label', 'Delete scheduled scan');
                    del.textContent = '✕';
                    del.addEventListener('click', async () => {
                        await fetch('/api/scheduled-scans/' + encodeURIComponent(ss.id), { method: 'DELETE', credentials: 'include' });
                        loadScheduledScans();
                    });
                    row.append(input, intv, policyBadge, policyBtn, toggle, del);
                    wrap.appendChild(row);

                    const editor = document.createElement('div');
                    editor.className = 'hidden pt-1.5 border-t border-dark-700/70 flex flex-wrap items-center gap-2 text-[10px] text-slate-300';
                    const pol = ss.alertPolicy || { minRiskScore: null, alertOnNewPort: true, alertOnNewCVE: true, alertOnNewBreach: true, alertOnAnyNew: true };

                    const minLabel = document.createElement('label');
                    minLabel.className = 'flex items-center gap-1';
                    minLabel.textContent = 'Min risk:';
                    const minInput = document.createElement('input');
                    minInput.type = 'number';
                    minInput.min = '0';
                    minInput.max = '100';
                    minInput.placeholder = 'off';
                    minInput.value = pol.minRiskScore != null ? String(pol.minRiskScore) : '';
                    minInput.className = 'w-14 bg-dark-800 border border-dark-700 rounded px-1.5 py-0.5 text-slate-200';
                    minLabel.appendChild(minInput);

                    function makeCheck(labelText, checked) {
                        const lbl = document.createElement('label');
                        lbl.className = 'flex items-center gap-1 cursor-pointer';
                        const cb = document.createElement('input');
                        cb.type = 'checkbox';
                        cb.checked = !!checked;
                        cb.className = 'accent-brand-500';
                        lbl.append(cb, document.createTextNode(labelText));
                        return { lbl, cb };
                    }
                    const anyNew = makeCheck('Any new', pol.alertOnAnyNew);
                    const ports = makeCheck('Ports', pol.alertOnNewPort);
                    const cves = makeCheck('CVEs', pol.alertOnNewCVE);
                    const breaches = makeCheck('Breaches', pol.alertOnNewBreach);

                    const saveBtn = document.createElement('button');
                    saveBtn.type = 'button';
                    saveBtn.className = 'px-2 py-0.5 bg-brand-600 hover:bg-brand-500 text-white rounded';
                    saveBtn.textContent = 'Save policy';
                    saveBtn.addEventListener('click', async () => {
                        const rawMin = minInput.value.trim();
                        const patch = {
                            alertOnAnyNew: anyNew.cb.checked,
                            alertOnNewPort: ports.cb.checked,
                            alertOnNewCVE: cves.cb.checked,
                            alertOnNewBreach: breaches.cb.checked
                        };
                        if (rawMin === '') {
                            patch.clearMinRiskScore = true;
                        } else {
                            patch.minRiskScore = Math.max(0, Math.min(100, parseInt(rawMin, 10) || 0));
                        }
                        const r = await fetch('/api/scheduled-scans/' + encodeURIComponent(ss.id), {
                            method: 'PATCH',
                            headers: { 'Content-Type': 'application/json' },
                            credentials: 'include',
                            body: JSON.stringify({ alertPolicy: patch })
                        });
                        if (r.ok) loadScheduledScans();
                    });

                    editor.append(minLabel, anyNew.lbl, ports.lbl, cves.lbl, breaches.lbl, saveBtn);
                    policyBtn.addEventListener('click', () => editor.classList.toggle('hidden'));
                    wrap.appendChild(editor);
                    el.appendChild(wrap);
                });
            } catch { el.textContent = 'Error loading.'; }
        }

        // ─── URL AUTO-LOAD ────────────────────────────────────────────────────────
        // Validate UUID format client-side to avoid pointless API calls.
        (function checkURLScan() {
            const params = new URLSearchParams(location.search);
            const scanID = params.get('scan');
            if (scanID && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(scanID)) {
                loadScanByID(scanID);
                return;
            }
            // `?q=` fills the target in, from the guide pages' "try it" links.
            // It never starts a scan: a crawled link must not run one.
            const prefill = params.get('q');
            if (prefill && prefill.length <= 254) {
                const field = document.getElementById('target-input');
                if (field) {
                    field.value = prefill.trim();
                    field.dispatchEvent(new Event('input'));
                    field.focus();
                }
            }
        })();

        // New links use /share#TOKEN (or /share#board:TOKEN for investigation
        // boards): URL fragments never reach HTTP access logs or Referer headers.
        const pathParts = window.location.pathname.split('/');
        const legacyShareToken = pathParts[1] === 'share' && pathParts[2] ? pathParts[2] : '';
        const rawFragment = pathParts[1] === 'share' && window.location.hash.length > 1
            ? window.location.hash.slice(1) : '';
        const boardShareMatch = /^board:([A-Za-z0-9_-]{32})$/.exec(rawFragment);
        const fragmentShareToken = boardShareMatch ? '' : rawFragment;
        const shareToken = fragmentShareToken || legacyShareToken;

        if (boardShareMatch) {
            const boardToken = boardShareMatch[1];
            window.history.replaceState(null, '', '/share');
            (async () => {
                try {
                    async function requestSharedBoard(password) {
                        const body = { token: boardToken };
                        if (password) body.password = password;
                        return fetch('/api/share/board', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(body)
                        });
                    }
                    let resp = await requestSharedBoard();
                    if (resp.status === 401) {
                        const pw = prompt('This investigation board is password-protected. Enter password:');
                        if (!pw) return;
                        resp = await requestSharedBoard(pw);
                    }
                    if (!resp.ok) {
                        if (resp.status === 401) { alert('Wrong password.'); return; }
                        alert(resp.status === 410 ? 'This board share link has expired or reached its view limit.' : 'Board share link not found.');
                        return;
                    }
                    const sharedBoard = await resp.json();
                    await loadInvestigationBoards();
                    if (window.InvestigationBoards && typeof window.InvestigationBoards.openShared === 'function') {
                        window.InvestigationBoards.openShared(sharedBoard);
                    }
                } catch (e) {
                    logStatus('Failed to load shared board: ' + e.message, 'text-red-500');
                }
            })();
        } else if (/^[A-Za-z0-9_-]{32}$/.test(shareToken)) {
            window.history.replaceState(null, '', '/share');
            (async () => {
                try {
                    async function requestSharedReport(password) {
                        const body = { token: shareToken };
                        if (password) body.password = password;
                        const response = await fetch('/api/share', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(body)
                        });
                        if (!legacyShareToken || (response.status !== 404 && response.status !== 405)) return response;
                        return fetch('/api/share/' + encodeURIComponent(shareToken), password ? {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ password })
                        } : undefined);
                    }

                    let resp = await requestSharedReport();
                    if (resp.status === 401) {
                        const pw = prompt('This report is password-protected. Enter password:');
                        if (!pw) return;
                        resp = await requestSharedReport(pw);
                    }
                    if (!resp.ok) {
                        if (resp.status === 401) { alert('Wrong password.'); return; }
                        alert(resp.status === 410 ? 'This share link has expired or reached its view limit.' : 'Share link not found.');
                        return;
                    }
                    const data = await resp.json();
                    document.getElementById('target-input').value = data.scan.input;
                    displayResults({
                        scanID: data.scan.id,
                        input: data.scan.input,
                        status: data.scan.status,
                        riskScore: data.scan.riskScore,
                        riskLevel: data.scan.riskLevel,
                        riskFactors: data.riskFactors || [],
                        dossier: data.dossier || null,
                        results: data.results || [],
                        completedAt: data.scan.completedAt,
                        unavailableSources: data.scan.unavailableSources,
                    }, { remember: false });
                    if (Array.isArray(data.fixes) && data.fixes.length) {
                        const fixesBox = document.getElementById('surface-fixes');
                        if (fixesBox) renderRemediation(fixesBox, data.fixes, null);
                    }
                    const viewsNote = data.maxViews
                        ? ' · view ' + data.viewCount + '/' + data.maxViews + (data.remainingViews === 0 ? ' (burned)' : '')
                        : '';
                    logStatus('Viewing shared executive snapshot for: ' + data.scan.input + ' (' + (data.results || []).length + ' results' + viewsNote + ')');
                    document.getElementById('results-panel').classList.remove('hidden');
                } catch(e) {
                    logStatus('Failed to load shared report: ' + e.message, 'text-red-500');
                }
            })();
        }

        // Notification bell dropdown toggle.
        document.getElementById('notif-bell-btn').addEventListener('click', (e) => {
            e.stopPropagation();
            const dd = document.getElementById('notif-dropdown');
            dd.classList.toggle('hidden');
            document.getElementById('notif-bell-btn').setAttribute('aria-expanded', String(!dd.classList.contains('hidden')));
        });
        document.addEventListener('click', (e) => {
            if (!document.getElementById('notif-bell-container').contains(e.target)) {
                document.getElementById('notif-dropdown').classList.add('hidden');
                document.getElementById('notif-bell-btn')?.setAttribute('aria-expanded', 'false');
            }
        });
        document.getElementById('mark-all-read-btn').addEventListener('click', async () => {
            await fetch('/api/notifications/read-all', { method: 'POST', credentials: 'include' });
            loadNotifications();
        });

        async function loadNotifications() {
            if (!currentUser) return;
            try {
                const res = await fetch('/api/notifications', { credentials: 'include' });
                if (!res.ok) return;
                const notifs = await res.json();
                renderNotifications(notifs);
            } catch (_) {}
        }

        function renderNotifications(notifs) {
            const list = document.getElementById('notif-list');
            const empty = document.getElementById('notif-empty');
            const badge = document.getElementById('notif-badge');
            const bellBtn = document.getElementById('notif-bell-btn');
            const unread = notifs.filter(n => !n.isRead).length;
            if (unread > 0) {
                const countText = unread > 99 ? '99+' : String(unread);
                badge.textContent = countText;
                badge.classList.remove('hidden');
                if (bellBtn) bellBtn.setAttribute('aria-label', `Notifications (${countText} unread)`);
            } else {
                badge.classList.add('hidden');
                if (bellBtn) bellBtn.setAttribute('aria-label', 'Notifications');
            }
            if (!notifs.length) {
                list.innerHTML = '';
                empty.classList.remove('hidden');
                return;
            }
            empty.classList.add('hidden');
            list.innerHTML = notifs.map(n => `
              <div class="px-3 py-2 hover:bg-dark-700 cursor-pointer flex gap-2 items-start ${n.isRead ? 'opacity-50' : ''}" data-scanid="${escapeHtml(String(n.scanID))}" data-notifid="${escapeHtml(String(n.id))}">
                <span class="mt-0.5 text-base">${n.isRead ? '🔔' : '🆕'}</span>
                <div class="flex-1 min-w-0">
                  <div class="text-[11px] text-slate-200 leading-snug">${escapeHtml(n.message)}</div>
                  <div class="text-[9px] text-slate-500 mt-0.5">${timeAgo(n.createdAt)}</div>
                </div>
              </div>`).join('');
            list.querySelectorAll('[data-scanid]').forEach(el => {
                el.addEventListener('click', () => handleNotifClick(el.dataset.notifid, el.dataset.scanid));
            });
        }

        async function handleNotifClick(notifID, scanID) {
            document.getElementById('notif-dropdown').classList.add('hidden');
            await fetch(`/api/notifications/${encodeURIComponent(String(notifID || ''))}/read`, { method: 'POST', credentials: 'include' });
            loadNotifications();
            if (scanID) loadScanByID(scanID);
        }

        async function loadCorrelations() {
            const el = document.getElementById('correlations-content');
            el.innerHTML = '<span class="text-slate-400">Loading…</span>';
            el.classList.remove('hidden');
            try {
                const res = await fetch('/api/correlations', { credentials: 'include' });
                if (!res.ok) { el.textContent = 'Failed to load correlations.'; return; }
                const data = await res.json();
                if (!data.correlations || !data.correlations.length) {
                    el.textContent = 'No cross-scan correlations found yet. Run more scans to see connections.';
                    return;
                }
                el.innerHTML = data.correlations.map(c => `
                  <div class="rounded-sm bg-dark-700 px-2 py-1.5 mb-1">
                    <div class="flex items-center gap-1 flex-wrap">
                      <span class="text-[10px] font-semibold text-brand-400 uppercase">${escapeHtml(c.entityType)}</span>
                      <span class="text-[11px] text-slate-200 font-mono">${escapeHtml(c.entity)}</span>
                    </div>
                    <div class="text-[9px] text-slate-400 mt-0.5">Found in ${c.occurrences.length} scan${c.occurrences.length !== 1 ? 's' : ''}: ${c.occurrences.map(o => escapeHtml(o.input)).join(', ')}</div>
                  </div>`).join('');
            } catch (e) { el.textContent = 'Error loading correlations.'; }
        }

        document.getElementById('load-correlations-btn').addEventListener('click', loadCorrelations);
        document.getElementById('toggle-correlations-btn').addEventListener('click', () => {
            const el = document.getElementById('correlations-content');
            const btn = document.getElementById('toggle-correlations-btn');
            el.classList.toggle('hidden');
            btn.textContent = el.classList.contains('hidden') ? '▼' : '▲';
        });

        function escapeHtml(s) {
            return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
        }
        function showToast(msg, type = 'success') {
            const t = document.createElement('div');
            const color = type === 'error' ? 'bg-red-600' : type === 'warning' ? 'bg-yellow-600' : 'bg-brand-600';
            t.className = `fixed bottom-6 right-6 z-[200] px-4 py-2.5 rounded-lg text-white text-sm shadow-xl transition-all duration-300 ${color}`;
            t.textContent = msg;
            document.body.appendChild(t);
            setTimeout(() => { t.style.opacity = '0'; setTimeout(() => t.remove(), 300); }, 3500);
        }

        function timeAgo(dateInput) {
            if (!dateInput) return '';
            const d = typeof dateInput === 'number' ? new Date(dateInput * 1000) : new Date(dateInput);
            if (isNaN(d)) return '';
            const sec = Math.floor((Date.now() - d.getTime()) / 1000);
            if (sec < 60) return 'just now';
            if (sec < 3600) return `${Math.floor(sec/60)}m ago`;
            if (sec < 86400) return `${Math.floor(sec/3600)}h ago`;
            return `${Math.floor(sec/86400)}d ago`;
        }

        // ── API Keys ──────────────────────────────────────────────────────
        // ─── VERIFIED TARGETS ──────────────────────────────────────────────────────
        // Addresses and domains the account has proven it controls. They unlock
        // the checks that run only on one's own targets, and monitoring.
        function verifiedTargetsMessage(text, cls) {
            const msg = document.getElementById('verified-targets-msg');
            if (!msg) return;
            msg.textContent = text;
            msg.className = 'text-[10px] mt-1 ' + (cls || 'text-slate-400');
            msg.classList.toggle('hidden', !text);
        }
        async function apiReason(res) {
            const body = await res.json().catch(() => ({}));
            return String(body.reason || 'HTTP ' + res.status);
        }
        async function loadVerifiedTargets() {
            const container = document.getElementById('verified-targets-list');
            if (!container) return;
            try {
                const res = await fetch('/api/targets', { credentials: 'include' });
                if (!res.ok) { container.textContent = 'Sign in to manage verified targets.'; return; }
                renderVerifiedTargets(await res.json(), container);
            } catch (_) {
                container.textContent = 'Could not load verified targets.';
            }
        }
        function renderVerifiedTargets(data, container) {
            container.replaceChildren();
            const own = document.createElement('div');
            own.className = 'flex items-center gap-2 bg-dark-900 rounded-sm px-2 py-1 js-verified-target';
            const ownValue = document.createElement('span');
            ownValue.className = 'text-[11px] text-slate-200 font-mono wrap-anywhere grow';
            ownValue.textContent = String(data.accountEmail || '');
            const ownState = document.createElement('span');
            ownState.className = 'text-[10px] ' + (data.accountEmailVerified ? 'text-green-400' : 'text-amber-400');
            ownState.textContent = data.accountEmailVerified ? 'account email · verified' : 'account email · verify it first';
            own.append(ownValue, ownState);
            container.appendChild(own);
            const limit = document.getElementById('verified-targets-limit');
            if (limit && data.dailyThirdPartyFullScans) {
                limit.textContent = `Full scans of targets you have not proven are limited to ${Number(data.dailyThirdPartyFullScans)} a day; `
                    + 'your own targets are not limited.';
            }
            for (const target of Array.isArray(data.targets) ? data.targets : []) {
                container.appendChild(verifiedTargetRow(target));
            }
        }
        function verifiedTargetRow(target) {
            const id = String(target.id || '');
            const value = String(target.value || '');
            const row = document.createElement('div');
            row.className = 'bg-dark-900 rounded-sm px-2 py-1.5 js-verified-target';
            const line = document.createElement('div');
            line.className = 'flex items-center gap-2';
            const label = document.createElement('span');
            label.className = 'text-[11px] text-slate-200 font-mono wrap-anywhere grow';
            label.textContent = value;
            const state = document.createElement('span');
            state.className = 'text-[10px] ' + (target.verified ? 'text-green-400' : 'text-amber-400');
            const how = { email_code: 'code by email', dns_txt: 'DNS TXT record', well_known_file: 'file on the site' };
            state.textContent = target.verified
                ? 'verified · ' + (how[target.method] || String(target.method || ''))
                : (target.kind === 'email' ? 'waiting for the code' : 'waiting for the token');
            const remove = document.createElement('button');
            remove.type = 'button';
            remove.className = 'text-red-400 hover:text-red-300 text-[10px] min-h-6 px-1';
            remove.setAttribute('aria-label', 'Remove ' + value);
            remove.textContent = '✕';
            remove.addEventListener('click', async () => {
                if (!confirm('Remove ' + value + '? Checks that need proof stop running on it.')) return;
                const res = await fetch('/api/targets/' + encodeURIComponent(id), { method: 'DELETE', credentials: 'include' });
                if (!res.ok) verifiedTargetsMessage(await apiReason(res), 'text-red-400');
                loadVerifiedTargets();
            });
            line.append(label, state, remove);
            row.appendChild(line);
            if (!target.verified) row.appendChild(pendingTargetControls(target));
            return row;
        }
        function pendingTargetControls(target) {
            const id = String(target.id || '');
            const box = document.createElement('div');
            box.className = 'mt-1.5 space-y-1.5';
            const verify = async (body) => {
                const res = await fetch('/api/targets/' + encodeURIComponent(id) + '/verify', {
                    method: 'POST', credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(body || {})
                });
                if (res.ok) {
                    verifiedTargetsMessage('Verified: ' + String(target.value || '') + '.', 'text-green-400');
                    loadVerifiedTargets();
                } else {
                    verifiedTargetsMessage(await apiReason(res), 'text-red-400');
                }
            };
            if (target.kind === 'email') {
                const hint = document.createElement('p');
                hint.className = 'text-[10px] text-slate-500';
                hint.textContent = 'Enter the 6-digit code we emailed to this address.';
                const form = document.createElement('div');
                form.className = 'flex gap-2';
                const input = document.createElement('input');
                input.type = 'text';
                input.inputMode = 'numeric';
                input.autocomplete = 'one-time-code';
                input.maxLength = 6;
                input.placeholder = '123456';
                input.setAttribute('aria-label', 'Code for ' + String(target.value || ''));
                input.className = 'w-28 bg-dark-800 border border-dark-700 text-white text-center tracking-[0.2em] text-xs rounded-sm px-2 py-1 focus:outline-hidden focus:border-brand-500';
                const confirmBtn = document.createElement('button');
                confirmBtn.type = 'button';
                confirmBtn.className = 'text-xs px-3 py-1 bg-brand-600 hover:bg-brand-500 text-white rounded-sm';
                confirmBtn.textContent = 'Confirm';
                confirmBtn.addEventListener('click', () => verify({ code: input.value.trim() }));
                const resend = document.createElement('button');
                resend.type = 'button';
                resend.className = 'text-xs px-3 py-1 bg-dark-700 hover:bg-dark-600 text-slate-300 rounded-sm';
                resend.textContent = 'Send a new code';
                resend.addEventListener('click', () => claimTarget(String(target.value || '')));
                form.append(input, confirmBtn, resend);
                box.append(hint, form);
                return box;
            }
            const steps = target.instructions || {};
            const intro = document.createElement('p');
            intro.className = 'text-[10px] text-slate-500';
            intro.textContent = 'Publish this token in one of two ways, then press Check:';
            const dns = document.createElement('p');
            dns.className = 'text-[10px] text-slate-400 wrap-anywhere';
            dns.append(document.createTextNode('DNS: a TXT record named '));
            const dnsName = document.createElement('code');
            dnsName.className = 'bg-dark-800 px-1 rounded-sm text-brand-400 select-all';
            dnsName.textContent = String(steps.txtName || '');
            const dnsValue = document.createElement('code');
            dnsValue.className = 'bg-dark-800 px-1 rounded-sm text-brand-400 select-all';
            dnsValue.textContent = String(steps.txtValue || '');
            dns.append(dnsName, document.createTextNode(' with the value '), dnsValue);
            const file = document.createElement('p');
            file.className = 'text-[10px] text-slate-400 wrap-anywhere';
            file.append(document.createTextNode('or a file at '));
            const fileURL = document.createElement('code');
            fileURL.className = 'bg-dark-800 px-1 rounded-sm text-brand-400 select-all';
            fileURL.textContent = String(steps.fileURL || '');
            const fileContent = document.createElement('code');
            fileContent.className = 'bg-dark-800 px-1 rounded-sm text-brand-400 select-all';
            fileContent.textContent = String(steps.fileContent || '');
            file.append(fileURL, document.createTextNode(' containing '), fileContent);
            const check = document.createElement('button');
            check.type = 'button';
            check.className = 'text-xs px-3 py-1 bg-brand-600 hover:bg-brand-500 text-white rounded-sm';
            check.textContent = 'Check';
            check.addEventListener('click', () => verify({}));
            box.append(intro, dns, file, check);
            return box;
        }
        async function claimTarget(value) {
            if (!value) return;
            const res = await fetch('/api/targets', {
                method: 'POST', credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ value })
            });
            if (!res.ok) { verifiedTargetsMessage(await apiReason(res), 'text-red-400'); return; }
            const target = await res.json();
            verifiedTargetsMessage(target.verified
                ? 'Already verified.'
                : (target.kind === 'email' ? 'Code sent to ' + String(target.value || '') + '.' : 'Token ready for ' + String(target.value || '') + '.'),
                'text-slate-300');
            loadVerifiedTargets();
        }
        document.getElementById('add-verified-target-btn')?.addEventListener('click', () => {
            const input = document.getElementById('verified-target-input');
            const value = input.value.trim();
            if (!value) return;
            input.value = '';
            claimTarget(value);
        });

        function apiKeysMessage(text, cls) {
            const el = document.getElementById('api-keys-msg');
            if (!el) return;
            el.textContent = text;
            el.className = 'text-[10px] mt-1 ' + (cls || 'text-slate-400');
            el.classList.toggle('hidden', !text);
        }
        async function loadAPIKeys() {
            const container = document.getElementById('api-keys-list');
            if (!container) return;
            try {
                const res = await fetch('/api/auth/api-keys', { credentials: 'include' });
                if (!res.ok) { container.innerHTML = '<p class="text-[10px] text-slate-500">Not signed in.</p>'; return; }
                const keys = await res.json();
                renderAPIKeys(keys, container);
            } catch { container.innerHTML = '<p class="text-[10px] text-red-400">Error loading keys.</p>'; }
        }
        function renderAPIKeys(keys, container) {
            if (!keys.length) { container.innerHTML = '<p class="text-[10px] text-slate-500">No API keys yet.</p>'; return; }
            container.replaceChildren();
            for (const key of keys) {
                const row = document.createElement('div');
                row.className = 'mb-1.5 bg-dark-900 border border-dark-700 rounded-sm px-2.5 py-1.5 js-api-key';

                const top = document.createElement('div');
                top.className = 'flex items-center justify-between gap-2';

                const label = document.createElement('span');
                label.className = 'text-[11px] text-slate-200 font-mono truncate';
                label.append(document.createTextNode(String(key.label || 'Unnamed') + ' — '));
                const preview = document.createElement('code');
                preview.className = 'text-brand-400';
                preview.textContent = String(key.keyPreview || '');
                label.appendChild(preview);

                const remove = document.createElement('button');
                remove.type = 'button';
                remove.className = 'text-red-400 hover:text-red-300 text-[10px] min-h-6 px-1';
                remove.setAttribute('aria-label', 'Delete API key ' + String(key.label || 'Unnamed'));
                remove.textContent = '✕';
                remove.addEventListener('click', () => deleteAPIKey(String(key.id || '')));
                top.append(label, remove);
                row.appendChild(top);

                const meta = document.createElement('div');
                meta.className = 'flex flex-wrap items-center gap-x-2 gap-y-1 mt-1 text-[10px] text-slate-500';
                const scopes = Array.isArray(key.scopes) && key.scopes.length ? key.scopes.join(', ') : 'full access';
                const scopeSpan = document.createElement('span');
                scopeSpan.className = 'font-mono text-slate-400';
                scopeSpan.textContent = 'Scopes: ' + scopes;
                meta.appendChild(scopeSpan);

                if (key.expiresAt) {
                    const expSpan = document.createElement('span');
                    const expDate = typeof key.expiresAt === 'number' ? new Date(key.expiresAt * 1000) : new Date(key.expiresAt);
                    expSpan.textContent = '· Expires ' + (isNaN(expDate) ? '' : expDate.toLocaleDateString());
                    meta.appendChild(expSpan);
                }
                if (key.lastUsedAt) {
                    const usedSpan = document.createElement('span');
                    usedSpan.textContent = '· Used ' + timeAgo(key.lastUsedAt);
                    meta.appendChild(usedSpan);
                }
                row.appendChild(meta);
                container.appendChild(row);
            }
        }
        async function generateAPIKey() {
            const label = document.getElementById('api-key-label').value.trim() || 'Unnamed';
            const expiryVal = document.getElementById('api-key-expiry')?.value || '';
            const scopes = [...document.querySelectorAll('.js-apikey-scope:checked')].map(el => el.value);
            const payload = { label, scopes };
            if (expiryVal) payload.expiresInDays = parseInt(expiryVal, 10);
            const res = await fetchWithStepUp('/api/auth/api-keys', {
                method: 'POST', credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (!res.ok) {
                apiKeysMessage(await apiReason(res), 'text-red-400');
                return;
            }
            const key = await res.json();
            const rawToken = String(key.token || key.key || '');
            const banner = document.getElementById('api-key-created-banner');
            const tokenEl = document.getElementById('api-key-created-value');
            if (banner && tokenEl && rawToken) {
                tokenEl.textContent = rawToken;
                banner.classList.remove('hidden');
            }
            apiKeysMessage('✓ API key generated.', 'text-green-400');
            document.getElementById('api-key-label').value = '';
            loadAPIKeys();
        }
        async function deleteAPIKey(id) {
            if (!confirm('Delete this API key?')) return;
            const response = await fetchWithStepUp(`/api/auth/api-keys/${encodeURIComponent(id)}`, {
                method: 'DELETE', credentials: 'include'
            });
            if (!response.ok) {
                showToast('Failed to delete API key (HTTP ' + response.status + ').', 'error');
                return;
            }
            loadAPIKeys();
        }
        document.getElementById('generate-api-key-btn')?.addEventListener('click', generateAPIKey);

        function webauthnB64urlToBytes(str) {
            const pad = '='.repeat((4 - (str.length % 4)) % 4);
            const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
            const bin = window.atob(b64);
            const out = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
            return out;
        }
        function webauthnBytesToB64url(buf) {
            const bytes = new Uint8Array(buf);
            let bin = '';
            for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
            return window.btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
        }
        function passkeysMessage(text, cls) {
            const el = document.getElementById('passkeys-msg');
            if (!el) return;
            el.textContent = text;
            el.className = 'text-[10px] mt-1 ' + (cls || 'text-slate-400');
            el.classList.toggle('hidden', !text);
        }
        async function loadPasskeys() {
            const container = document.getElementById('passkeys-list');
            if (!container) return;
            const badge = document.getElementById('passkey-support-badge');
            const supported = typeof window.PublicKeyCredential === 'function';
            if (badge && !supported) {
                badge.textContent = 'Not supported in this browser';
            }
            const regBtn = document.getElementById('register-passkey-btn');
            if (regBtn) regBtn.disabled = !supported;
            try {
                const res = await fetch('/api/auth/passkeys', { credentials: 'include' });
                if (!res.ok) {
                    container.textContent = 'Sign in to view passkeys.';
                    return;
                }
                const list = await res.json();
                renderPasskeys(Array.isArray(list) ? list : [], container);
            } catch {
                container.textContent = 'Could not load passkeys.';
            }
        }
        function renderPasskeys(list, container) {
            container.replaceChildren();
            if (!list.length) {
                const empty = document.createElement('p');
                empty.className = 'text-[10px] text-slate-500';
                empty.textContent = 'No passkeys registered yet.';
                container.appendChild(empty);
                return;
            }
            for (const pk of list) {
                const row = document.createElement('div');
                row.className = 'bg-dark-900 border border-dark-700 rounded-sm px-2.5 py-1.5 flex flex-wrap items-center justify-between gap-2 js-passkey-row';

                const info = document.createElement('div');
                info.className = 'min-w-0';

                const title = document.createElement('p');
                title.className = 'text-[11px] text-slate-200 font-semibold truncate';
                title.textContent = String(pk.label || 'Passkey');
                info.appendChild(title);

                const meta = document.createElement('p');
                meta.className = 'text-[10px] text-slate-500';
                const parts = [];
                if (Array.isArray(pk.transports) && pk.transports.length) {
                    parts.push(pk.transports.join(', '));
                }
                if (pk.createdAt) {
                    const dt = new Date(pk.createdAt);
                    if (!isNaN(dt)) parts.push('Added ' + dt.toLocaleDateString());
                }
                if (pk.lastUsedAt) {
                    parts.push('Used ' + timeAgo(pk.lastUsedAt));
                } else {
                    parts.push('Never used');
                }
                meta.textContent = parts.join(' · ');
                info.appendChild(meta);

                const revokeBtn = document.createElement('button');
                revokeBtn.type = 'button';
                revokeBtn.className = 'min-h-6 text-[10px] px-2 py-0.5 bg-red-700/80 hover:bg-red-600 text-white rounded-sm transition-colors';
                revokeBtn.textContent = 'Revoke';
                revokeBtn.setAttribute('aria-label', 'Revoke passkey ' + String(pk.label || 'Passkey'));
                revokeBtn.addEventListener('click', () => revokePasskey(String(pk.id || ''), String(pk.label || 'Passkey')));

                row.append(info, revokeBtn);
                container.appendChild(row);
            }
        }
        async function registerPasskey(ev) {
            if (ev) ev.preventDefault();
            if (typeof window.PublicKeyCredential !== 'function') {
                passkeysMessage('WebAuthn passkeys are not supported in this browser.', 'text-red-400');
                return;
            }
            const btn = document.getElementById('register-passkey-btn');
            const labelInput = document.getElementById('passkey-label-input');
            const label = (labelInput?.value || '').trim();
            if (btn) { btn.disabled = true; btn.textContent = 'Waiting for device…'; }
            passkeysMessage('', '');
            try {
                const optRes = await fetchWithStepUp('/api/auth/passkeys/register/options', {
                    method: 'POST',
                    credentials: 'include'
                });
                const opts = await optRes.json().catch(() => ({}));
                if (!optRes.ok) {
                    passkeysMessage(opts.reason || 'Could not start passkey registration.', 'text-red-400');
                    return;
                }
                const publicKey = {
                    rp: opts.rp,
                    user: {
                        id: webauthnB64urlToBytes(opts.user.id),
                        name: opts.user.name,
                        displayName: opts.user.displayName
                    },
                    challenge: webauthnB64urlToBytes(opts.challenge),
                    pubKeyCredParams: opts.pubKeyCredParams,
                    timeout: opts.timeout || 60000,
                    attestation: opts.attestation || 'none',
                    authenticatorSelection: opts.authenticatorSelection,
                    excludeCredentials: (opts.excludeCredentials || []).map(d => {
                        const item = { type: 'public-key', id: webauthnB64urlToBytes(d.id) };
                        if (Array.isArray(d.transports) && d.transports.length) item.transports = d.transports;
                        return item;
                    })
                };
                const cred = await navigator.credentials.create({ publicKey });
                if (!cred || !cred.response) {
                    passkeysMessage('No passkey credential created.', 'text-red-400');
                    return;
                }
                const transports = typeof cred.response.getTransports === 'function'
                    ? cred.response.getTransports()
                    : [];
                const verRes = await fetch('/api/auth/passkeys/register/verify', {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        label: label || undefined,
                        attestationObject: webauthnBytesToB64url(cred.response.attestationObject),
                        clientDataJSON: webauthnBytesToB64url(cred.response.clientDataJSON),
                        transports
                    })
                });
                const verBody = await verRes.json().catch(() => ({}));
                if (!verRes.ok) {
                    passkeysMessage(verBody.reason || 'Passkey verification failed.', 'text-red-400');
                    return;
                }
                if (labelInput) labelInput.value = '';
                passkeysMessage('✓ Passkey registered.', 'text-green-400');
                loadPasskeys();
            } catch (err) {
                passkeysMessage(
                    (err && err.name === 'NotAllowedError')
                        ? 'Passkey registration was cancelled or timed out.'
                        : 'Passkey registration failed.',
                    'text-red-400'
                );
            } finally {
                if (btn) { btn.disabled = false; btn.textContent = '+ Register Passkey'; }
            }
        }
        async function revokePasskey(id, label) {
            if (!id || !confirm('Revoke passkey "' + label + '"?')) return;
            const res = await fetchWithStepUp(`/api/auth/passkeys/${encodeURIComponent(id)}`, {
                method: 'DELETE',
                credentials: 'include'
            });
            if (!res.ok) {
                const data = await res.json().catch(() => ({}));
                passkeysMessage(data.reason || ('Failed to revoke passkey (HTTP ' + res.status + ').'), 'text-red-400');
                return;
            }
            passkeysMessage('✓ Passkey revoked.', 'text-green-400');
            loadPasskeys();
        }
        document.getElementById('passkey-register-form')?.addEventListener('submit', registerPasskey);
        document.getElementById('api-key-copy-btn')?.addEventListener('click', () => {
            const token = document.getElementById('api-key-created-value')?.textContent || '';
            if (!token) return;
            navigator.clipboard?.writeText(token).then(() => {
                showToast('✓ API key copied to clipboard.');
            }).catch(() => {});
        });
        document.getElementById('api-key-dismiss-btn')?.addEventListener('click', () => {
            const banner = document.getElementById('api-key-created-banner');
            const tokenEl = document.getElementById('api-key-created-value');
            if (tokenEl) tokenEl.textContent = '';
            if (banner) banner.classList.add('hidden');
        });

        // ─── ASYNC EXPORT JOBS & GDPR SELF-SERVICE ────────────────────────────────
        function exportJobsMessage(text, cls) {
            const el = document.getElementById('export-jobs-msg');
            if (!el) return;
            el.textContent = text;
            el.className = 'text-[10px] mt-1 ' + (cls || 'text-slate-400');
            el.classList.toggle('hidden', !text);
        }
        async function loadExportJobs() {
            const container = document.getElementById('export-jobs-list');
            if (!container || !currentUser) return;
            try {
                const res = await fetch('/api/export-jobs?limit=10', { credentials: 'include' });
                if (!res.ok) { container.textContent = 'Sign in to view export jobs.'; return; }
                const jobs = await res.json();
                renderExportJobs(Array.isArray(jobs) ? jobs : [], container);
            } catch {
                container.textContent = 'Could not load export jobs.';
            }
        }
        function renderExportJobs(jobs, container) {
            container.replaceChildren();
            if (!jobs.length) {
                container.textContent = 'No export jobs queued yet.';
                return;
            }
            for (const job of jobs) {
                const id = String(job.id || '');
                const status = String(job.status || 'pending');
                const fmt = String(job.format || 'json').toUpperCase();
                const row = document.createElement('div');
                row.className = 'flex flex-wrap items-center justify-between gap-2 bg-dark-900 border border-dark-700 rounded-sm px-2.5 py-1.5 js-export-job';

                const info = document.createElement('div');
                info.className = 'flex items-center gap-2 min-w-0';
                const fmtBadge = document.createElement('span');
                fmtBadge.className = 'text-[10px] font-bold uppercase px-1.5 py-0.5 rounded-sm bg-dark-700 text-brand-400 font-mono';
                fmtBadge.textContent = fmt;
                const statusEl = document.createElement('span');
                const statusColor = status === 'completed' ? 'text-green-400'
                    : (status === 'failed' || status === 'cancelled' ? 'text-red-400' : 'text-amber-400');
                statusEl.className = 'text-[10px] uppercase font-mono ' + statusColor;
                statusEl.textContent = status;
                const scanShort = document.createElement('span');
                scanShort.className = 'text-[10px] text-slate-500 font-mono truncate';
                scanShort.textContent = 'scan ' + String(job.scanID || '').slice(0, 8);
                info.append(fmtBadge, statusEl, scanShort);

                const actions = document.createElement('div');
                actions.className = 'flex items-center gap-1.5';
                if (status === 'completed') {
                    const dl = document.createElement('a');
                    dl.href = '/api/export-jobs/' + encodeURIComponent(id) + '/download';
                    dl.className = 'min-h-6 inline-flex items-center text-[10px] px-2 py-0.5 bg-brand-600 hover:bg-brand-500 text-white rounded-sm';
                    dl.textContent = '⬇ Download';
                    const mf = document.createElement('button');
                    mf.type = 'button';
                    mf.className = 'min-h-6 text-[10px] px-2 py-0.5 bg-dark-700 hover:bg-dark-600 text-slate-300 rounded-sm';
                    mf.textContent = 'Manifest';
                    mf.addEventListener('click', () => inspectExportManifest(id));
                    actions.append(dl, mf);
                } else if (status === 'pending' || status === 'processing') {
                    const cancel = document.createElement('button');
                    cancel.type = 'button';
                    cancel.className = 'min-h-6 text-[10px] px-2 py-0.5 bg-red-900/50 hover:bg-red-800 text-red-200 rounded-sm';
                    cancel.textContent = 'Cancel';
                    cancel.addEventListener('click', async () => {
                        await fetch('/api/export-jobs/' + encodeURIComponent(id) + '/cancel', { method: 'POST', credentials: 'include' });
                        loadExportJobs();
                    });
                    actions.appendChild(cancel);
                }
                row.append(info, actions);
                container.appendChild(row);
            }
        }
        async function inspectExportManifest(jobID) {
            const view = document.getElementById('export-job-manifest-view');
            if (!view) return;
            try {
                const res = await fetch('/api/export-jobs/' + encodeURIComponent(jobID) + '/manifest', { credentials: 'include' });
                if (!res.ok) {
                    exportJobsMessage(await apiReason(res), 'text-red-400');
                    return;
                }
                const manifest = await res.json();
                view.textContent = JSON.stringify(manifest, null, 2);
                view.classList.remove('hidden');
            } catch {
                exportJobsMessage('Could not load manifest.', 'text-red-400');
            }
        }
        async function queueExportJob(format) {
            if (!currentUser) {
                showToast('Sign in to queue background export jobs.', 'warning');
                return;
            }
            if (!lastScanData || !lastScanData.scanID) {
                showToast('Run or open a scan first.', 'warning');
                return;
            }
            try {
                const res = await fetchWithStepUp('/api/export-jobs', {
                    method: 'POST',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ scanID: lastScanData.scanID, format })
                });
                if (!res.ok) {
                    showToast(await apiReason(res), 'error');
                    return;
                }
                const job = await res.json();
                showToast(`✓ Queued ${String(format).toUpperCase()} export job (${String(job.status || 'pending')}).`);
                const panel = document.getElementById('settings-panel');
                if (panel && panel.classList.contains('hidden')) {
                    panel.classList.remove('hidden');
                    loadAPIKeys();
                    loadVerifiedTargets();
                }
                loadExportJobs();
                setTimeout(loadExportJobs, 2000);
            } catch {
                showToast('Failed to queue export job.', 'error');
            }
        }
        document.getElementById('refresh-export-jobs-btn')?.addEventListener('click', loadExportJobs);
        document.getElementById('async-export-btn')?.addEventListener('click', (e) => {
            e.stopPropagation();
            const dd = document.getElementById('async-export-dropdown');
            if (!dd) return;
            dd.classList.toggle('hidden');
            document.getElementById('async-export-btn')?.setAttribute('aria-expanded', String(!dd.classList.contains('hidden')));
        });
        document.querySelectorAll('.async-export-opt').forEach(btn => {
            btn.addEventListener('click', () => {
                document.getElementById('async-export-dropdown')?.classList.add('hidden');
                document.getElementById('async-export-btn')?.setAttribute('aria-expanded', 'false');
                queueExportJob(btn.dataset.format);
            });
        });

        function gdprMessage(text, cls) {
            const el = document.getElementById('account-gdpr-msg');
            if (!el) return;
            el.textContent = text;
            el.className = 'text-[10px] mt-1 ' + (cls || 'text-slate-400');
            el.classList.toggle('hidden', !text);
        }
        document.getElementById('account-export-btn')?.addEventListener('click', async () => {
            const btn = document.getElementById('account-export-btn');
            if (btn) btn.disabled = true;
            gdprMessage('Preparing encrypted account archive…', 'text-slate-400');
            try {
                const res = await fetchWithStepUp('/api/account/export', { credentials: 'include' });
                if (!res.ok) {
                    gdprMessage(await apiReason(res), 'text-red-400');
                    return;
                }
                const blob = await res.blob();
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `digital-footprint-account-${(currentUser && currentUser.username) || 'export'}.json`;
                document.body.appendChild(a);
                a.click();
                a.remove();
                URL.revokeObjectURL(url);
                gdprMessage('✓ Account data archive downloaded.', 'text-green-400');
            } catch {
                gdprMessage('Network error while exporting account data.', 'text-red-400');
            } finally {
                if (btn) btn.disabled = false;
            }
        });
        document.getElementById('account-delete-toggle-btn')?.addEventListener('click', () => {
            document.getElementById('account-delete-block')?.classList.toggle('hidden');
        });
        document.getElementById('account-delete-cancel-btn')?.addEventListener('click', () => {
            document.getElementById('account-delete-block')?.classList.add('hidden');
            const u = document.getElementById('account-delete-username');
            const p = document.getElementById('account-delete-password');
            if (u) u.value = '';
            if (p) p.value = '';
        });
        document.getElementById('account-delete-confirm-btn')?.addEventListener('click', async () => {
            const confirmUsername = document.getElementById('account-delete-username')?.value.trim() || '';
            const password = document.getElementById('account-delete-password')?.value || '';
            if (!confirmUsername || !password) {
                gdprMessage('Enter both your username and your current password to confirm erasure.', 'text-red-400');
                return;
            }
            try {
                const res = await fetchWithStepUp('/api/account', {
                    method: 'DELETE',
                    credentials: 'include',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ confirmUsername, password })
                });
                if (!res.ok) {
                    gdprMessage(await apiReason(res), 'text-red-400');
                    return;
                }
                currentUser = null;
                userTags = [];
                clearInterval(window._notifInterval);
                window._notifInterval = null;
                document.getElementById('auth-logged-out')?.classList.remove('hidden');
                document.getElementById('auth-logged-in')?.classList.add('hidden');
                document.getElementById('settings-panel')?.classList.add('hidden');
                document.getElementById('my-scans-panel')?.classList.add('hidden');
                document.getElementById('account-delete-block')?.classList.add('hidden');
                showToast('Your account and associated scan data have been permanently deleted.');
            } catch {
                gdprMessage('Network error while deleting account.', 'text-red-400');
            }
        });

        // ── Data Retention ────────────────────────────────────────────────
        document.getElementById('save-retention-btn')?.addEventListener('click', async () => {
            const val = document.getElementById('retention-select').value;
            const retentionDays = val ? parseInt(val, 10) : null;
            const status = document.getElementById('retention-status');
            const res = await fetchWithStepUp('/api/auth/retention', {
                method: 'POST', credentials: 'include',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ retentionDays })
            });
            if (res.ok) {
                status.textContent = '✓ Saved'; status.className = 'text-[10px] mt-1 text-green-400';
            } else {
                status.textContent = '✗ Error saving.'; status.className = 'text-[10px] mt-1 text-red-400';
            }
            status.classList.remove('hidden');
            setTimeout(() => status.classList.add('hidden'), 3000);
        });

        // ─── E1: BULK SCAN ────────────────────────────────────────────────────────
        function parseUniqueBulkTargets() {
            const raw = document.getElementById('bulk-targets-textarea')?.value || '';
            const seen = new Set();
            const unique = [];
            for (const line of raw.split('\n')) {
                const trimmed = line.trim();
                if (!trimmed) continue;
                const key = trimmed.toLowerCase();
                if (!seen.has(key)) {
                    seen.add(key);
                    unique.push(trimmed);
                }
            }
            return unique;
        }
        function updateBulkTargetCount() {
            const countEl = document.getElementById('bulk-target-count');
            if (!countEl) return;
            const count = parseUniqueBulkTargets().length;
            countEl.textContent = `${count} / 10`;
            countEl.className = 'text-[10px] font-mono ' + (count > 10 ? 'text-red-400 font-bold' : 'text-slate-400');
        }
        document.getElementById('bulk-targets-textarea')?.addEventListener('input', updateBulkTargetCount);
        document.getElementById('bulk-scan-open-btn').addEventListener('click', () => {
            document.getElementById('bulk-results-list').replaceChildren();
            document.getElementById('bulk-progress-section').classList.add('hidden');
            updateBulkTargetCount();
            document.getElementById('bulk-scan-modal').classList.remove('hidden');
        });
        document.getElementById('bulk-modal-close').addEventListener('click', () => {
            document.getElementById('bulk-scan-modal').classList.add('hidden');
        });
        document.getElementById('bulk-scan-modal').addEventListener('click', (e) => {
            if (e.target === document.getElementById('bulk-scan-modal')) document.getElementById('bulk-scan-modal').classList.add('hidden');
        });
        document.getElementById('bulk-scan-submit-btn').addEventListener('click', async () => {
            const targets = parseUniqueBulkTargets();
            const progressSection = document.getElementById('bulk-progress-section');
            const progressFill = document.getElementById('bulk-progress-fill');
            const statusText = document.getElementById('bulk-status-text');
            const resultsList = document.getElementById('bulk-results-list');
            if (targets.length === 0) {
                progressSection.classList.remove('hidden');
                statusText.textContent = 'Enter at least one target.';
                return;
            }
            if (targets.length > 10) {
                progressSection.classList.remove('hidden');
                statusText.textContent = 'Maximum 10 unique targets allowed per bulk scan.';
                return;
            }
            const btn = document.getElementById('bulk-scan-submit-btn');
            btn.disabled = true;
            btn.textContent = 'Scanning…';
            progressSection.classList.remove('hidden');
            progressFill.style.width = '20%';
            progressFill.classList.remove('bg-red-500');
            progressFill.classList.add('bg-purple-500');
            statusText.textContent = 'Submitting…';
            resultsList.replaceChildren();
            try {
                const selectedPlugins = getSelectedPlugins();
                const body = { targets };
                if (selectedPlugins) body.plugins = selectedPlugins;
                const resp = await fetch('/api/scan/bulk', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify(body)
                });
                if (!resp.ok) {
                    throw new Error(await apiReason(resp));
                }
                const results = await resp.json();
                progressFill.style.width = '100%';
                const items = Array.isArray(results) ? results : [];
                const queued = items.filter(r => r && r.status === 'started').length;
                const skipped = items.filter(r => r && r.status === 'skipped').length;
                statusText.textContent = `✓ ${queued} started` + (skipped ? ` · ${skipped} skipped` : '');
                for (const item of items) {
                    const row = document.createElement('div');
                    row.className = 'flex items-center justify-between gap-2 bg-dark-900 border border-dark-700 rounded-sm px-2.5 py-1.5 js-bulk-result';
                    const targetSpan = document.createElement('span');
                    targetSpan.className = 'font-mono text-slate-200 truncate';
                    targetSpan.textContent = String(item.target || '');
                    const right = document.createElement('div');
                    right.className = 'flex items-center gap-2 shrink-0';
                    const state = document.createElement('span');
                    state.className = 'text-[10px] uppercase font-mono ' + (item.status === 'started' ? 'text-green-400' : item.status === 'skipped' ? 'text-amber-400' : 'text-red-400');
                    state.textContent = String(item.status || 'unknown');
                    right.appendChild(state);
                    if (item.scanID) {
                        const openBtn = document.createElement('button');
                        openBtn.type = 'button';
                        openBtn.className = 'min-h-6 text-[10px] px-2 py-0.5 bg-brand-600 hover:bg-brand-500 text-white rounded-sm font-bold';
                        openBtn.textContent = 'Open →';
                        openBtn.addEventListener('click', () => {
                            document.getElementById('bulk-scan-modal').classList.add('hidden');
                            loadScanByID(String(item.scanID));
                        });
                        right.appendChild(openBtn);
                    }
                    row.append(targetSpan, right);
                    resultsList.appendChild(row);
                }
                document.getElementById('bulk-targets-textarea').value = '';
                updateBulkTargetCount();
                showToast(`✓ ${queued} scan${queued !== 1 ? 's' : ''} queued successfully`
                    + (skipped ? ` · ${skipped} skipped (ownership required)` : ''));
            } catch(err) {
                statusText.textContent = 'Error: ' + err.message;
                progressFill.classList.add('bg-red-500');
                progressFill.classList.remove('bg-purple-500');
            } finally {
                btn.disabled = false;
                btn.textContent = 'START BULK SCAN';
            }
        });

        // ── Leaflet IP Geolocation Map ──────────────────────────────────────────
        let leafletLoaded = false;
        let leafletMapInstance = null;

        async function initLeafletMap() {
            const wrapper   = document.getElementById('leaflet-map-wrapper');
            const noData    = document.getElementById('map-no-data');
            const loading   = document.getElementById('map-loading');
            if (!noData || !wrapper || !loading) return;

            const results = (lastScanData && lastScanData.results) || [];
            const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
            function isPublicIPv4(ip) {
                const parts = ip.split('.').map(Number);
                if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
                const [a, b] = parts;
                if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
                if (a === 169 && b === 254) return false;
                if (a === 192 && b === 168) return false;
                if (a === 172 && b >= 16 && b <= 31) return false;
                if (a === 100 && b >= 64 && b <= 127) return false;
                return true;
            }
            const rawCandidates = [];
            if (lastScanData && lastScanData.input) rawCandidates.push(String(lastScanData.input));
            for (const r of results) {
                const m = r.metadata || {};
                for (const piece of [r.rawData, m.ip, m.addresses, m.possibleOrigins]) {
                    if (!piece) continue;
                    const found = String(piece).match(ipRegex);
                    if (found) rawCandidates.push(...found);
                }
            }
            const ips = [...new Set(rawCandidates.filter(isPublicIPv4))];

            if (!ips.length) { noData.classList.remove('hidden'); wrapper.classList.add('hidden'); loading.classList.add('hidden'); return; }
            noData.classList.add('hidden'); loading.classList.remove('hidden'); wrapper.classList.add('hidden');

            // Load Leaflet CSS+JS on demand from the same origin with content-versioned URLs.
            if (!leafletLoaded) {
                await Promise.all([
                    loadStylesheetOnce('/leaflet.css?v=a78371028241'),
                    loadScriptOnce('/leaflet.js?v=db49d009c841')
                ]);
                leafletLoaded = true;
            }

            // Batch geo-lookup (max 100 IPs per request)
            let geoData = [];
            try {
                const batch = ips.slice(0, 100);
                const res = await fetch('/api/geolocate', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(batch.map(q => ({query: q}))) });
                if (!res.ok) throw new Error('HTTP ' + res.status);
                const parsed = await res.json();
                if (!Array.isArray(parsed)) throw new Error('Invalid geolocation payload');
                geoData = parsed;
            } catch(e) { loading.classList.add('hidden'); noData.classList.remove('hidden'); return; }

            const valid = geoData.filter(d => d && d.status === 'success' && Number.isFinite(Number(d.lat)) && Number.isFinite(Number(d.lon)));
            if (!valid.length) {
                loading.classList.add('hidden');
                wrapper.classList.add('hidden');
                noData.classList.remove('hidden');
                return;
            }

            loading.classList.add('hidden');
            wrapper.classList.remove('hidden'); wrapper.classList.add('flex');

            if (!leafletMapInstance) {
                leafletMapInstance = window.L.map('leaflet-map', {scrollWheelZoom: true}).setView([20, 0], 2);
                window.L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
                    attribution: '© <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors',
                    maxZoom: 18
                }).addTo(leafletMapInstance);
            } else {
                leafletMapInstance.eachLayer(l => {
                    if (l instanceof window.L.Marker || l instanceof window.L.CircleMarker) leafletMapInstance.removeLayer(l);
                });
            }

            valid.forEach(d => {
                window.L.circleMarker([Number(d.lat), Number(d.lon)], {
                    radius: 8,
                    color: '#10b981',
                    weight: 2,
                    fillColor: '#10b981',
                    fillOpacity: 0.55
                })
                    .addTo(leafletMapInstance)
                    // bindPopup takes an HTML string: escape every field defensively.
                    .bindPopup(`<b>${escapeHtml(d.query)}</b><br>${escapeHtml(d.city || '')} ${escapeHtml(d.regionName || '')}, ${escapeHtml(d.country || '')}<br>ISP: ${escapeHtml(d.isp || '')}`);
            });
            if (valid.length) {
                const bounds = window.L.latLngBounds(valid.map(d => [d.lat, d.lon]));
                leafletMapInstance.fitBounds(bounds, {padding: [30, 30], maxZoom: 12});
            }
            // Invalidate size in case container was hidden during init
            setTimeout(() => leafletMapInstance.invalidateSize(), 100);
        }

        // ── Theme (dark / light) ────────────────────────────────────────────────
        function applyTheme(theme) {
            document.documentElement.setAttribute('data-theme', theme);
            localStorage.setItem('theme', theme);
            const btn = document.getElementById('theme-toggle-btn');
            if (btn) btn.textContent = theme === 'light' ? '🌙' : '☀';
        }
        // Init theme from storage
        applyTheme(localStorage.getItem('theme') || 'dark');

        document.getElementById('theme-toggle-btn').addEventListener('click', () => {
            const current = document.documentElement.getAttribute('data-theme') || 'dark';
            applyTheme(current === 'dark' ? 'light' : 'dark');
        });

        // ── Mobile hamburger ────────────────────────────────────────────────────
        const hamburgerBtn  = document.getElementById('hamburger-btn');
        const mobileMenuEl  = document.getElementById('auth-widget');
        function closeMobileMenu() {
            if (!hamburgerBtn || !mobileMenuEl) return;
            mobileMenuEl.classList.remove('mobile-open');
            hamburgerBtn.setAttribute('aria-expanded', 'false');
        }
        if (hamburgerBtn && mobileMenuEl) {
            hamburgerBtn.addEventListener('click', (event) => {
                event.stopPropagation();
                const isOpen = mobileMenuEl.classList.toggle('mobile-open');
                hamburgerBtn.setAttribute('aria-expanded', String(isOpen));
            });
            document.addEventListener('click', (event) => {
                if (mobileMenuEl.classList.contains('mobile-open')
                    && !mobileMenuEl.contains(event.target)) closeMobileMenu();
            });
            document.addEventListener('keydown', (event) => {
                if (event.key === 'Escape') closeMobileMenu();
            });
            window.addEventListener('resize', () => {
                if (window.innerWidth >= 768) closeMobileMenu();
            });
        }

        // ── Diff / Side-by-Side Attack-Surface Comparison ───────────────────────
        async function openDiffModal(scanIDA, scanIDB) {
            const modal = document.getElementById('diff-modal');
            const header = document.getElementById('diff-header');
            const body = document.getElementById('diff-body');
            if (!modal || !header || !body) return;

            const mkEl = (tag, cls, text) => {
                const node = document.createElement(tag);
                if (cls) node.className = cls;
                if (text !== undefined && text !== null) node.textContent = String(text);
                return node;
            };

            header.replaceChildren();
            body.replaceChildren(mkEl('p', 'text-slate-400 text-sm', 'Loading comparison…'));
            modal.classList.add('active');

            try {
                const res = await fetch(`/api/scans/${encodeURIComponent(scanIDA)}/diff/${encodeURIComponent(scanIDB)}`, {
                    credentials: 'include'
                });
                if (!res.ok) throw new Error('HTTP ' + res.status);
                const diff = await res.json();
                const infoA = diff.scanA || {};
                const infoB = diff.scanB || {};
                const newItems = Array.isArray(diff.new) ? diff.new : [];
                const removedItems = Array.isArray(diff.removed) ? diff.removed : [];
                const unchangedItems = Array.isArray(diff.unchanged) ? diff.unchanged : [];
                const surfaceA = diff.surfaceA || { openPortCount: 0, cveCount: 0, subdomainCount: 0, hosts: [], cves: [], subdomains: [], grades: {} };
                const surfaceB = diff.surfaceB || { openPortCount: 0, cveCount: 0, subdomainCount: 0, hosts: [], cves: [], subdomains: [], grades: {} };
                const expDelta = diff.exposureDelta || {};

                // Header summary + risk delta
                header.replaceChildren();
                const summaryRow = mkEl('div', 'flex flex-wrap items-center justify-between gap-2 bg-dark-900 border border-dark-700 rounded-lg p-2.5');
                const leftMeta = mkEl('div', 'flex flex-wrap items-center gap-1.5 text-xs text-slate-300');
                leftMeta.append(
                    mkEl('span', 'font-mono text-brand-400 font-bold', 'A: ' + String(scanIDA).slice(-6)),
                    mkEl('span', 'text-slate-500', typeof infoA.riskScore === 'number' ? `(${infoA.riskLevel || ''} ${infoA.riskScore}/100)` : ''),
                    mkEl('span', 'text-slate-500', '→'),
                    mkEl('span', 'font-mono text-brand-400 font-bold', 'B: ' + String(scanIDB).slice(-6)),
                    mkEl('span', 'text-slate-500', typeof infoB.riskScore === 'number' ? `(${infoB.riskLevel || ''} ${infoB.riskScore}/100)` : '')
                );
                const rightStats = mkEl('div', 'flex flex-wrap items-center gap-2 text-xs');
                if (typeof infoA.riskScore === 'number' && typeof infoB.riskScore === 'number') {
                    const rDiff = infoB.riskScore - infoA.riskScore;
                    const rPill = mkEl(
                        'span',
                        'font-bold px-2 py-0.5 rounded-sm border ' + (
                            rDiff > 0
                                ? 'border-red-700/60 text-red-400 bg-dark-800'
                                : rDiff < 0
                                    ? 'border-brand-500/50 text-brand-400 bg-dark-800'
                                    : 'border-dark-600 text-slate-300 bg-dark-800'
                        ),
                        'Risk ' + (rDiff > 0 ? '+' + rDiff : rDiff < 0 ? '−' + Math.abs(rDiff) : '0')
                    );
                    rightStats.appendChild(rPill);
                }
                rightStats.append(
                    mkEl('span', 'text-brand-400 font-semibold', `+${newItems.length} new`),
                    mkEl('span', 'text-red-400 font-semibold', `−${removedItems.length} removed`),
                    mkEl('span', 'text-slate-400', `${unchangedItems.length} unchanged`)
                );
                summaryRow.append(leftMeta, rightStats);
                header.appendChild(summaryRow);

                // Filter pills
                let activeFilter = 'all';
                const filterBar = mkEl('div', 'flex flex-wrap items-center gap-1.5 mt-2');
                filterBar.setAttribute('role', 'group');
                filterBar.setAttribute('aria-label', 'Comparison sections');

                const renderBodyForFilter = () => {
                    body.replaceChildren();

                    if (activeFilter === 'all' || activeFilter === 'surface') {
                        const surfWrap = mkEl('section', 'bg-dark-900 border border-dark-700 rounded-lg p-3 space-y-2.5 js-diff-surface');
                        surfWrap.appendChild(mkEl('h3', 'text-[11px] uppercase tracking-widest font-bold text-slate-200', 'Side-by-Side Attack Surface (A vs B)'));

                        const grid = mkEl('div', 'grid grid-cols-1 sm:grid-cols-2 gap-3');
                        const mkSurfaceCol = (label, info, surf) => {
                            const col = mkEl('div', 'bg-dark-800 border border-dark-700 rounded-sm p-2.5 space-y-1.5');
                            const dateStr = info.scannedAt ? new Date(info.scannedAt * 1000).toLocaleString() : '—';
                            col.appendChild(mkEl('div', 'text-xs font-bold text-white', `${label} · ${info.input || ''}`));
                            col.appendChild(mkEl('div', 'text-[10px] text-slate-400', `Scanned: ${dateStr} · ${info.resultCount || 0} findings`));
                            const metrics = mkEl('div', 'grid grid-cols-3 gap-1.5 pt-1');
                            for (const [mLabel, mVal] of [
                                ['Ports', surf.openPortCount || 0],
                                ['CVEs', surf.cveCount || 0],
                                ['Subdomains', surf.subdomainCount || 0],
                            ]) {
                                const box = mkEl('div', 'bg-dark-900 border border-dark-700 rounded-sm px-2 py-1 text-center');
                                box.append(
                                    mkEl('div', 'text-xs font-bold text-white font-mono', mVal),
                                    mkEl('div', 'text-[10px] text-slate-400', mLabel)
                                );
                                metrics.appendChild(box);
                            }
                            col.appendChild(metrics);
                            const gradeEntries = Object.entries(surf.grades || {});
                            if (gradeEntries.length) {
                                col.appendChild(mkEl(
                                    'div',
                                    'text-[11px] text-slate-300 pt-1 break-words',
                                    'Posture: ' + gradeEntries.map(([d, g]) => `${d} (${g})`).join(', ')
                                ));
                            }
                            return col;
                        };
                        grid.append(
                            mkSurfaceCol('Scan A (Baseline)', infoA, surfaceA),
                            mkSurfaceCol('Scan B (Comparison)', infoB, surfaceB)
                        );
                        surfWrap.appendChild(grid);

                        // Highlight structured exposure delta lines
                        const deltaList = mkEl('div', 'space-y-1 text-xs pt-1');
                        const addDeltaLine = (txt, cls) => deltaList.appendChild(mkEl('div', 'break-words ' + cls, txt));
                        (expDelta.newPorts || []).forEach(h => addDeltaLine(`+ Opened ports on ${h.ip}: ${(h.ports || []).join(', ')}`, 'text-red-400'));
                        (expDelta.closedPorts || []).forEach(h => addDeltaLine(`− Closed ports on ${h.ip}: ${(h.ports || []).join(', ')}`, 'text-brand-400'));
                        if ((expDelta.newCVEs || []).length) addDeltaLine(`+ New CVEs: ${expDelta.newCVEs.join(', ')}`, 'text-red-400');
                        if ((expDelta.resolvedCVEs || []).length) addDeltaLine(`− Resolved CVEs: ${expDelta.resolvedCVEs.join(', ')}`, 'text-brand-400');
                        if ((expDelta.newSubdomains || []).length) addDeltaLine(`+ New subdomains: ${expDelta.newSubdomains.slice(0, 12).join(', ')}`, 'text-amber-400');
                        if ((expDelta.removedSubdomains || []).length) addDeltaLine(`− Removed subdomains: ${expDelta.removedSubdomains.slice(0, 12).join(', ')}`, 'text-brand-400');
                        (expDelta.gradeChanges || []).forEach(g => addDeltaLine(`Posture shift ${g.domain}: ${g.from || '?'} → ${g.to}`, 'text-slate-200'));
                        if (!deltaList.childNodes.length) {
                            addDeltaLine('No port, CVE, subdomain, or header-grade delta between Scan A and Scan B.', 'text-slate-400');
                        }
                        surfWrap.appendChild(deltaList);
                        body.appendChild(surfWrap);
                    }

                    const appendFindingsSection = (title, accentBorder, badgeCls, items) => {
                        if (!items.length) return;
                        const sec = mkEl('section', 'space-y-2');
                        sec.appendChild(mkEl('h3', 'text-[11px] uppercase tracking-widest font-bold ' + badgeCls, `${title} (${items.length})`));
                        const stack = mkEl('div', 'flex flex-col gap-2');
                        for (const r of items) {
                            const card = mkEl('div', `text-xs bg-dark-900 rounded-sm px-3 py-2 border ${accentBorder}`);
                            const topLine = mkEl('div', 'flex flex-wrap items-center gap-1.5');
                            topLine.append(
                                mkEl('span', 'font-semibold ' + badgeCls, `[${r.type || 'finding'}]`),
                                mkEl('span', 'text-slate-200 font-semibold', r.source || '')
                            );
                            const rawText = String(r.rawData || r.title || '');
                            const rawEl = mkEl('div', 'text-slate-400 mt-1 break-words', rawText);
                            card.append(topLine, rawEl);
                            stack.appendChild(card);
                        }
                        sec.appendChild(stack);
                        body.appendChild(sec);
                    };

                    if (activeFilter === 'all' || activeFilter === 'new') {
                        appendFindingsSection('+ New Findings in Scan B', 'border-brand-500/40', 'text-brand-400', newItems);
                    }
                    if (activeFilter === 'all' || activeFilter === 'removed') {
                        appendFindingsSection('− Removed Findings in Scan B', 'border-red-700/50', 'text-red-400', removedItems);
                    }
                    if ((activeFilter === 'new' && !newItems.length) || (activeFilter === 'removed' && !removedItems.length)) {
                        body.appendChild(mkEl('p', 'text-slate-400 text-sm text-center py-4', 'No findings in this category.'));
                    } else if (activeFilter === 'all' && !newItems.length && !removedItems.length) {
                        body.appendChild(mkEl('p', 'text-slate-400 text-sm text-center py-3', 'No finding-level differences — raw findings are identical.'));
                    }
                };

                for (const [fKey, fLabel] of [
                    ['all', 'All'],
                    ['surface', 'Attack Surface'],
                    ['new', `+ New (${newItems.length})`],
                    ['removed', `− Removed (${removedItems.length})`],
                ]) {
                    const pill = mkEl(
                        'button',
                        'min-h-6 text-[11px] px-2.5 py-1 rounded-sm border transition-colors font-semibold ' + (
                            fKey === activeFilter
                                ? 'bg-brand-600 border-brand-500 text-white'
                                : 'bg-dark-900 hover:bg-dark-700 border-dark-700 text-slate-300'
                        ),
                        fLabel
                    );
                    pill.type = 'button';
                    pill.dataset.diffFilter = fKey;
                    pill.setAttribute('aria-pressed', fKey === activeFilter ? 'true' : 'false');
                    pill.addEventListener('click', () => {
                        activeFilter = fKey;
                        for (const other of filterBar.querySelectorAll('button')) {
                            const on = other.dataset.diffFilter === fKey;
                            other.setAttribute('aria-pressed', on ? 'true' : 'false');
                            other.className = 'min-h-6 text-[11px] px-2.5 py-1 rounded-sm border transition-colors font-semibold ' + (
                                on
                                    ? 'bg-brand-600 border-brand-500 text-white'
                                    : 'bg-dark-900 hover:bg-dark-700 border-dark-700 text-slate-300'
                            );
                        }
                        renderBodyForFilter();
                    });
                    filterBar.appendChild(pill);
                }
                header.appendChild(filterBar);
                renderBodyForFilter();
            } catch (err) {
                body.replaceChildren(
                    mkEl('p', 'text-red-400 text-sm', 'Failed to load diff: ' + String((err && err.message) || err))
                );
            }
        }

        document.getElementById('diff-modal-close').addEventListener('click', () => {
            const m = document.getElementById('diff-modal');
            m.classList.remove('active');
            diffSelectA = null;
        });

        // ── Keyboard shortcuts ──────────────────────────────────────────────────
        let kbdHelpReturnFocus = null;
        const kbdHelpOverlay = document.getElementById('kbd-help-overlay');
        const kbdHelpClose = document.getElementById('kbd-help-close');
        const kbdHelpTrigger = document.getElementById('kbd-help-trigger');

        function openKeyboardHelp() {
            kbdHelpReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
            kbdHelpOverlay.classList.add('active');
            kbdHelpOverlay.setAttribute('aria-hidden', 'false');
            kbdHelpClose.focus();
        }

        function closeKeyboardHelp() {
            if (!kbdHelpOverlay.classList.contains('active')) return;
            kbdHelpOverlay.classList.remove('active');
            kbdHelpOverlay.setAttribute('aria-hidden', 'true');
            const returnTarget = kbdHelpReturnFocus && document.contains(kbdHelpReturnFocus)
                ? kbdHelpReturnFocus : kbdHelpTrigger;
            returnTarget.focus();
            kbdHelpReturnFocus = null;
        }

        kbdHelpOverlay.addEventListener('keydown', (event) => {
            if (event.key !== 'Tab') return;
            const focusable = [...kbdHelpOverlay.querySelectorAll('button, a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])')]
                .filter(element => !element.disabled && element.getClientRects().length > 0);
            if (!focusable.length) return;
            const first = focusable[0];
            const last = focusable[focusable.length - 1];
            if (event.shiftKey && document.activeElement === first) {
                event.preventDefault(); last.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
                event.preventDefault(); first.focus();
            }
        });

        // ── Command Palette (Ctrl+K / Cmd+K) ────────────────────────────────────
        const commandItems = [
            { label: 'Focus Target Scanner', hint: '/', run: () => { input?.focus(); input?.select(); } },
            { label: 'Preview Scan Scope (Preflight)', hint: 'Scope', run: () => runScanPreflight() },
            { label: 'Open Bulk Scan Dialog (up to 10 targets)', hint: 'Bulk', run: () => document.getElementById('bulk-scan-open-btn')?.click() },
            { label: 'Open Investigation Boards', hint: 'Boards', run: () => document.getElementById('boards-toggle-btn')?.click() },
            { label: 'Open Dark-Web Investigations', hint: 'Tor / Onion', run: () => document.getElementById('dark-web-toggle-btn')?.click() },
            { label: 'Switch to Results Tab', hint: 'Tab 1', run: () => document.getElementById('tab-results')?.click() },
            { label: 'Switch to Identity & Connections Graph Tab', hint: 'Tab 2', run: () => document.getElementById('tab-graph')?.click() },
            { label: 'Switch to IP Geolocation Map Tab', hint: 'Tab 3', run: () => document.getElementById('tab-map')?.click() },
            { label: 'Switch to Attack Surface & Remediation Tab', hint: 'Tab 4', run: () => document.getElementById('tab-surface')?.click() },
            { label: 'Toggle High-Confidence Filter (≥70%)', hint: 'Filter', run: () => document.getElementById('confidence-filter-btn')?.click() },
            { label: 'Toggle Dark / Light Theme', hint: 'Theme', run: () => document.getElementById('theme-toggle-btn')?.click() },
            { label: 'Open My Scans & Cross-Scan Correlations', hint: 'Account', run: () => document.getElementById('my-scans-toggle-btn')?.click() },
            { label: 'Open Account Settings, Sessions & API Keys', hint: 'Settings', run: () => document.getElementById('settings-toggle-btn')?.click() },
            { label: 'Export Current Scan as JSON', hint: 'Export', run: () => document.getElementById('export-json-btn')?.click() },
            { label: 'Export Current Scan as CSV', hint: 'Export', run: () => document.getElementById('export-csv-btn')?.click() },
            { label: 'Export Relationship Graph as GraphML', hint: 'Export', run: () => document.getElementById('export-graph-btn')?.click() },
            { label: 'Export Current Scan as STIX 2.1 Bundle', hint: 'STIX', run: () => document.getElementById('export-stix-btn')?.click() },
            { label: 'Open Keyboard Shortcuts Reference', hint: '?', run: () => openKeyboardHelp() },
        ];
        let activeCmdIndex = 0;
        let currentCmdMatches = [];
        let cmdPaletteReturnFocus = null;

        function closeCommandPalette() {
            const modal = document.getElementById('cmd-palette-modal');
            if (!modal || modal.classList.contains('hidden')) return;
            modal.classList.add('hidden');
            if (cmdPaletteReturnFocus && document.contains(cmdPaletteReturnFocus)) {
                cmdPaletteReturnFocus.focus();
            }
            cmdPaletteReturnFocus = null;
        }

        function updateCmdPaletteSelection() {
            const opts = document.querySelectorAll('#cmd-palette-list .js-cmd-option');
            opts.forEach((btn, idx) => {
                const selected = idx === activeCmdIndex;
                btn.setAttribute('aria-selected', String(selected));
                btn.classList.toggle('border-brand-500', selected);
                btn.classList.toggle('bg-dark-700', selected);
                btn.classList.toggle('border-dark-700', !selected);
                btn.classList.toggle('bg-dark-900', !selected);
                if (selected && typeof btn.scrollIntoView === 'function') {
                    btn.scrollIntoView({ block: 'nearest' });
                }
            });
        }

        function buildCommandMatches(filterText) {
            const trimmed = String(filterText || '').trim();
            const q = trimmed.toLowerCase();
            const baseMatches = commandItems.filter(item => !q || item.label.toLowerCase().includes(q) || item.hint.toLowerCase().includes(q));
            const historyMatches = [];
            try {
                const hist = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
                if (Array.isArray(hist)) {
                    for (const h of hist.slice(0, 5)) {
                        if (!h || typeof h.scanID !== 'string' || !h.target) continue;
                        const label = `Open recent scan: ${String(h.target)}`;
                        if (!q || label.toLowerCase().includes(q)) {
                            historyMatches.push({
                                label,
                                hint: `${Number(h.resultCount) || 0} hits`,
                                run: () => loadScanByID(h.scanID)
                            });
                        }
                    }
                }
            } catch (_) {}
            const looksLikeTarget = /@|\.[a-z]{2,}|^\+\d[\d\s()-]{6,}$|^(?:\d{1,3}\.){3}\d{1,3}$/i.test(trimmed);
            const dynamic = [];
            if (trimmed && trimmed.length <= 120 && (looksLikeTarget || (baseMatches.length === 0 && historyMatches.length === 0))) {
                dynamic.push({
                    label: `Scan "${trimmed}" now`,
                    hint: 'Quick Scan',
                    run: () => {
                        if (!input || !form) return;
                        input.value = trimmed;
                        input.dispatchEvent(new Event('input', { bubbles: true }));
                        if (typeof form.requestSubmit === 'function') form.requestSubmit();
                        else form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
                    }
                });
                dynamic.push({
                    label: `Preview scope for "${trimmed}"`,
                    hint: 'Preflight',
                    run: () => {
                        if (!input) return;
                        input.value = trimmed;
                        input.dispatchEvent(new Event('input', { bubbles: true }));
                        runScanPreflight();
                    }
                });
            }
            return [...dynamic, ...baseMatches, ...historyMatches];
        }

        function renderCommandPalette(filterText) {
            const list = document.getElementById('cmd-palette-list');
            if (!list) return;
            list.replaceChildren();
            currentCmdMatches = buildCommandMatches(filterText);
            activeCmdIndex = 0;
            if (!currentCmdMatches.length) {
                const empty = document.createElement('p');
                empty.className = 'text-xs text-slate-500 py-3 text-center';
                empty.textContent = 'No matching commands.';
                list.appendChild(empty);
                return;
            }
            currentCmdMatches.forEach((item, index) => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.setAttribute('role', 'option');
                const selected = index === activeCmdIndex;
                btn.setAttribute('aria-selected', String(selected));
                btn.className = 'min-h-6 w-full flex items-center justify-between gap-2 text-left px-3 py-2 rounded-lg hover:bg-dark-700 border text-slate-200 transition-colors js-cmd-option '
                    + (selected ? 'bg-dark-700 border-brand-500' : 'bg-dark-900 border-dark-700');
                const lbl = document.createElement('span');
                lbl.className = 'truncate';
                lbl.textContent = item.label;
                const hint = document.createElement('span');
                hint.className = 'text-[10px] font-mono px-1.5 py-0.5 rounded-sm bg-dark-800 border border-dark-600 text-slate-400 shrink-0';
                hint.textContent = item.hint;
                btn.append(lbl, hint);
                btn.addEventListener('mouseenter', () => {
                    activeCmdIndex = index;
                    updateCmdPaletteSelection();
                });
                btn.addEventListener('click', () => {
                    closeCommandPalette();
                    item.run();
                });
                list.appendChild(btn);
            });
        }
        function openCommandPalette() {
            const modal = document.getElementById('cmd-palette-modal');
            const inp = document.getElementById('cmd-palette-input');
            if (!modal || !inp) return;
            cmdPaletteReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
            modal.classList.remove('hidden');
            inp.value = '';
            renderCommandPalette('');
            setTimeout(() => inp.focus(), 10);
        }
        document.getElementById('cmd-palette-open-btn')?.addEventListener('click', openCommandPalette);
        document.getElementById('cmd-palette-close')?.addEventListener('click', closeCommandPalette);
        document.getElementById('cmd-palette-modal')?.addEventListener('click', (e) => {
            if (e.target === document.getElementById('cmd-palette-modal')) closeCommandPalette();
        });
        document.getElementById('cmd-palette-modal')?.addEventListener('keydown', (e) => {
            if (e.key !== 'Tab') return;
            const modal = document.getElementById('cmd-palette-modal');
            const focusable = [...modal.querySelectorAll('button, input, [tabindex]:not([tabindex="-1"])')]
                .filter(el => !el.disabled && el.getClientRects().length > 0);
            if (!focusable.length) return;
            const first = focusable[0];
            const last = focusable[focusable.length - 1];
            if (e.shiftKey && document.activeElement === first) {
                e.preventDefault(); last.focus();
            } else if (!e.shiftKey && document.activeElement === last) {
                e.preventDefault(); first.focus();
            }
        });
        document.getElementById('cmd-palette-input')?.addEventListener('input', (e) => {
            renderCommandPalette(e.target.value);
        });
        document.getElementById('cmd-palette-input')?.addEventListener('keydown', (e) => {
            if (e.key === 'ArrowDown') {
                if (!currentCmdMatches.length) return;
                e.preventDefault();
                activeCmdIndex = (activeCmdIndex + 1) % currentCmdMatches.length;
                updateCmdPaletteSelection();
            } else if (e.key === 'ArrowUp') {
                if (!currentCmdMatches.length) return;
                e.preventDefault();
                activeCmdIndex = (activeCmdIndex - 1 + currentCmdMatches.length) % currentCmdMatches.length;
                updateCmdPaletteSelection();
            } else if (e.key === 'Enter') {
                const chosen = currentCmdMatches[activeCmdIndex];
                if (chosen) {
                    e.preventDefault();
                    closeCommandPalette();
                    chosen.run();
                }
            }
        });

        document.addEventListener('keydown', (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                const modal = document.getElementById('cmd-palette-modal');
                if (modal && !modal.classList.contains('hidden')) closeCommandPalette();
                else openCommandPalette();
                return;
            }
            const tag = (e.target && e.target.tagName) || '';
            const inInput = ['INPUT','TEXTAREA','SELECT'].includes(tag) || e.target.isContentEditable;

            if (e.key === 'Escape') {
                // Close any open modal
                document.getElementById('diff-modal')?.classList.remove('active');
                document.getElementById('bulk-scan-modal')?.classList.add('hidden');
                closeCommandPalette();
                closeReauthModal(false);
                closeKeyboardHelp();
                return;
            }
            if (inInput) return;
            if (e.key === '/' || e.key === 'n') {
                e.preventDefault();
                const inp = document.getElementById('target-input');
                if (inp) { inp.focus(); inp.select(); }
            }
            if (e.key === '?') {
                if (kbdHelpOverlay.classList.contains('active')) closeKeyboardHelp();
                else openKeyboardHelp();
            }
        });

        kbdHelpClose.addEventListener('click', closeKeyboardHelp);
        kbdHelpTrigger.addEventListener('click', openKeyboardHelp);

        // Render history panel on page load.
        renderHistory();
        // Load platform stats on page load.
        loadStats();
        loadPlugins();
        // Check auth state on page load.
        loadAuthState();
