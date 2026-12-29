// The test on /browser-fingerprint-test/: reads what any page can read about
// this browser and turns it into the ID a tracker would compute. Runs on
// request and sends nothing.
(() => {
    'use strict';
    const app = document.getElementById('tool-app');
    if (!app || !window.DFT) return;
    const { lang, el, svg, chip, hex, copyButton, scanLink } = window.DFT;

    const text = {
        en: {
            run: 'Run the test', again: 'Run again', running: 'Reading what this browser gives away…',
            id: 'Your fingerprint', idNote: 'Made only from the traits marked with a dot below, on your device.',
            compare: 'Paste a fingerprint from another window or browser', same: 'Same fingerprint: a site could tell it is you.',
            different: 'Different fingerprint: a site would see two browsers.', invalid: 'A fingerprint looks like 1a2b-3c4d-5e6f-7a8b.',
            trait: 'Trait', value: 'What sites see', weight: 'How telling', high: 'Very', medium: 'Somewhat', low: 'Little',
            network: 'Your connection', ip: 'Address', country: 'Country', protocol: 'Encryption', scanIP: 'See what is public about it',
            none: 'not available', yes: 'yes', no: 'no', noise: 'changed on purpose by your browser', blocked: 'blocked',
            protectedNote: 'Your browser alters its canvas, so this trait differs between sites. That is a protection working.',
            traits: {
                userAgent: 'Browser and system', languages: 'Languages', timezone: 'Time zone', screen: 'Screen', cores: 'Processor cores', memory: 'Memory',
                touch: 'Touch points', canvas: 'Canvas drawing', webgl: 'Graphics card', audio: 'Audio processing', fonts: 'Installed fonts',
                preferences: 'Display preferences', math: 'Math rounding', plugins: 'Built-in viewers', gpc: 'Asks not to be tracked', automation: 'Controlled by software', cookies: 'Cookies allowed',
            },
        },
        ro: {
            run: 'Rulează testul', again: 'Rulează din nou', running: 'Citesc ce dezvăluie acest browser…',
            id: 'Amprenta ta', idNote: 'Făcută doar din trăsăturile marcate cu un punct mai jos, pe dispozitivul tău.',
            compare: 'Lipește o amprentă din altă fereastră sau alt browser', same: 'Aceeași amprentă: un site și-ar da seama că ești tu.',
            different: 'Amprentă diferită: un site ar vedea două browsere.', invalid: 'O amprentă arată ca 1a2b-3c4d-5e6f-7a8b.',
            trait: 'Trăsătură', value: 'Ce văd site-urile', weight: 'Cât spune', high: 'Mult', medium: 'Destul', low: 'Puțin',
            network: 'Conexiunea ta', ip: 'Adresă', country: 'Țară', protocol: 'Criptare', scanIP: 'Vezi ce e public despre ea',
            none: 'indisponibil', yes: 'da', no: 'nu', noise: 'modificat intenționat de browser', blocked: 'blocat',
            protectedNote: 'Browserul tău modifică desenul canvas, deci trăsătura diferă de la site la site. E o protecție care funcționează.',
            traits: {
                userAgent: 'Browser și sistem', languages: 'Limbi', timezone: 'Fus orar', screen: 'Ecran', cores: 'Nuclee de procesor', memory: 'Memorie',
                touch: 'Puncte de atingere', canvas: 'Desen canvas', webgl: 'Placă video', audio: 'Procesare audio', fonts: 'Fonturi instalate',
                preferences: 'Preferințe de afișare', math: 'Rotunjiri matematice', plugins: 'Vizualizatoare incluse', gpc: 'Cere să nu fie urmărit', automation: 'Controlat de un program', cookies: 'Cookie-uri permise',
            },
        },
    }[lang];

    const button = el('button', { type: 'button', class: 'button', text: text.run, onclick: run });
    const status = el('p', { class: 'tool-status', role: 'status' });
    const results = el('div', { class: 'tool-results' });
    app.replaceChildren(el('div', { class: 'tool-actions' }, button), status, results);

    // One trait failing (blocked API, hardened browser) is itself an answer.
    const attempt = async read => { try { return await read(); } catch { return null; } };

    function canvasTrait() {
        const canvas = document.createElement('canvas');
        canvas.width = 260; canvas.height = 64;
        const context = canvas.getContext('2d');
        if (!context) return null;
        context.fillStyle = '#646464';
        context.fillRect(0, 0, 8, 8);
        // Privacy browsers add noise to what a page reads back. A flat square
        // that is no longer flat gives that away.
        const pixels = context.getImageData(0, 0, 8, 8).data;
        const noisy = pixels.some((value, index) => value !== (index % 4 === 3 ? 255 : 100));
        context.textBaseline = 'alphabetic';
        context.font = '16px Arial, sans-serif';
        context.fillStyle = '#f60'; context.fillRect(110, 4, 60, 22);
        context.fillStyle = '#069'; context.fillText('Footprint \u{1F463} ăîș 0123', 4, 28);
        context.fillStyle = 'rgba(102, 204, 0, 0.7)'; context.fillText('Footprint \u{1F463} ăîș 0123', 6, 32);
        context.globalCompositeOperation = 'multiply';
        for (const [color, x] of [['#f0f', 190], ['#0ff', 210], ['#ff0', 200]]) {
            context.fillStyle = color; context.beginPath(); context.arc(x, 34, 18, 0, Math.PI * 2); context.fill();
        }
        return { noisy, data: canvas.toDataURL() };
    }

    function webglTrait() {
        const context = document.createElement('canvas').getContext('webgl');
        if (!context) return null;
        const details = context.getExtension('WEBGL_debug_renderer_info');
        return String(context.getParameter(details ? details.UNMASKED_RENDERER_WEBGL : context.RENDERER));
    }

    async function audioTrait() {
        const Offline = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (!Offline) return null;
        const context = new Offline(1, 5000, 44100);
        const oscillator = context.createOscillator();
        const compressor = context.createDynamicsCompressor();
        oscillator.type = 'triangle'; oscillator.frequency.value = 10000;
        compressor.threshold.value = -50; compressor.knee.value = 40; compressor.ratio.value = 12; compressor.attack.value = 0; compressor.release.value = 0.25;
        oscillator.connect(compressor); compressor.connect(context.destination); oscillator.start(0);
        const buffer = await Promise.race([context.startRendering(), new Promise((resolve, reject) => setTimeout(reject, 2000))]);
        return buffer.getChannelData(0).slice(4500).reduce((sum, sample) => sum + Math.abs(sample), 0).toFixed(8);
    }

    function fontsTrait() {
        const names = ['Arial', 'Calibri', 'Cambria', 'Candara', 'Consolas', 'Constantia', 'Segoe UI', 'Tahoma', 'Verdana', 'Georgia', 'Impact', 'Comic Sans MS', 'Trebuchet MS',
            'Helvetica Neue', 'Avenir', 'Futura', 'Geneva', 'Menlo', 'Monaco', 'Optima', 'Palatino', 'San Francisco', 'Roboto', 'Noto Sans', 'Noto Color Emoji', 'Ubuntu', 'Cantarell',
            'DejaVu Sans', 'Liberation Sans', 'Fira Code', 'JetBrains Mono', 'Open Sans', 'Lato', 'Montserrat', 'Inter', 'Gill Sans', 'Century Gothic', 'Franklin Gothic Medium', 'Garamond', 'MS Gothic', 'PingFang SC', 'Malgun Gothic'];
        const context = document.createElement('canvas').getContext('2d');
        if (!context) return null;
        const width = family => { context.font = `72px ${family}`; return context.measureText('mmMwWLliI0O&1').width; };
        const bases = ['monospace', 'serif', 'sans-serif'];
        const plain = bases.map(width);
        return names.filter(name => bases.some((base, index) => width(`"${name}", ${base}`) !== plain[index]));
    }

    function preferencesTrait() {
        const matches = query => window.matchMedia(query).matches;
        return [
            matches('(prefers-color-scheme: dark)') ? 'dark' : 'light', matches('(prefers-reduced-motion: reduce)') && 'reduced motion',
            matches('(prefers-contrast: more)') && 'more contrast', matches('(forced-colors: active)') && 'forced colors',
            matches('(dynamic-range: high)') && 'HDR', matches('(color-gamut: p3)') && 'P3', matches('(pointer: coarse)') ? 'touch' : 'mouse',
        ].filter(Boolean).join(', ');
    }

    async function read() {
        const nav = navigator;
        const canvas = await attempt(canvasTrait);
        const webgl = await attempt(webglTrait);
        const audio = await attempt(audioTrait);
        const fonts = await attempt(fontsTrait);
        const yes = value => (value ? text.yes : text.no);
        // [key, shown value, value that enters the ID (undefined: left out), how telling]
        return {
            protectedCanvas: Boolean(canvas?.noisy),
            traits: [
                ['canvas', canvas ? (canvas.noisy ? text.noise : (await hex('SHA-256', canvas.data)).slice(0, 16)) : text.blocked, canvas && !canvas.noisy ? canvas.data : undefined, 'high'],
                ['webgl', webgl || text.blocked, webgl, 'high'],
                ['fonts', fonts ? `${fonts.length}: ${fonts.join(', ')}` : text.blocked, fonts, 'high'],
                ['userAgent', nav.userAgent, nav.userAgent, 'high'],
                ['screen', `${screen.width} × ${screen.height} @ ${window.devicePixelRatio}x, ${screen.colorDepth}-bit`, [Math.max(screen.width, screen.height), Math.min(screen.width, screen.height), screen.colorDepth], 'medium'],
                ['audio', audio || text.blocked, audio, 'medium'],
                ['languages', (nav.languages || [nav.language]).join(', '), nav.languages, 'medium'],
                ['timezone', Intl.DateTimeFormat().resolvedOptions().timeZone, Intl.DateTimeFormat().resolvedOptions().timeZone, 'medium'],
                ['cores', String(nav.hardwareConcurrency || text.none), nav.hardwareConcurrency, 'medium'],
                ['memory', nav.deviceMemory ? `≥ ${nav.deviceMemory} GB` : text.none, nav.deviceMemory, 'low'],
                ['touch', String(nav.maxTouchPoints), nav.maxTouchPoints, 'low'],
                ['preferences', preferencesTrait(), undefined, 'low'],
                ['math', [Math.tan(-1e300), Math.sinh(1), Math.expm1(1)].join(' · '), [Math.tan(-1e300), Math.sinh(1), Math.expm1(1)], 'low'],
                ['plugins', Array.from(nav.plugins || [], plugin => plugin.name).join(', ') || text.none, undefined, 'low'],
                ['gpc', yes(nav.globalPrivacyControl || nav.doNotTrack === '1'), undefined, 'low'],
                ['automation', yes(nav.webdriver), undefined, 'low'],
                ['cookies', yes(nav.cookieEnabled), undefined, 'low'],
            ],
        };
    }

    // Cloudflare answers this path for every site behind it; nothing is stored.
    async function connection() {
        const response = await fetch('/cdn-cgi/trace', { credentials: 'omit', signal: AbortSignal.timeout(3000) });
        if (!response.ok) return null;
        const fields = Object.fromEntries((await response.text()).split('\n').map(line => line.split(/=(.*)/s).slice(0, 2)));
        return /^[0-9a-f.:]{3,45}$/i.test(fields.ip || '') ? fields : null;
    }

    async function run() {
        button.disabled = true;
        status.textContent = text.running;
        const [{ traits, protectedCanvas }, network] = await Promise.all([read(), attempt(connection)]);
        const counted = traits.filter(([, , value]) => value !== undefined && value !== null);
        const digest = await hex('SHA-256', JSON.stringify(counted.map(([key, , value]) => [key, value])));
        const id = digest.slice(0, 16).match(/.{4}/g).join('-');
        results.replaceChildren(...[summary(id, digest, protectedCanvas), network && connectionPanel(network), table(traits)].filter(Boolean));
        status.textContent = '';
        button.textContent = text.again;
        button.disabled = false;
    }

    /** A 5×5 mirrored pattern: two different IDs are told apart at a glance. */
    function pattern(digest) {
        const hue = Number.parseInt(digest.slice(16, 20), 16) % 360;
        const drawing = svg('svg', { viewBox: '0 0 5 5', class: 'tool-pattern', 'aria-hidden': 'true', 'shape-rendering': 'crispEdges' });
        for (let index = 0; index < 15; index += 1) {
            if (Number.parseInt(digest[20 + index], 16) % 2) continue;
            const column = index % 3, row = Math.floor(index / 3);
            for (const x of new Set([column, 4 - column])) drawing.append(svg('rect', { x, y: row, width: 1, height: 1, fill: `hsl(${hue} 65% 50%)` }));
        }
        return drawing;
    }

    function summary(id, digest, protectedCanvas) {
        const verdict = el('p', { role: 'status' });
        const other = el('input', {
            id: 'tool-compare', type: 'text', autocomplete: 'off', spellcheck: 'false', maxlength: 40, placeholder: '1a2b-3c4d-5e6f-7a8b',
            oninput: event => {
                const value = event.currentTarget.value.trim().toLowerCase();
                verdict.textContent = !value ? '' : !/^([0-9a-f]{4}-){3}[0-9a-f]{4}$/.test(value) ? text.invalid : value === id ? text.same : text.different;
            },
        });
        return el('section', { class: 'tool-panel', 'aria-label': text.id },
            el('div', { class: 'tool-summary' }, pattern(digest),
                el('div', {}, el('h2', { text: text.id }), el('p', { class: 'tool-id' }, el('code', { id: 'tool-fingerprint-id', text: id }), copyButton(id)), el('p', { class: 'tool-muted', text: text.idNote }))),
            protectedCanvas && el('p', { class: 'note', text: text.protectedNote }),
            el('div', { class: 'tool-row' }, el('label', { for: 'tool-compare', text: text.compare }), other), verdict);
    }

    function connectionPanel(fields) {
        const facts = [[text.ip, fields.ip], [text.country, fields.loc], [text.protocol, [fields.tls, fields.http].filter(Boolean).join(', ')]].filter(([, value]) => value);
        return el('section', { class: 'tool-panel', 'aria-label': text.network }, el('h2', { text: text.network }),
            el('dl', { class: 'tool-facts' }, facts.map(([name, value]) => [el('dt', { text: name }), el('dd', { text: value })])), el('p', {}, scanLink(fields.ip, text.scanIP)));
    }

    function table(traits) {
        const kinds = { high: 'bad', medium: 'warn', low: 'muted' };
        return el('div', { class: 'table-wrap', tabindex: 0, role: 'region', 'aria-label': text.trait },
            el('table', { class: 'tool-traits' }, el('thead', {}, el('tr', {}, [text.trait, text.value, text.weight].map(name => el('th', { scope: 'col', text: name })))),
                el('tbody', {}, traits.map(([key, shown, value, weight]) => el('tr', {},
                    el('th', { scope: 'row', class: value === undefined || value === null ? '' : 'tool-counted', text: text.traits[key] }), el('td', { text: shown }), el('td', {}, chip(kinds[weight], text[weight])))))));
    }
})();
