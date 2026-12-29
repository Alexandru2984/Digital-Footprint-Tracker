// The analyzer on /email-header-analyzer/. Parses pasted headers in the page;
// nothing is sent anywhere.
(() => {
    'use strict';
    const app = document.getElementById('tool-app');
    if (!app || !window.DFT) return;
    const { lang, el, chip, scanLink } = window.DFT;

    const text = {
        en: {
            label: 'Full message headers', analyze: 'Analyze headers', sample: 'Try an example', empty: 'Paste the full headers first. They start with lines such as "Received:" and "From:".',
            summary: 'Message', from: 'From', replyTo: 'Replies go to', returnPath: 'Bounces go to', subject: 'Subject', date: 'Date', origin: 'First public sender',
            checks: 'Authentication', path: 'Route, oldest first', signs: 'What stands out', noSigns: 'Nothing in the headers looks out of place. That does not prove the message is safe: read the links and the request itself with care.',
            delay: 'Delay', none: 'not stated', unknownHop: 'unknown server', inspect: 'Look up', trust: 'These results were written by the receiving server. Trust them only if the top "Authentication-Results" line names your own mail provider.',
            sign: {
                authFail: name => `${name} did not pass: the sender could not be confirmed.`, noAuth: 'No authentication results. The receiving server did not check the sender, or the headers are incomplete.',
                replyTo: (a, b) => `Replies would go to ${b}, not to ${a}. Scams often do this.`, returnPath: (a, b) => `Bounces go to ${b}, not ${a}. Normal for newsletters, unusual for a person or a bank.`,
                display: address => `The sender's name shows another address (${address}) than the real one.`, lookalike: domain => `${domain} uses special characters that can imitate another name.`,
                future: 'The servers’ clocks disagree, or a line in the route was forged.', slow: 'The message waited more than an hour at one server.',
            },
        },
        ro: {
            label: 'Antetul complet al mesajului', analyze: 'Analizează antetul', sample: 'Încearcă un exemplu', empty: 'Lipește mai întâi antetul complet. Începe cu linii ca „Received:” și „From:”.',
            summary: 'Mesaj', from: 'De la', replyTo: 'Răspunsurile merg la', returnPath: 'Returnările merg la', subject: 'Subiect', date: 'Dată', origin: 'Primul expeditor public',
            checks: 'Autentificare', path: 'Traseu, de la primul server', signs: 'Ce iese în evidență', noSigns: 'Nimic din antet nu pare nelalocul lui. Asta nu dovedește că mesajul e sigur: citește cu atenție linkurile și ce ți se cere.',
            delay: 'Întârziere', none: 'nespecificat', unknownHop: 'server necunoscut', inspect: 'Caută', trust: 'Rezultatele sunt scrise de serverul care a primit mesajul. Ai încredere în ele doar dacă prima linie „Authentication-Results” îl numește pe furnizorul tău de mail.',
            sign: {
                authFail: name => `${name} nu a trecut: expeditorul nu a putut fi confirmat.`, noAuth: 'Nu există rezultate de autentificare. Serverul care a primit mesajul nu a verificat expeditorul sau antetul e incomplet.',
                replyTo: (a, b) => `Răspunsurile ar merge la ${b}, nu la ${a}. Înșelătoriile fac des asta.`, returnPath: (a, b) => `Returnările merg la ${b}, nu la ${a}. Normal la newslettere, neobișnuit la o persoană sau o bancă.`,
                display: address => `Numele expeditorului arată altă adresă (${address}) decât cea reală.`, lookalike: domain => `${domain} folosește caractere speciale care pot imita alt nume.`,
                future: 'Ceasurile serverelor nu se potrivesc sau o linie din traseu a fost falsificată.', slow: 'Mesajul a așteptat mai mult de o oră la un server.',
            },
        },
    }[lang];

    const example = ['Authentication-Results: mx.receiver.example; spf=fail smtp.mailfrom=billing@mailer.example.net; dkim=none; dmarc=fail header.from=bank.example',
        'Received: from relay.example.net (relay.example.net [198.51.100.24]) by mx.receiver.example with ESMTPS; Mon, 28 Dec 2026 09:14:07 +0000',
        'Received: from [10.0.0.5] (unknown [203.0.113.77]) by relay.example.net with ESMTP; Mon, 28 Dec 2026 07:58:41 +0000',
        'From: "service@bank.example" <billing@mailer.example.net>', 'Reply-To: recover-account@webmail.example.org', 'Return-Path: <billing@mailer.example.net>',
        'Subject: Your account will be closed', 'Date: Mon, 28 Dec 2026 07:58:39 +0000'].join('\n');

    const input = el('textarea', { id: 'tool-headers', rows: 9, spellcheck: 'false', autocomplete: 'off', maxlength: 200000, placeholder: 'Received: from …' });
    const status = el('p', { class: 'tool-status', role: 'status' });
    const results = el('div', { class: 'tool-results' });
    app.replaceChildren(el('form', { class: 'tool-form', onsubmit: event => { event.preventDefault(); analyze(); } },
        el('div', { class: 'tool-row' }, el('label', { for: 'tool-headers', text: text.label }), input),
        el('div', { class: 'tool-actions' }, el('button', { type: 'submit', class: 'button', text: text.analyze }),
            el('button', { type: 'button', class: 'tool-link', text: text.sample, onclick: () => { input.value = example; analyze(); } }))), status, results);

    /** [name, value] pairs, folded lines joined, up to the first blank line. */
    function parse(raw) {
        const fields = [];
        for (const line of raw.replace(/\r\n?/g, '\n').replace(/^\n+/, '').split('\n')) {
            if (!line.trim()) { if (fields.length) break; continue; }
            if (/^[ \t]/.test(line) && fields.length) { fields[fields.length - 1][1] += ` ${line.trim()}`; continue; }
            const match = /^([!-9;-~]+):[ \t]*(.*)$/.exec(line);
            if (match) fields.push([match[1].toLowerCase(), match[2]]);
        }
        return fields;
    }

    function decodeWords(value) {
        return value.replace(/\?=\s+=\?/g, '?==?').replace(/=\?([^?\s]+)\?([bq])\?([^?]*)\?=/gi, (whole, charset, encoding, data) => {
            try {
                const binary = encoding.toLowerCase() === 'b' ? atob(data)
                    : data.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, (match, code) => String.fromCharCode(Number.parseInt(code, 16)));
                return new TextDecoder(charset).decode(Uint8Array.from(binary, character => character.charCodeAt(0)));
            } catch { return whole; }
        });
    }

    const addressOf = value => (/<([^<>\s]+@[^<>\s]+)>/.exec(value || '') || /([^\s<>,;"']+@[^\s<>,;"']+)/.exec(value || '') || [])[1]?.toLowerCase() || '';
    const domainOf = address => address.split('@')[1] || '';
    // Two labels are enough to tell "the same organisation" here; a public
    // suffix such as co.uk needs three.
    const organisation = domain => {
        const labels = domain.split('.');
        return labels.slice(labels.length > 2 && labels.at(-2).length <= 3 && labels.at(-1).length === 2 ? -3 : -2).join('.');
    };
    const isPublicIP = ip => (ip.includes(':') ? /^[23]/.test(ip)
        : !/^(0|10|127|169\.254|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])|22[4-9]|2[3-5]\d)\./.test(ip));

    function hopOf(value) {
        const at = value.lastIndexOf(';');
        const time = at < 0 ? NaN : Date.parse(value.slice(at + 1).replace(/\([^)]*\)/g, '').trim());
        const from = /(?:^|\s)from\s+(\S+)/i.exec(value)?.[1];
        const by = /\sby\s+(\S+)/i.exec(` ${value}`)?.[1];
        const candidates = [...value.slice(0, at < 0 ? undefined : at).matchAll(/\[(?:IPv6:)?([0-9a-f:.]+)\]|\((?:[^()]*\s)?(\d{1,3}(?:\.\d{1,3}){3})\)/gi)].map(match => match[1] || match[2]);
        const valid = candidates.filter(ip => ip.includes(':') || (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && ip.split('.').every(part => Number(part) < 256)));
        return { from, by, ip: valid.find(isPublicIP) || valid[0] || '', time };
    }

    function analyze() {
        const fields = parse(input.value);
        const all = name => fields.filter(([key]) => key === name).map(([, value]) => value);
        const first = name => all(name)[0] || '';
        if (!all('received').length && !first('from')) {
            status.textContent = text.empty; results.replaceChildren(); input.focus(); return;
        }
        status.textContent = '';
        const hops = all('received').map(hopOf).reverse();
        const from = decodeWords(first('from')), sender = addressOf(from);
        const replyTo = addressOf(decodeWords(first('reply-to'))), returnPath = addressOf(first('return-path'));
        const verdicts = ['spf', 'dkim', 'dmarc'].map(name => {
            // Only the newest line: older ones may have come with the message.
            const line = first('authentication-results') || first('arc-authentication-results');
            const found = [...line.matchAll(new RegExp(`(?:^|[;\\s])${name}=([a-z]+)`, 'gi'))].map(match => match[1].toLowerCase());
            const fallback = name === 'spf' ? /^\s*([a-z]+)/i.exec(first('received-spf'))?.[1]?.toLowerCase() : undefined;
            return [name.toUpperCase(), found.includes('pass') ? 'pass' : found[0] || fallback || ''];
        });
        const origin = hops.find(hop => hop.ip && isPublicIP(hop.ip));

        const signs = [];
        if (verdicts.every(([, value]) => !value)) signs.push(['warn', text.sign.noAuth]);
        for (const [name, value] of verdicts) if (/fail|error/.test(value)) signs.push([name === 'DMARC' || value === 'fail' ? 'bad' : 'warn', text.sign.authFail(name)]);
        if (replyTo && sender && organisation(domainOf(replyTo)) !== organisation(domainOf(sender))) signs.push(['bad', text.sign.replyTo(domainOf(sender), domainOf(replyTo))]);
        if (returnPath && sender && organisation(domainOf(returnPath)) !== organisation(domainOf(sender))) signs.push(['warn', text.sign.returnPath(domainOf(sender), domainOf(returnPath))]);
        const shown = addressOf(from.replace(/<[^<>]*>\s*$/, ''));
        if (shown && sender && shown !== sender) signs.push(['bad', text.sign.display(shown)]);
        for (const domain of new Set([sender, replyTo].map(domainOf))) if (/(^|\.)xn--|[^\x00-\x7f]/.test(domain)) signs.push(['bad', text.sign.lookalike(domain)]);
        const gaps = hops.map((hop, index) => (index ? (hop.time - hops[index - 1].time) / 1000 : NaN));
        if (gaps.some(gap => gap < -120)) signs.push(['warn', text.sign.future]);
        if (gaps.some(gap => gap > 3600)) signs.push(['warn', text.sign.slow]);

        const facts = [[text.from, from], [text.replyTo, replyTo], [text.returnPath, returnPath], [text.subject, decodeWords(first('subject'))], [text.date, first('date')]].filter(([, value]) => value);
        results.replaceChildren(
            section(text.signs, signs.length ? el('ul', { class: 'tool-signs' }, signs.map(([kind, message]) => el('li', { class: `tool-sign-${kind}`, text: message }))) : el('p', { text: text.noSigns })),
            section(text.checks, el('p', { class: 'tool-chips' }, verdicts.map(([name, value]) => chip(value === 'pass' ? 'good' : /fail|error/.test(value) ? 'bad' : 'muted', `${name}: ${value || text.none}`))), el('p', { class: 'tool-muted', text: text.trust })),
            section(text.summary, el('dl', { class: 'tool-facts' }, facts.map(([name, value]) => [el('dt', { text: name }), el('dd', { text: value })]),
                origin && [el('dt', { text: text.origin }), el('dd', {}, scanLink(origin.ip))])),
            hops.length && section(text.path, el('ol', { class: 'tool-hops' }, hops.map((hop, index) => el('li', {},
                el('strong', { text: hop.from || hop.ip || text.unknownHop }), hop.by && ` → ${hop.by}`,
                el('span', { class: 'tool-muted' }, hop.ip && [' · ', isPublicIP(hop.ip) ? scanLink(hop.ip) : hop.ip],
                    Number.isFinite(gaps[index]) && ` · ${text.delay}: ${duration(gaps[index])}`))))));
    }

    const section = (title, ...children) => el('section', { class: 'tool-panel', 'aria-label': title }, el('h2', { text: title }), ...children);

    function duration(seconds) {
        const value = Math.abs(Math.round(seconds));
        const sign = seconds < -0.5 ? '−' : '';
        if (value < 60) return `${sign}${value} s`;
        if (value < 3600) return `${sign}${Math.floor(value / 60)} min ${value % 60} s`;
        return `${sign}${Math.floor(value / 3600)} h ${Math.floor(value % 3600 / 60)} min`;
    }
})();
