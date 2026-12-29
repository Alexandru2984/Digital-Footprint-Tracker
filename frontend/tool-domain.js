// The live checker on /email-security-check/: grades one or two domains and
// shows the exact record that would improve each check.
(() => {
    'use strict';
    const app = document.getElementById('tool-app');
    if (!app || !window.DFT) return;
    const { lang, el, svg, snippet, chip, scanLink, copyButton } = window.DFT;

    const text = {
        en: {
            label: 'Domain to check', placeholder: 'example.com', check: 'Check domain', checking: 'Checking…',
            compare: 'Compare with another domain', vsLabel: 'Domain to compare with', remove: 'Remove comparison',
            invalid: 'Enter a public domain name, such as example.com.', failed: 'The check did not work. Try again shortly.',
            passed: (a, b) => `${a} of ${b} graded checks passed`, mail: hosts => `Receives mail at ${hosts}`,
            noMail: 'Takes no mail, so the mail-server checks do not apply',
            first: 'Start here', gain: points => `up to +${points} points`, allGood: 'Nothing left to fix. Every graded check is at its best.',
            current: 'Published now', publish: 'Publish this record', where: (type, name) => `${type} record at ${name}`, host: 'And host this file',
            inherited: parent => `Inherited from ${parent}`, share: 'Copy link to this result', full: 'Run a full scan of this domain',
            badge: 'Embed the badge', badgeNote: 'The badge updates itself once a day.', checkName: 'Check', result: 'Result',
            status: { pass: 'Good', warn: 'Weak', fail: 'Missing', not_applicable: 'Not needed' },
            checks: {
                spf: ['SPF', 'Lists the servers allowed to send mail as the domain.'],
                dmarc: ['DMARC', 'Tells receivers what to do with mail that fails SPF and DKIM. This is what actually stops spoofing.'],
                dnssec: ['DNSSEC', 'Signs DNS answers, so nobody on the way can replace them. Turn it on at your DNS host, then add the DS record at your registrar.'],
                caa: ['CAA', 'Names the certificate authorities that may issue for the domain. Use the one you already get certificates from.'],
                mta_sts: ['MTA-STS', 'Makes other mail servers use verified TLS when they deliver to you. Start in testing mode, then switch the policy to enforce.'],
                dane: ['DANE', 'Pins the mail server’s certificate in DNS. It needs DNSSEC and is set up on the mail server, or by your mail provider.'],
                bimi: ['BIMI', 'Shows your logo next to your mail. It needs DMARC at quarantine or reject first.'],
                tls_rpt: ['TLS reporting', 'Sends you reports when mail to you could not be delivered over TLS. Not graded.'],
            },
            verdicts: {
                'spf.hard_fail': 'Mail from any other server fails (-all)', 'spf.soft_fail': 'Mail from other servers is only marked as suspicious (~all)',
                'spf.neutral': 'Says nothing about other servers (?all)', 'spf.pass_all': 'Lets anyone send as this domain (+all)',
                'spf.no_all': 'Does not say what to do about other servers', 'spf.missing': 'No SPF record: any server can claim to send for it',
                'dmarc.reject': 'Forged mail is rejected', 'dmarc.quarantine': 'Forged mail goes to spam',
                'dmarc.none': 'Forged mail is only reported, and still delivered', 'dmarc.no_policy': 'The record names no policy',
                'dmarc.missing': 'No DMARC record: forged mail is delivered', 'dnssec.signed': 'DNS answers are signed',
                'dnssec.unsigned': 'DNS answers are not signed', published: 'Published', missing: 'Not published', no_mail: 'The domain takes no mail',
            },
        },
        ro: {
            label: 'Domeniul de verificat', placeholder: 'exemplu.ro', check: 'Verifică domeniul', checking: 'Se verifică…',
            compare: 'Compară cu alt domeniu', vsLabel: 'Domeniul cu care compari', remove: 'Renunță la comparație',
            invalid: 'Scrie un domeniu public, de exemplu exemplu.ro.', failed: 'Verificarea nu a mers. Încearcă din nou peste puțin timp.',
            passed: (a, b) => `${a} din ${b} verificări notate trecute`, mail: hosts => `Primește mail la ${hosts}`,
            noMail: 'Nu primește mail, deci verificările serverului de mail nu se aplică',
            first: 'Începe cu', gain: points => `până la +${points} puncte`, allGood: 'Nu mai e nimic de reparat. Toate verificările notate sunt la maximum.',
            current: 'Publicat acum', publish: 'Publică această înregistrare', where: (type, name) => `Înregistrare ${type} la ${name}`, host: 'Și pune online acest fișier',
            inherited: parent => `Moștenit de la ${parent}`, share: 'Copiază linkul rezultatului', full: 'Scanează complet domeniul',
            badge: 'Pune insigna pe site', badgeNote: 'Insigna se actualizează singură o dată pe zi.', checkName: 'Verificare', result: 'Rezultat',
            status: { pass: 'Bine', warn: 'Slab', fail: 'Lipsește', not_applicable: 'Nu e nevoie' },
            checks: {
                spf: ['SPF', 'Spune ce servere au voie să trimită mail în numele domeniului.'],
                dmarc: ['DMARC', 'Le spune destinatarilor ce să facă cu mailul care pică SPF și DKIM. Asta oprește de fapt falsificarea.'],
                dnssec: ['DNSSEC', 'Semnează răspunsurile DNS, ca nimeni să nu le poată înlocui pe drum. Îl activezi la furnizorul de DNS, apoi adaugi înregistrarea DS la registrar.'],
                caa: ['CAA', 'Numește autoritățile care pot emite certificate pentru domeniu. Pune-o pe cea de la care iei deja certificate.'],
                mta_sts: ['MTA-STS', 'Obligă celelalte servere de mail să folosească TLS verificat când îți livrează. Începe în modul testing, apoi treci politica pe enforce.'],
                dane: ['DANE', 'Fixează în DNS certificatul serverului de mail. Are nevoie de DNSSEC și se configurează pe serverul de mail sau de către furnizor.'],
                bimi: ['BIMI', 'Îți arată logo-ul lângă mailuri. Are nevoie mai întâi de DMARC pe quarantine sau reject.'],
                tls_rpt: ['Raportare TLS', 'Primești rapoarte când mailul către tine nu a putut fi livrat prin TLS. Nu se notează.'],
            },
            verdicts: {
                'spf.hard_fail': 'Mailul de pe orice alt server e respins (-all)', 'spf.soft_fail': 'Mailul de pe alte servere e doar marcat ca suspect (~all)',
                'spf.neutral': 'Nu spune nimic despre alte servere (?all)', 'spf.pass_all': 'Lasă pe oricine să trimită în numele domeniului (+all)',
                'spf.no_all': 'Nu spune ce se întâmplă cu alte servere', 'spf.missing': 'Fără SPF: orice server poate pretinde că trimite pentru el',
                'dmarc.reject': 'Mailul falsificat e respins', 'dmarc.quarantine': 'Mailul falsificat ajunge în spam',
                'dmarc.none': 'Mailul falsificat e doar raportat și ajunge la destinatar', 'dmarc.no_policy': 'Înregistrarea nu are nicio politică',
                'dmarc.missing': 'Fără DMARC: mailul falsificat ajunge la destinatar', 'dnssec.signed': 'Răspunsurile DNS sunt semnate',
                'dnssec.unsigned': 'Răspunsurile DNS nu sunt semnate', published: 'Publicat', missing: 'Nepublicat', no_mail: 'Domeniul nu primește mail',
            },
        },
    }[lang];

    const kinds = { pass: 'good', warn: 'warn', fail: 'bad', not_applicable: 'muted' };
    const verdict = check => text.verdicts[`${check.id}.${check.verdict}`] || text.verdicts[check.verdict] || check.verdict;

    const params = new URLSearchParams(location.search);
    const input = field('tool-domain', text.label, params.get('d') || '');
    const vsInput = field('tool-domain-vs', text.vsLabel, params.get('vs') || '');
    const vsRow = el('div', { class: 'tool-row' }, vsInput.label, vsInput.input);
    vsRow.hidden = !params.get('vs');
    const toggle = el('button', {
        type: 'button', class: 'tool-link', 'aria-expanded': String(!vsRow.hidden),
        text: vsRow.hidden ? text.compare : text.remove,
        onclick: () => {
            vsRow.hidden = !vsRow.hidden;
            if (vsRow.hidden) vsInput.input.value = '';
            toggle.setAttribute('aria-expanded', String(!vsRow.hidden));
            toggle.textContent = vsRow.hidden ? text.compare : text.remove;
            if (!vsRow.hidden) vsInput.input.focus();
        },
    });
    const submit = el('button', { type: 'submit', class: 'button', text: text.check });
    const status = el('p', { class: 'tool-status', role: 'status' });
    const results = el('div', { class: 'tool-results' });
    const form = el('form', { class: 'tool-form', novalidate: true, onsubmit: event => { event.preventDefault(); run(); } },
        el('div', { class: 'tool-row' }, input.label, input.input), vsRow,
        el('div', { class: 'tool-actions' }, submit, toggle));
    app.replaceChildren(form, status, results);
    if (input.input.value) run();

    function field(id, label, value) {
        return {
            label: el('label', { for: id, text: label }),
            input: el('input', {
                id, type: 'text', inputmode: 'url', autocapitalize: 'none', autocomplete: 'off',
                spellcheck: 'false', maxlength: 253, placeholder: text.placeholder, value,
            }),
        };
    }

    // People paste addresses and URLs; the domain is what they mean.
    function domainOf(value) {
        const bare = value.trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/^[^@/]*@/, '').split(/[/?#:]/, 1)[0].replace(/\.$/, '');
        return /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(bare) ? bare : null;
    }

    async function load(domain) {
        const response = await fetch(`/api/posture/${encodeURIComponent(domain)}`, { credentials: 'omit' });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(response.status === 404 || response.status === 400 ? `${domain}: ${body.reason || text.invalid}` : text.failed);
        return body;
    }

    let latest = 0;
    async function run() {
        const names = [input.input.value, vsRow.hidden ? '' : vsInput.input.value].filter(value => value.trim()).map(domainOf);
        if (!names.length || names.includes(null)) {
            status.textContent = text.invalid;
            (names[0] ? vsInput : input).input.focus();
            return;
        }
        const ticket = ++latest;
        submit.disabled = true;
        status.textContent = text.checking;
        try {
            const reports = await Promise.all(names.map(load));
            if (ticket !== latest) return;
            const query = new URLSearchParams({ d: names[0], ...(names[1] && { vs: names[1] }) });
            history.replaceState(null, '', `${location.pathname}?${query}`);
            status.textContent = '';
            results.replaceChildren(...(reports[1] ? [comparison(reports)] : []), ...reports.map(report => panel(report)));
        } catch (error) {
            if (ticket === latest) status.textContent = error.message || text.failed;
        } finally {
            if (ticket === latest) submit.disabled = false;
        }
    }

    function gauge(report) {
        const radius = 52, length = 2 * Math.PI * radius;
        const kind = report.score >= 80 ? 'good' : report.score >= 50 ? 'warn' : 'bad';
        const ring = extra => svg('circle', { cx: 60, cy: 60, r: radius, fill: 'none', 'stroke-width': 10, ...extra });
        const drawing = svg('svg', { viewBox: '0 0 120 120', role: 'img', 'aria-label': `${report.grade}, ${report.score}/100`, class: `tool-gauge tool-gauge-${kind}` },
            ring({ class: 'tool-gauge-track' }),
            ring({
                class: 'tool-gauge-value', 'stroke-linecap': 'round', transform: 'rotate(-90 60 60)',
                'stroke-dasharray': `${length * report.score / 100} ${length}`,
            }));
        const grade = svg('text', { x: 60, y: 64, 'text-anchor': 'middle', class: 'tool-gauge-grade' });
        grade.textContent = report.grade;
        const score = svg('text', { x: 60, y: 84, 'text-anchor': 'middle', class: 'tool-gauge-score' });
        score.textContent = `${report.score}/100`;
        drawing.append(grade, score);
        return drawing;
    }

    function panel(report) {
        const improvable = report.checks.filter(check => check.maxPoints > check.points)
            .sort((a, b) => (b.maxPoints - b.points) - (a.maxPoints - a.points)).slice(0, 3);
        const url = `${location.origin}${location.pathname}?d=${encodeURIComponent(report.domain)}`;
        const badge = `${location.origin}/api/badge/${report.domain}.svg`;
        return el('section', { class: 'tool-panel', 'aria-label': report.domain },
            el('div', { class: 'tool-summary' }, gauge(report),
                el('div', {},
                    el('h2', { text: report.domain }),
                    el('p', { text: text.passed(report.checksPassed, report.checksTotal) }),
                    el('p', { class: 'tool-muted', text: report.receivesMail === false ? text.noMail : report.mailHosts.length ? text.mail(report.mailHosts.slice(0, 2).join(', ')) : '' }))),
            el('h3', { text: text.first }),
            improvable.length
                ? el('ol', { class: 'tool-first' }, improvable.map(check => el('li', {},
                    el('strong', { text: text.checks[check.id][0] }), ` — ${verdict(check)} `,
                    chip('muted', text.gain(check.maxPoints - check.points)))))
                : el('p', { text: text.allGood }),
            report.checks.map(check => row(check)),
            el('details', {}, el('summary', { text: text.badge }),
                el('p', {}, el('img', { src: `/api/badge/${report.domain}.svg`, alt: `${report.domain}: ${report.grade}`, width: 186, height: 20, loading: 'lazy' })),
                snippet(`[![Security Posture](${badge})](${url})`), el('p', { text: text.badgeNote })),
            el('div', { class: 'cta' }, copyButton(url, text.share), scanLink(report.domain, text.full)));
    }

    function row(check) {
        const [name, why] = text.checks[check.id];
        return el('details', { class: 'tool-check' },
            el('summary', {},
                chip(kinds[check.status], text.status[check.status === 'fail' && check.verdict !== 'missing' && check.verdict !== 'unsigned' ? 'warn' : check.status]),
                el('span', { class: 'tool-check-name', text: name }), el('span', { class: 'tool-muted', text: verdict(check) })),
            el('p', { text: why }),
            check.record && [el('h4', { text: check.inheritedFrom ? `${text.current} · ${text.inherited(check.inheritedFrom)}` : text.current }), el('pre', {}, el('code', { text: check.record }))],
            check.fix && [
                el('h4', { text: text.publish }), el('p', { class: 'tool-muted', text: text.where(check.fix.type, check.fix.name) }), snippet(check.fix.value),
                check.fix.file && [el('h4', { text: text.host }), el('pre', {}, el('code', { text: check.fix.file }))],
            ]);
    }

    function comparison(reports) {
        const head = el('tr', {}, el('th', { scope: 'col', text: text.checkName }), reports.map(report => el('th', { scope: 'col', text: report.domain })));
        const total = el('tr', {}, el('th', { scope: 'row', text: text.result }), reports.map(report => el('td', {}, el('strong', { text: `${report.grade} · ${report.score}/100` }))));
        const rows = reports[0].checks.map((check, index) => el('tr', {},
            el('th', { scope: 'row', text: text.checks[check.id][0] }),
            reports.map(report => el('td', {}, chip(kinds[report.checks[index].status], verdict(report.checks[index]))))));
        return el('div', { class: 'table-wrap', tabindex: 0, role: 'region', 'aria-label': text.compare },
            el('table', {}, el('thead', {}, head), el('tbody', {}, total, rows)));
    }
})();
