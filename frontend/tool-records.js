// The generator on /spf-dmarc-generator/: turns "who sends mail as this
// domain" into the SPF and DMARC records to publish. It works on the device;
// only the button that reads the current records asks the server, for public DNS.
(() => {
    'use strict';
    const app = document.getElementById('tool-app');
    if (!app || !window.DFT) return;
    const { lang, el, snippet, domainOf } = window.DFT;

    // Mechanism and DNS lookups it costs, nested ones included, counted in DNS on 2026-12-30.
    const senders = [
        ['Google Workspace', 'include:_spf.google.com', 1], ['Microsoft 365', 'include:spf.protection.outlook.com', 1],
        ['Zoho Mail', 'include:zohomail.com', 2], ['Zoho Mail (EU)', 'include:zohomail.eu', 2],
        ['Proton Mail', 'include:_spf.protonmail.ch', 2], ['Fastmail', 'include:spf.messagingengine.com', 1],
        ['iCloud Mail', 'include:icloud.com', 5], ['Migadu', 'include:spf.migadu.com', 5],
        ['Amazon SES', 'include:amazonses.com', 1], ['SendGrid', 'include:sendgrid.net', 2],
        ['Mailgun', 'include:mailgun.org', 5], ['Brevo', 'include:spf.brevo.com', 1],
        ['Mailjet', 'include:spf.mailjet.com', 1], ['Zendesk', 'include:mail.zendesk.com', 1],
        ['Salesforce', 'include:_spf.salesforce.com', 2],
    ];

    const text = {
        en: {
            domain: 'Your domain', placeholder: 'example.com', read: 'Start from what is published now', reading: 'Reading the current records…',
            readDone: 'Filled in from the published records. Check that nothing is missing.', readNone: 'No SPF or DMARC record is published yet.',
            readFailed: 'The current records could not be read. Try again shortly.', invalid: 'Enter your domain, such as example.com.',
            senders: 'What sends mail as this domain?', mx: 'The server that receives our mail', a: 'The web server', other: 'Other senders, one per line',
            otherHint: 'An IP address or range, or the SPF host the service gives you, such as spf.service.com.',
            nothing: 'This domain never sends or receives mail', stage: 'How strict should it be?',
            stages: { none: ['Watch', 'Nothing is blocked. You only receive reports. Start here if the domain already sends mail.'], quarantine: ['Spam folder', 'Forged mail goes to spam. Move here once the reports show your own senders passing.'], reject: ['Reject', 'Forged mail is refused. This is the goal.'] },
            reports: 'Send the reports to (optional)', reportsHint: 'Daily XML files from the large mail providers. Use an address only for them.',
            badReports: 'Enter one email address for the reports, or leave the box empty.', badLine: line => `“${line}” is not an IP address or a host name.`,
            noSenders: 'Choose at least one sender, or say that the domain never sends mail.',
            make: 'Create the records', done: 'Publish these at your DNS provider', where: (type, name) => `${type} record at ${name}`,
            spf: 'SPF: who may send', dmarc: 'DMARC: what happens to forged mail', nullMx: 'Null MX: takes no mail', dkim: 'DKIM: no valid signing keys', permit: 'Permission to send reports to another domain',
            permitNote: domain => `Publish this one at ${domain}, which receives the reports. Without it most providers send nothing there.`,
            one: 'A domain may have only one SPF record and one DMARC record. Replace the ones you have, do not add a second.',
            lookups: count => `Uses about ${count} of the 10 DNS lookups SPF allows.`, tooMany: count => `Needs about ${count} DNS lookups and SPF allows 10. Receivers would ignore the record: move some senders to a subdomain of their own.`,
            dkimNote: 'Also turn on DKIM signing at each sender. The key comes from them, and without it forwarded mail fails.', noReports: 'Without a report address you will not see who else sends as your domain.',
            verify: 'Check it after publishing', verifyNote: 'DNS changes can take up to an hour to be visible.',
        },
        ro: {
            domain: 'Domeniul tău', placeholder: 'exemplu.ro', read: 'Pornește de la ce e publicat acum', reading: 'Se citesc înregistrările actuale…',
            readDone: 'Completat din înregistrările publicate. Verifică să nu lipsească nimic.', readNone: 'Nu e publicată încă nicio înregistrare SPF sau DMARC.',
            readFailed: 'Înregistrările actuale nu au putut fi citite. Încearcă din nou peste puțin timp.', invalid: 'Scrie domeniul tău, de exemplu exemplu.ro.',
            senders: 'Ce trimite mail în numele domeniului?', mx: 'Serverul care ne primește mailul', a: 'Serverul web', other: 'Alți expeditori, câte unul pe linie',
            otherHint: 'O adresă sau un interval IP, ori gazda SPF dată de serviciu, de exemplu spf.serviciu.ro.',
            nothing: 'Domeniul nu trimite și nu primește niciodată mail', stage: 'Cât de strict să fie?',
            stages: { none: ['Observă', 'Nu se blochează nimic, doar primești rapoarte. Începe de aici dacă domeniul trimite deja mail.'], quarantine: ['În spam', 'Mailul falsificat ajunge în spam. Treci aici când rapoartele arată că expeditorii tăi trec verificarea.'], reject: ['Respinge', 'Mailul falsificat e refuzat. Acesta e scopul.'] },
            reports: 'Trimite rapoartele la (opțional)', reportsHint: 'Fișiere XML zilnice de la marii furnizori de mail. Folosește o adresă doar pentru ele.',
            badReports: 'Scrie o singură adresă de email pentru rapoarte sau lasă câmpul gol.', badLine: line => `„${line}” nu e o adresă IP sau un nume de gazdă.`,
            noSenders: 'Alege cel puțin un expeditor sau spune că domeniul nu trimite mail.',
            make: 'Creează înregistrările', done: 'Publică-le la furnizorul tău de DNS', where: (type, name) => `Înregistrare ${type} la ${name}`,
            spf: 'SPF: cine are voie să trimită', dmarc: 'DMARC: ce pățește mailul falsificat', nullMx: 'Null MX: nu primește mail', dkim: 'DKIM: nicio cheie de semnare validă', permit: 'Permisiune pentru rapoarte trimise la alt domeniu',
            permitNote: domain => `Pe aceasta o publici la ${domain}, care primește rapoartele. Fără ea, majoritatea furnizorilor nu trimit nimic acolo.`,
            one: 'Un domeniu poate avea o singură înregistrare SPF și una DMARC. Înlocuiește-le pe cele existente, nu adăuga încă una.',
            lookups: count => `Folosește cam ${count} din cele 10 căutări DNS permise de SPF.`, tooMany: count => `Are nevoie de vreo ${count} căutări DNS, iar SPF permite 10. Destinatarii ar ignora înregistrarea: mută o parte din expeditori pe un subdomeniu al lor.`,
            dkimNote: 'Activează și semnarea DKIM la fiecare expeditor. Cheia vine de la ei, iar fără ea mailul redirecționat pică.', noReports: 'Fără o adresă pentru rapoarte nu vei vedea cine mai trimite în numele domeniului.',
            verify: 'Verifică după publicare', verifyNote: 'Schimbările DNS pot deveni vizibile abia după o oră.',
        },
    }[lang];

    const domain = el('input', { id: 'rec-domain', type: 'text', inputmode: 'url', autocapitalize: 'none', autocomplete: 'off', spellcheck: 'false', maxlength: 253, placeholder: text.placeholder, value: new URLSearchParams(location.search).get('d') || '' });
    const other = el('textarea', { id: 'rec-other', rows: 3, maxlength: 2000, spellcheck: 'false', 'aria-describedby': 'rec-other-hint' });
    const reports = el('input', { id: 'rec-reports', type: 'email', autocomplete: 'off', maxlength: 254, 'aria-describedby': 'rec-reports-hint' });
    const boxes = [...senders, [text.mx, 'mx', 1], [text.a, 'a', 1]].map(([name, mechanism, cost]) => {
        const input = el('input', { type: 'checkbox', value: mechanism });
        return { input, mechanism, cost, row: el('label', { class: 'tool-choice' }, input, el('span', { text: name })) };
    });
    const nothing = el('input', { type: 'checkbox', onchange: () => { sending.disabled = nothing.checked; } });
    const stages = Object.entries(text.stages).map(([policy, [name, why]]) => {
        const input = el('input', { type: 'radio', name: 'rec-stage', value: policy, checked: policy === 'none' });
        return { input, policy, row: el('label', { class: 'tool-choice tool-choice-wide' }, input, el('span', {}, el('strong', { text: name }), ` — ${why}`)) };
    });
    const sending = el('fieldset', { class: 'tool-fieldset' },
        el('fieldset', { class: 'tool-fieldset' }, el('legend', { text: text.senders }), el('div', { class: 'tool-choices' }, boxes.map(box => box.row))),
        el('div', { class: 'tool-row' }, el('label', { for: 'rec-other', text: text.other }), other, el('p', { id: 'rec-other-hint', class: 'tool-muted', text: text.otherHint })),
        el('fieldset', { class: 'tool-fieldset' }, el('legend', { text: text.stage }), stages.map(stage => stage.row)));
    const status = el('p', { class: 'tool-status', role: 'status' });
    const results = el('div', { class: 'tool-results' });
    const read = el('button', { type: 'button', class: 'tool-link', text: text.read, onclick: readCurrent });
    app.replaceChildren(
        el('form', { class: 'tool-form', novalidate: true, onsubmit: event => { event.preventDefault(); create(); } },
            el('div', { class: 'tool-row' }, el('label', { for: 'rec-domain', text: text.domain }), domain, read),
            el('label', { class: 'tool-choice tool-choice-wide' }, nothing, el('span', { text: text.nothing })), sending,
            el('div', { class: 'tool-row' }, el('label', { for: 'rec-reports', text: text.reports }), reports, el('p', { id: 'rec-reports-hint', class: 'tool-muted', text: text.reportsHint })),
            el('div', { class: 'tool-actions' }, el('button', { type: 'submit', class: 'button', text: text.make }))),
        status, results);

    function refuse(message, field) {
        status.textContent = message;
        results.replaceChildren();
        field.focus();
    }

    // One line of "other senders" as an SPF mechanism, or null. Mechanisms read
    // from a published record come back in this box, so they are accepted as well.
    function mechanism(line) {
        if (/^(ip4|ip6|include|exists|a|mx|ptr):[^\s"]+$/i.test(line)) return line;
        const [address, prefix, extra] = line.split('/');
        const within = max => extra === undefined && (prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= max));
        if (/^\d+(\.\d+){3}$/.test(address)) {
            return within(32) && address.split('.').every(part => Number(part) <= 255 && String(Number(part)) === part) ? `ip4:${line}` : null;
        }
        if (/^[0-9a-f:.]*:[0-9a-f:.]*$/i.test(address)) {
            try { new URL(`http://[${address}]/`); } catch { return null; }
            return within(128) ? `ip6:${line.toLowerCase()}` : null;
        }
        // SPF hosts often start with an underscore, which a domain name cannot.
        return /^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(line) ? `include:${line.toLowerCase()}` : null;
    }

    function create() {
        const name = domainOf(domain.value);
        if (!name) return refuse(text.invalid, domain);
        const address = reports.value.trim();
        if (address && !(/^[^\s@,;!"<>?]+@[^\s@]+$/.test(address) && domainOf(address))) return refuse(text.badReports, reports);
        const rua = address ? `; rua=mailto:${address}` : '';
        const records = [], notes = [text.one];

        if (nothing.checked) {
            records.push([text.spf, 'TXT', name, 'v=spf1 -all'],
                [text.dmarc, 'TXT', `_dmarc.${name}`, `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s${rua}`],
                [text.dkim, 'TXT', `*._domainkey.${name}`, 'v=DKIM1; p='], [text.nullMx, 'MX', name, '0 .']);
        } else {
            const lines = other.value.split(/[\n,]/).map(line => line.trim()).filter(Boolean);
            const bad = lines.find(line => !mechanism(line));
            if (bad) return refuse(text.badLine(bad), other);
            const chosen = boxes.filter(box => box.input.checked);
            const extra = [...new Set(lines.map(mechanism))].filter(entry => !chosen.some(box => box.mechanism === entry));
            if (!chosen.length && !extra.length) return refuse(text.noSenders, boxes[0].input);
            const policy = stages.find(stage => stage.input.checked).policy;
            const lookups = chosen.reduce((sum, box) => sum + box.cost, 0) + extra.filter(entry => !/^ip[46]:/i.test(entry)).length;
            // While watching, a forgotten sender should only look suspicious.
            records.push([text.spf, 'TXT', name, ['v=spf1', ...chosen.map(box => box.mechanism), ...extra, policy === 'none' ? '~all' : '-all'].join(' ')],
                [text.dmarc, 'TXT', `_dmarc.${name}`, `v=DMARC1; p=${policy}${rua}`]);
            notes.push(lookups > 10 ? text.tooMany(lookups) : text.lookups(lookups), text.dkimNote);
            if (!address) notes.push(text.noReports);
        }
        const receiver = address && domainOf(address);
        const related = receiver && (receiver === name || receiver.endsWith(`.${name}`) || name.endsWith(`.${receiver}`));
        if (receiver && !related) records.push([text.permit, 'TXT', `${name}._report._dmarc.${receiver}`, 'v=DMARC1', text.permitNote(receiver)]);

        status.textContent = '';
        const heading = el('h2', { tabindex: -1, text: text.done });
        results.replaceChildren(el('section', { class: 'tool-panel', 'aria-label': name }, heading,
            records.map(([title, type, host, value, note]) => [
                el('h3', { text: title }), el('p', { class: 'tool-muted', text: text.where(type, host) }), snippet(value), note && el('p', { text: note })]),
            el('ul', {}, notes.map(note => el('li', { text: note }))),
            el('div', { class: 'cta' }, el('a', { class: 'button', href: `${lang === 'ro' ? '/ro/verificare-securitate-email/' : '/email-security-check/'}?d=${encodeURIComponent(name)}`, text: text.verify })),
            el('p', { class: 'tool-muted', text: text.verifyNote })));
        heading.focus();
    }

    async function readCurrent() {
        const name = domainOf(domain.value);
        if (!name) return refuse(text.invalid, domain);
        read.disabled = true;
        status.textContent = text.reading;
        try {
            const response = await fetch(`/api/posture/${encodeURIComponent(name)}`, { credentials: 'omit' });
            if (!response.ok) throw new Error('unavailable');
            const { checks } = await response.json();
            const published = id => { const check = checks.find(entry => entry.id === id); return (check && !check.inheritedFrom && check.record) || ''; };
            fill(published('spf'), published('dmarc'));
            status.textContent = published('spf') || published('dmarc') ? text.readDone : text.readNone;
        } catch {
            status.textContent = text.readFailed;
        } finally {
            read.disabled = false;
        }
    }

    function fill(spf, dmarc) {
        const entries = spf.trim().split(/\s+/).slice(1)
            // A redirect hands the whole decision to another record; with an "all" of our own it becomes an include.
            .map(entry => entry.replace(/^\+/, '').replace(/^redirect=/i, 'include:')).filter(entry => !/^([-~?]?all$|exp=)/i.test(entry));
        for (const box of boxes) box.input.checked = entries.some(entry => entry.toLowerCase() === box.mechanism);
        other.value = entries.filter(entry => !boxes.some(box => box.mechanism === entry.toLowerCase())).join('\n');
        nothing.checked = /^v=spf1\s+-all$/i.test(spf.trim());
        sending.disabled = nothing.checked;
        const tag = key => (new RegExp(`(?:^|;)\\s*${key}\\s*=\\s*([^;]+)`, 'i').exec(dmarc) || [])[1]?.trim() || '';
        const policy = tag('p').toLowerCase();
        for (const stage of stages) stage.input.checked = stage.policy === (text.stages[policy] ? policy : 'none');
        const mailbox = /mailto:([^,!\s]+)/i.exec(tag('rua'));
        reports.value = mailbox ? mailbox[1] : '';
    }
})();
