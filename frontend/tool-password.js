// The checker on /leaked-password-check/. The password is hashed here; only the
// first five digits of the hash are sent, which some thousand others share.
(() => {
    'use strict';
    const app = document.getElementById('tool-app');
    if (!app || !window.DFT) return;
    const { lang, el, hex, snippet } = window.DFT;

    const text = {
        en: {
            label: 'Password to check', show: 'Show', hide: 'Hide', check: 'Check password', checking: 'Checking…', empty: 'Type a password first.',
            failed: 'The list did not answer. Try again shortly.', leaked: count => `Leaked ${count} times`,
            leakedMore: 'It is on the lists attackers try first. Stop using it everywhere, starting with your email account.',
            clean: 'Not on the list of leaked passwords',
            cleanMore: 'That does not make it strong: a short or guessable password can still be cracked. Use a different one for every site.',
            sent: prefix => `Sent to the server: ${prefix}, the first 5 of 40 hash digits.`, make: 'Make a strong password', made: 'Generated on your device',
        },
        ro: {
            label: 'Parola de verificat', show: 'Arată', hide: 'Ascunde', check: 'Verifică parola', checking: 'Se verifică…', empty: 'Scrie mai întâi o parolă.',
            failed: 'Lista nu a răspuns. Încearcă din nou peste puțin timp.', leaked: count => `S-a scurs de ${count} ori`,
            leakedMore: 'E pe listele încercate primele de atacatori. Nu o mai folosi nicăieri, începând cu contul de email.',
            clean: 'Nu apare pe lista parolelor scurse',
            cleanMore: 'Asta nu o face puternică: o parolă scurtă sau ușor de ghicit tot poate fi spartă. Folosește una diferită pe fiecare site.',
            sent: prefix => `Trimis la server: ${prefix}, primele 5 din cele 40 de cifre ale hash-ului.`, make: 'Generează o parolă puternică', made: 'Generată pe dispozitivul tău',
        },
    }[lang];

    const input = el('input', { id: 'tool-password', type: 'password', autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', maxlength: 1024 });
    const show = el('button', {
        type: 'button', class: 'tool-copy', 'aria-pressed': 'false', text: text.show,
        onclick: () => {
            const visible = input.type === 'password';
            input.type = visible ? 'text' : 'password';
            show.textContent = visible ? text.hide : text.show;
            show.setAttribute('aria-pressed', String(visible));
        },
    });
    const submit = el('button', { type: 'submit', class: 'button', text: text.check });
    const result = el('div', { class: 'tool-results', role: 'status' });
    const generated = el('div');
    app.replaceChildren(
        el('form', { class: 'tool-form', onsubmit: event => { event.preventDefault(); check(); } },
            el('div', { class: 'tool-row' }, el('label', { for: 'tool-password', text: text.label }), el('div', { class: 'tool-inline' }, input, show)),
            el('div', { class: 'tool-actions' }, submit, el('button', { type: 'button', class: 'tool-link', text: text.make, onclick: generate }))),
        result, generated);

    async function check() {
        if (!input.value) { result.replaceChildren(el('p', { text: text.empty })); input.focus(); return; }
        submit.disabled = true;
        result.replaceChildren(el('p', { text: text.checking }));
        try {
            const hash = (await hex('SHA-1', input.value)).toUpperCase();
            const prefix = hash.slice(0, 5);
            const response = await fetch('/api/tools/password-range', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, credentials: 'omit', body: JSON.stringify({ prefix }),
            });
            if (!response.ok) throw new Error('unavailable');
            const line = (await response.text()).split('\n').find(entry => entry.startsWith(`${hash.slice(5)}:`));
            const count = line ? Number.parseInt(line.slice(36), 10) || 0 : 0;
            result.replaceChildren(el('div', { class: `tool-verdict tool-verdict-${count ? 'bad' : 'good'}` },
                el('strong', { text: count ? text.leaked(count.toLocaleString(lang)) : text.clean }),
                el('p', { text: count ? text.leakedMore : text.cleanMore }),
                el('p', { class: 'tool-muted', text: text.sent(prefix) })));
        } catch {
            result.replaceChildren(el('p', { text: text.failed }));
        } finally {
            submit.disabled = false;
        }
    }

    // 20 characters without look-alikes: over 110 bits. Rejection sampling keeps
    // every character equally likely.
    function generate() {
        const alphabet = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_!?';
        const limit = 256 - (256 % alphabet.length);
        let password = '';
        while (password.length < 20) {
            for (const byte of crypto.getRandomValues(new Uint8Array(32))) {
                if (byte < limit && password.length < 20) password += alphabet[byte % alphabet.length];
            }
        }
        generated.replaceChildren(el('p', { class: 'tool-muted', text: text.made }), snippet(password));
    }
})();
