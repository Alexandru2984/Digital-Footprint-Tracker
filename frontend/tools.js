// Shared by the interactive tool pages. Everything is built with DOM calls and
// textContent: file metadata, mail headers and DNS records are written by
// strangers and must never be parsed as markup.
window.DFT = (() => {
    'use strict';

    const lang = document.documentElement.lang === 'ro' ? 'ro' : 'en';

    function el(tag, attributes = {}, ...children) {
        const node = document.createElement(tag);
        for (const [name, value] of Object.entries(attributes)) {
            if (value === null || value === undefined || value === false) continue;
            if (name === 'class') node.className = value;
            else if (name === 'text') node.textContent = value;
            else if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
            else node.setAttribute(name, value === true ? '' : value);
        }
        node.append(...children.flat(Infinity).filter(child => child !== null && child !== undefined && child !== false));
        return node;
    }

    function svg(tag, attributes = {}, ...children) {
        const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
        for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
        node.append(...children);
        return node;
    }

    const copyText = lang === 'ro' ? { copy: 'Copiază', done: 'Copiat' } : { copy: 'Copy', done: 'Copied' };

    function copyButton(text, label = copyText.copy) {
        return el('button', {
            type: 'button', class: 'tool-copy', text: label,
            onclick: async event => {
                const button = event.currentTarget;
                try {
                    await navigator.clipboard.writeText(text);
                    button.textContent = copyText.done;
                } catch {
                    // No clipboard permission: select the text next to the button instead.
                    const code = button.parentElement.querySelector('code');
                    if (code) window.getSelection().selectAllChildren(code);
                }
                setTimeout(() => { button.textContent = label; }, 1600);
            },
        });
    }

    /** A record or snippet with its copy button. */
    function snippet(text) {
        return el('div', { class: 'tool-snippet' }, el('code', { text }), copyButton(text));
    }

    function chip(kind, text) {
        return el('span', { class: `tool-chip tool-chip-${kind}`, text });
    }

    async function hex(algorithm, data) {
        const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
        const digest = await crypto.subtle.digest(algorithm, bytes);
        return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
    }

    /** The scanner, opened with a target filled in. */
    function scanLink(target, text) {
        return el('a', { href: `/?q=${encodeURIComponent(target)}`, text: text || target });
    }

    // People paste addresses and URLs; the domain is what they mean.
    function domainOf(value) {
        const bare = value.trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/^[^@/]*@/, '').split(/[/?#:]/, 1)[0].replace(/\.$/, '');
        return /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(bare) ? bare : null;
    }

    return { lang, el, svg, copyButton, snippet, chip, hex, scanLink, domainOf };
})();
