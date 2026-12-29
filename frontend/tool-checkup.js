// The checklist on /privacy-checkup/. The steps are plain HTML in the page; this
// makes them tickable and remembers the ticks in this browser only.
(() => {
    'use strict';
    const app = document.getElementById('tool-app');
    const steps = [...document.querySelectorAll('.checkup > li[data-step]')];
    if (!app || !window.DFT || !steps.length) return;
    const { lang, el } = window.DFT;
    const storageKey = 'dft-privacy-checkup';

    const text = {
        en: {
            progress: (done, all) => `${done} of ${all} steps done`, next: 'Next:', finished: 'All done. Come back in six months: settings and leaks change.',
            label: 'Your progress', saved: 'Saved only in this browser.', reset: 'Start over', scan: 'See what is public about you',
        },
        ro: {
            progress: (done, all) => `${done} din ${all} pași făcuți`, next: 'Urmează:', finished: 'Gata. Revino peste șase luni: setările și scurgerile se schimbă.',
            label: 'Progresul tău', saved: 'Salvat doar în acest browser.', reset: 'Ia-o de la capăt', scan: 'Vezi ce e public despre tine',
        },
    }[lang];

    let ticked = new Set();
    try {
        const stored = JSON.parse(localStorage.getItem(storageKey) || '[]');
        if (Array.isArray(stored)) ticked = new Set(stored);
    } catch { /* storage off or unreadable: start empty */ }

    const boxes = steps.map((step, index) => {
        const title = step.querySelector('strong');
        title.id = `step-${step.dataset.step}`;
        const box = el('input', { type: 'checkbox', 'aria-labelledby': title.id, checked: ticked.has(step.dataset.step), onchange: update });
        step.prepend(box);
        title.addEventListener('click', () => { box.click(); });
        return { step, box, title, index };
    });

    const count = el('p', { class: 'tool-count', role: 'status' });
    const meter = el('progress', { max: steps.length, value: 0, 'aria-label': text.label });
    const next = el('p');
    const reset = el('button', {
        type: 'button', class: 'tool-link', text: text.reset,
        onclick: () => { for (const { box } of boxes) box.checked = false; update(); boxes[0].box.focus(); },
    });
    app.replaceChildren(el('section', { class: 'tool-panel', 'aria-label': text.label }, count, meter, next,
        el('div', { class: 'tool-actions' }, el('a', { class: 'button', href: '/', text: text.scan }), reset, el('span', { class: 'tool-muted', text: text.saved }))));
    update();

    function update() {
        const done = boxes.filter(({ box }) => box.checked);
        const open = boxes.find(({ box }) => !box.checked);
        for (const { step, box } of boxes) step.classList.toggle('is-done', box.checked);
        count.textContent = text.progress(done.length, boxes.length);
        meter.value = done.length;
        next.replaceChildren(...(open ? [`${text.next} `, el('a', { href: `#${open.title.id}`, text: open.title.textContent })] : [text.finished]));
        reset.hidden = done.length === 0;
        try { localStorage.setItem(storageKey, JSON.stringify(done.map(({ step }) => step.dataset.step))); } catch { /* storage off */ }
    }
})();
