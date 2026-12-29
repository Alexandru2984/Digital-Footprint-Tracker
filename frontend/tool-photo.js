// The viewer on /photo-metadata-remover/: shows what a photo says besides the
// picture and writes a copy without it. The file is read in the page and never
// uploaded. The copy keeps the picture data byte for byte: only the metadata
// blocks are left out.
(() => {
    'use strict';
    const app = document.getElementById('tool-app');
    if (!app || !window.DFT) return;
    const { lang, el, chip } = window.DFT;
    const maxBytes = 60 * 1024 * 1024;

    const text = {
        en: {
            choose: 'Choose a photo', drop: 'or drop it here. JPEG, PNG or WebP; it stays on your device.', reading: 'Reading…',
            unsupported: 'This file is not a JPEG, PNG or WebP image.', heic: 'iPhone HEIC photos cannot be read here. Share the photo as JPEG and try that copy.', large: 'That file is over 60 MB.',
            damaged: 'The file is damaged, so it was not changed.', clean: 'No metadata found. This copy is safe to share as far as hidden data goes.',
            place: 'Where it was taken', map: 'Open on a map', altitude: 'Altitude', placeWarning: 'Anyone who gets this file can see this place.',
            device: 'Camera', when: 'When', author: 'Author', other: 'Also in the file', download: 'Download a clean copy', saved: (count, size) => `Removes ${count} metadata blocks (${size}). The picture itself is not recompressed.`,
            fields: {
                make: 'Make', model: 'Model', lens: 'Lens', serial: 'Serial number', software: 'Software', taken: 'Taken', modified: 'Changed', offset: 'Time zone', artist: 'Artist', copyright: 'Copyright', owner: 'Camera owner', description: 'Description', comment: 'Comment',
            },
        },
        ro: {
            choose: 'Alege o poză', drop: 'sau trage-o aici. JPEG, PNG sau WebP; rămâne pe dispozitivul tău.', reading: 'Se citește…',
            unsupported: 'Fișierul nu e o imagine JPEG, PNG sau WebP.', heic: 'Pozele HEIC de pe iPhone nu pot fi citite aici. Trimite poza ca JPEG și încearcă acea copie.', large: 'Fișierul are peste 60 MB.',
            damaged: 'Fișierul e deteriorat, așa că nu a fost modificat.', clean: 'Nu am găsit metadate. Copia poate fi trimisă fără date ascunse.',
            place: 'Unde a fost făcută', map: 'Deschide pe hartă', altitude: 'Altitudine', placeWarning: 'Oricine primește fișierul poate vedea acest loc.',
            device: 'Aparat', when: 'Când', author: 'Autor', other: 'Mai conține', download: 'Descarcă o copie curată', saved: (count, size) => `Elimină ${count} blocuri de metadate (${size}). Imaginea nu e recomprimată.`,
            fields: {
                make: 'Producător', model: 'Model', lens: 'Obiectiv', serial: 'Număr de serie', software: 'Program', taken: 'Făcută', modified: 'Modificată', offset: 'Fus orar', artist: 'Artist', copyright: 'Drepturi de autor', owner: 'Proprietarul aparatului', description: 'Descriere', comment: 'Comentariu',
            },
        },
    }[lang];

    const input = el('input', { id: 'tool-photo', type: 'file', accept: 'image/jpeg,image/png,image/webp', class: 'sr-only', onchange: () => open(input.files[0]) });
    const drop = el('div', {
        class: 'tool-drop',
        ondragover: event => { event.preventDefault(); drop.classList.add('is-over'); },
        ondragleave: () => drop.classList.remove('is-over'),
        ondrop: event => { event.preventDefault(); drop.classList.remove('is-over'); open(event.dataTransfer.files[0]); },
    }, input, el('label', { for: 'tool-photo', class: 'button', text: text.choose }), el('p', { class: 'tool-muted', text: text.drop }));
    const status = el('p', { class: 'tool-status', role: 'status' });
    const results = el('div', { class: 'tool-results' });
    app.replaceChildren(drop, status, results);

    const ascii = (bytes, start, length) => String.fromCharCode(...bytes.subarray(start, start + length));
    const joined = parts => {
        const whole = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
        let at = 0;
        for (const part of parts) { whole.set(part, at); at += part.length; }
        return whole;
    };

    // MARK: containers. Each reader returns { kept, removed: [{ label, bytes }], exif, comments }.

    function readJPEG(bytes) {
        const kept = [bytes.subarray(0, 2)], removed = [], comments = [];
        let exif = null, at = 2;
        while (at < bytes.length) {
            if (bytes[at] !== 0xff) throw new Error('marker');
            while (bytes[at + 1] === 0xff) at += 1;
            const marker = bytes[at + 1];
            // End of the picture. Whatever is appended (a video, a second image)
            // goes with the metadata.
            if (marker === 0xd9) {
                kept.push(bytes.subarray(at, at + 2));
                if (at + 2 < bytes.length) removed.push({ label: 'trailer', bytes: bytes.length - at - 2 });
                break;
            }
            const length = (bytes[at + 2] << 8) | bytes[at + 3];
            const end = at + 2 + length;
            if (length < 2 || !(end <= bytes.length)) throw new Error('segment');
            const segment = bytes.subarray(at, end);
            const label = labelOf(marker, segment);
            if (label === 'Exif' && !exif) exif = segment.subarray(10);
            if (label === 'comment') comments.push(new TextDecoder().decode(segment.subarray(4)));
            if (label) removed.push({ label, bytes: segment.length });
            else kept.push(segment);
            at = end;
            if (marker === 0xda) {
                const next = endOfScan(bytes, at);
                kept.push(bytes.subarray(at, next));
                at = next;
            }
        }
        const orientation = exif ? parseTIFF(exif).orientation : 1;
        // Without this tag a phone photo would turn on its side.
        if (orientation > 1 && orientation <= 8) kept.splice(1, 0, orientationSegment(orientation));
        return { kept, removed, exif, comments };
    }

    function labelOf(marker, segment) {
        if (marker === 0xfe) return 'comment';
        if (marker < 0xe1 || marker > 0xef) return null;
        const id = ascii(segment, 4, 28);
        if (marker === 0xe2 && id.startsWith('ICC_PROFILE')) return null; // colours
        if (marker === 0xee && id.startsWith('Adobe')) return null; // how to decode the colours
        if (id.startsWith('Exif\0')) return 'Exif';
        if (id.startsWith('http://ns.adobe.com')) return 'XMP';
        if (marker === 0xed) return 'IPTC';
        if (id.startsWith('MPF')) return 'MPF';
        return `APP${marker - 0xe0}`;
    }

    /** Where compressed picture data ends: at the next real marker. */
    function endOfScan(bytes, start) {
        for (let at = start; at < bytes.length - 1; at += 1) {
            const next = bytes[at + 1];
            if (bytes[at] === 0xff && next !== 0 && next !== 0xff && !(next >= 0xd0 && next <= 0xd7)) return at;
        }
        return bytes.length;
    }

    function orientationSegment(orientation) {
        return Uint8Array.from([0xff, 0xe1, 0, 34, 0x45, 0x78, 0x69, 0x66, 0, 0, 0x4d, 0x4d, 0, 42, 0, 0, 0, 8, 0, 1,
            0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, orientation, 0, 0, 0, 0, 0, 0]);
    }

    function readPNG(bytes) {
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
        const kept = [bytes.subarray(0, 8)], removed = [], comments = [];
        let exif = null, at = 8;
        while (at < bytes.length) {
            const length = view.getUint32(at), type = ascii(bytes, at + 4, 4), end = at + 12 + length;
            if (end > bytes.length) throw new Error('chunk');
            if (['eXIf', 'tEXt', 'zTXt', 'iTXt', 'tIME'].includes(type)) {
                removed.push({ label: type === 'eXIf' ? 'Exif' : type, bytes: end - at });
                if (type === 'eXIf') exif = bytes.subarray(at + 8, end - 4);
                if (type === 'tEXt') comments.push(new TextDecoder('latin1').decode(bytes.subarray(at + 8, end - 4)).replace('\0', ': '));
            } else kept.push(bytes.subarray(at, end));
            at = end;
            if (type === 'IEND') { if (at < bytes.length) removed.push({ label: 'trailer', bytes: bytes.length - at }); break; }
        }
        return { kept, removed, exif, comments };
    }

    function readWebP(bytes) {
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
        const kept = [bytes.slice(0, 12)], removed = [];
        const end = Math.min(bytes.length, 8 + view.getUint32(4, true));
        let exif = null, at = 12;
        while (at + 8 <= end) {
            const type = ascii(bytes, at, 4), length = view.getUint32(at + 4, true), next = at + 8 + length + (length % 2);
            if (at + 8 + length > bytes.length) throw new Error('chunk');
            if (type === 'EXIF' || type === 'XMP ') {
                removed.push({ label: type === 'EXIF' ? 'Exif' : 'XMP', bytes: next - at });
                if (type === 'EXIF') {
                    const data = bytes.subarray(at + 8, at + 8 + length);
                    exif = ascii(data, 0, 4) === 'Exif' ? data.subarray(6) : data;
                }
            } else {
                const chunk = bytes.slice(at, next);
                if (type === 'VP8X') chunk[8] &= ~0x0c; // no longer has Exif or XMP
                kept.push(chunk);
            }
            at = next;
        }
        if (end < bytes.length) removed.push({ label: 'trailer', bytes: bytes.length - end });
        new DataView(kept[0].buffer).setUint32(4, kept.reduce((sum, part) => sum + part.length, 0) - 8, true);
        return { kept, removed, exif, comments: [] };
    }

    // MARK: Exif

    function parseTIFF(bytes) {
        const found = { orientation: 1 };
        try {
            const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
            const little = view.getUint16(0) === 0x4949;
            const u16 = at => view.getUint16(at, little), u32 = at => view.getUint32(at, little);
            const sizes = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];
            const directory = (start, use) => {
                if (!start || start + 2 > bytes.length) return;
                const count = Math.min(u16(start), 512);
                for (let index = 0; index < count; index += 1) {
                    const entry = start + 2 + index * 12;
                    if (entry + 12 > bytes.length) return;
                    const type = u16(entry + 2), length = u32(entry + 4), size = (sizes[type] || 0) * length;
                    const at = size > 4 ? u32(entry + 8) : entry + 8;
                    if (!size || size > 65536 || at + size > bytes.length) continue;
                    use(u16(entry), {
                        string: () => new TextDecoder().decode(bytes.subarray(at, at + length)).split('\0')[0].trim(),
                        number: () => (type === 3 ? u16(at) : type === 4 ? u32(at) : bytes[at]),
                        ratios: () => Array.from({ length: Math.min(length, 3) }, (unused, item) => u32(at + item * 8) / (u32(at + item * 8 + 4) || 1)),
                    });
                }
            };
            const strings = { 0x010f: 'make', 0x0110: 'model', 0x0131: 'software', 0x0132: 'modified', 0x013b: 'artist', 0x8298: 'copyright', 0x010e: 'description' };
            const detail = { 0x9003: 'taken', 0x9011: 'offset', 0xa430: 'owner', 0xa431: 'serial', 0xa434: 'lens' };
            let exifStart = 0, gpsStart = 0;
            directory(u32(4), (tag, value) => {
                if (strings[tag]) found[strings[tag]] = value.string();
                else if (tag === 0x0112) found.orientation = value.number();
                else if (tag === 0x8769) exifStart = value.number();
                else if (tag === 0x8825) gpsStart = value.number();
            });
            directory(exifStart, (tag, value) => { if (detail[tag]) found[detail[tag]] = value.string(); });
            const gps = {};
            directory(gpsStart, (tag, value) => {
                if (tag === 1 || tag === 3) gps[tag] = value.string();
                if (tag === 5) gps[tag] = value.number();
                if (tag === 2 || tag === 4 || tag === 6) gps[tag] = value.ratios();
            });
            const degrees = ([whole = NaN, minutes = 0, seconds = 0] = []) => whole + minutes / 60 + seconds / 3600;
            const latitude = degrees(gps[2]) * (gps[1] === 'S' ? -1 : 1), longitude = degrees(gps[4]) * (gps[3] === 'W' ? -1 : 1);
            if (Math.abs(latitude) <= 90 && Math.abs(longitude) <= 180 && (latitude || longitude)) {
                found.place = { latitude, longitude, altitude: gps[6] ? gps[6][0] * (gps[5] === 1 ? -1 : 1) : null };
            }
        } catch { /* A truncated block: show what was readable. */ }
        return found;
    }

    // MARK: page

    let ticket = 0, cleanURL = '';
    async function open(file) {
        if (!file) return;
        const mine = ++ticket;
        results.replaceChildren();
        if (cleanURL) { URL.revokeObjectURL(cleanURL); cleanURL = ''; }
        if (file.size > maxBytes) { status.textContent = text.large; return; }
        status.textContent = text.reading;
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (mine !== ticket) return;
        const kind = bytes[0] === 0xff && bytes[1] === 0xd8 ? 'jpeg'
            : ascii(bytes, 1, 3) === 'PNG' ? 'png'
                : ascii(bytes, 0, 4) === 'RIFF' && ascii(bytes, 8, 4) === 'WEBP' ? 'webp' : '';
        if (!kind) { status.textContent = /^ftyp(hei|hev|mif|msf)/.test(ascii(bytes, 4, 7)) ? text.heic : text.unsupported; return; }
        let image;
        try { image = { jpeg: readJPEG, png: readPNG, webp: readWebP }[kind](bytes); } catch { status.textContent = text.damaged; return; }
        status.textContent = '';
        show(file, kind, image);
    }

    function show(file, kind, image) {
        const facts = image.exif ? parseTIFF(image.exif) : {};
        const group = (title, keys, extra = []) => {
            const rows = keys.filter(key => facts[key]).map(key => [text.fields[key], facts[key]]).concat(extra);
            return rows.length > 0 && el('section', { class: 'tool-panel', 'aria-label': title }, el('h2', { text: title }),
                el('dl', { class: 'tool-facts' }, rows.map(([name, value]) => [el('dt', { text: name }), el('dd', { text: value })])));
        };
        const comments = image.comments.map(value => value.slice(0, 500)).filter(Boolean).map(value => [text.fields.comment, value]);
        const totals = new Map();
        for (const { label, bytes } of image.removed) totals.set(label, (totals.get(label) || 0) + bytes);

        const actions = image.removed.length ? cleanCopy(file, kind, image) : el('p', { class: 'note', text: text.clean });
        results.replaceChildren(...[actions, facts.place && place(facts.place),
            group(text.device, ['make', 'model', 'lens', 'serial', 'software']), group(text.when, ['taken', 'offset', 'modified']),
            group(text.author, ['artist', 'copyright', 'owner', 'description'], comments),
            totals.size > 0 && el('section', { class: 'tool-panel', 'aria-label': text.other }, el('h2', { text: text.other }),
                el('p', { class: 'tool-chips' }, [...totals].map(([label, bytes]) => chip('muted', `${label} · ${size(bytes)}`))))].filter(Boolean));
    }

    function cleanCopy(file, kind, image) {
        const type = { jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp' }[kind];
        cleanURL = URL.createObjectURL(new Blob([joined(image.kept)], { type }));
        const name = `clean-${file.name.replace(/\.[^.]*$/, '').slice(0, 80) || 'photo'}.${kind === 'jpeg' ? 'jpg' : kind}`;
        return el('div', { class: 'tool-panel' }, el('a', { class: 'button', href: cleanURL, download: name, text: text.download }),
            el('p', { class: 'tool-muted', text: text.saved(image.removed.length, size(image.removed.reduce((sum, block) => sum + block.bytes, 0))) }));
    }

    function place({ latitude, longitude, altitude }) {
        const spot = `${latitude.toFixed(5)}, ${longitude.toFixed(5)}`;
        const link = `https://www.openstreetmap.org/?mlat=${latitude.toFixed(5)}&mlon=${longitude.toFixed(5)}#map=16/${latitude.toFixed(5)}/${longitude.toFixed(5)}`;
        return el('section', { class: 'tool-panel tool-panel-bad', 'aria-label': text.place }, el('h2', { text: text.place }), el('p', { class: 'tool-id' }, el('code', { text: spot })),
            altitude !== null && el('p', { class: 'tool-muted', text: `${text.altitude}: ${Math.round(altitude)} m` }), el('p', { text: text.placeWarning }),
            el('a', { href: link, target: '_blank', rel: 'noopener noreferrer', text: text.map }));
    }

    const size = bytes => (bytes < 1024 ? `${bytes} B` : bytes < 1048576 ? `${(bytes / 1024).toFixed(1)} KB` : `${(bytes / 1048576).toFixed(1)} MB`);
})();
