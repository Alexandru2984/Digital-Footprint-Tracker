// The interactive tools, in both languages: the hub (/tools/) and one page per
// tool. `app` marks the pages whose content is a tool; its script fills
// #tool-app.
const toolScripts = name => ['/tools.js', `/${name}.js`];

export const toolKeys = ['email-security-check', 'browser-fingerprint-test', 'photo-metadata-remover', 'email-header-analyzer', 'leaked-password-check'];

export const toolPages = [
    {
        slug: 'tools',
        title: 'Free Privacy & Security Tools — No Account, Nothing Stored',
        description: 'Check a domain’s email security, see your browser fingerprint, remove photo metadata, analyze email headers and check a password for leaks. Free, no account.',
        h1: 'Privacy and security tools',
        lead: 'Five quick checks that need no account. Three of them run entirely in your browser.',
        hub: true,
        body: `
<h2>What happens to what you enter</h2>
<p>Photos, email headers and your browser’s fingerprint are read on your own device and never sent. The password check sends five digits of a hash that some thousand other passwords share. The domain check asks this server to read public DNS records.</p>
<p>To see everything public about an email, username, domain, IP address or phone number, use the <a href="/">scanner</a>.</p>`,
        faq: [
            ['Do I need an account for these tools?', 'No. They work without signing in and have no hidden limits beyond a few checks per minute.'],
            ['Is anything I enter stored?', 'No. Three tools never contact the server with your data. The domain check keeps the public DNS answer for a day so the next visitor gets it faster, without recording who asked.'],
        ],
    },
    {
        slug: 'browser-fingerprint-test',
        title: 'Browser Fingerprint Test — See How Sites Recognise You',
        description: 'See the fingerprint your browser gives every website: canvas, graphics card, fonts, screen and more. Compare a private window with a normal one. Runs on your device.',
        h1: 'Browser fingerprint test',
        lead: 'Sites can recognise a browser without cookies, by the small differences between devices. See what yours gives away, and whether private mode changes it.',
        app: toolScripts('tool-fingerprint'),
        short: 'Browser fingerprint',
        summary: 'What makes your browser recognisable without cookies.',
        body: `
<h2>Try this: does private mode hide you?</h2>
<ol>
<li>Run the test and copy your fingerprint.</li>
<li>Open this page in a private or incognito window and run it again.</li>
<li>Paste the first fingerprint into the box. If they match, private mode does not stop this kind of tracking.</li>
</ol>
<h2>What a fingerprint is</h2>
<p>A page can ask a browser about its screen, language, time zone, graphics card and fonts, and can have it draw a hidden picture whose pixels vary slightly from one device to the next. No single answer names you. Together they can be rare enough to pick you out again, and unlike a cookie there is nothing to delete.</p>
<h2>What helps</h2>
<ul>
<li><strong>Tor Browser</strong> and the <strong>Mullvad Browser</strong> make every user look the same. This is the strongest protection.</li>
<li><strong>Firefox</strong>: set Enhanced Tracking Protection to Strict. <strong>Brave</strong> and <strong>Safari</strong> reduce or alter some of these answers by default.</li>
<li>Rare extensions, unusual fonts and custom window sizes make you easier to recognise, not harder.</li>
<li>A VPN changes your address, not your fingerprint.</li>
</ul>`,
        faq: [
            ['Is my fingerprint sent anywhere?', 'No. It is computed on your device and shown only to you. The one request the test makes asks our network provider which address you connect from, to show it to you.'],
            ['Does a matching fingerprint prove it is the same person?', 'No. Identical devices with the same settings, such as phones of the same model, can share one. Trackers combine it with your address and habits.'],
            ['Why does my fingerprint change on its own?', 'A browser or system update changes it, and so does moving to another screen. Some browsers also alter the canvas on purpose, which this test points out.'],
        ],
    },
    {
        slug: 'photo-metadata-remover',
        title: 'Photo Metadata Viewer & Remover — EXIF and GPS, No Upload',
        description: 'See the location, camera, date and author hidden in a photo and download a copy without them. Works on JPEG, PNG and WebP in your browser. The photo is never uploaded.',
        h1: 'Photo metadata viewer and remover',
        lead: 'A photo can carry the exact place and time it was taken. See what yours says and save a copy that says nothing.',
        app: toolScripts('tool-photo'),
        short: 'Photo metadata',
        summary: 'The place, time and camera hidden in a picture, and a copy without them.',
        body: `
<h2>What a photo can give away</h2>
<ul>
<li><strong>Location</strong>: phones store GPS coordinates, often accurate to a few metres. A picture taken at home gives away the address.</li>
<li><strong>Device</strong>: make, model and sometimes the serial number, which ties separate photos to the same camera.</li>
<li><strong>Time and author</strong>: when it was taken, the editing program, the name set in the camera.</li>
</ul>
<h2>How the clean copy is made</h2>
<p>Only the metadata blocks are left out. The picture data is copied as it is, without recompression, so the quality stays the same. The colour profile and the rotation are kept, because without them the picture would look wrong.</p>
<div class="note">Large social networks usually remove this data when they publish a photo. Email, cloud links and files sent as documents keep it.</div>`,
        faq: [
            ['Is my photo uploaded?', 'No. It is read and rewritten in your browser. You can disconnect from the internet after the page loads and it still works.'],
            ['Does it lower the picture quality?', 'No. The compressed picture data is copied byte for byte.'],
            ['Does it work with iPhone photos?', 'With the JPEG copies, yes. HEIC files are not supported: share the photo as JPEG first, or set the camera to “Most Compatible”.'],
            ['Can the place still be found from the picture itself?', 'Sometimes. Street signs, landmarks and reflections stay visible. Removing metadata hides only the hidden data.'],
        ],
    },
    {
        slug: 'email-header-analyzer',
        title: 'Email Header Analyzer — Trace the Sender & Spot Phishing',
        description: 'Paste an email’s headers to see its route, the first sending server, SPF, DKIM and DMARC results, and signs of phishing. Runs in your browser; nothing is sent.',
        h1: 'Email header analyzer',
        lead: 'Find out where an email really came from, whether the sender was confirmed, and what does not add up.',
        app: toolScripts('tool-headers'),
        short: 'Email headers',
        summary: 'Where a message really came from, and what looks wrong.',
        body: `
<h2>How to copy the headers</h2>
<ul>
<li><strong>Gmail</strong>: open the message, choose the three dots, then “Show original”.</li>
<li><strong>Outlook on the web</strong>: three dots, “View”, then “View message source”.</li>
<li><strong>Apple Mail</strong>: “View”, “Message”, “All Headers”.</li>
<li><strong>Thunderbird</strong>: “View”, “Message Source”.</li>
</ul>
<h2>How to read the result</h2>
<p><strong>DMARC</strong> is the result that matters most: it passes only when the domain you see in “From” is the one that was confirmed. <strong>SPF</strong> and <strong>DKIM</strong> can pass for a completely different domain.</p>
<p>The route is written by each server the message went through, newest at the top of the headers. Everything before the first server you trust could have been invented by the sender.</p>
<p>Want to stop others from sending as your own domain? Run the <a href="/email-security-check/">domain email security check</a>.</p>`,
        faq: [
            ['Can I find the sender’s location?', 'Rarely. Gmail, Outlook and other large services hide the sender’s own address, so the first public address belongs to their servers. A small or misconfigured mail server may show more.'],
            ['All checks passed. Is the message safe?', 'Not necessarily. Scammers can set up authentication for their own domains. Passing means the domain is real, not that its owner is honest.'],
            ['Are the headers I paste sent to a server?', 'No. They are analyzed in your browser. Following a lookup link opens the scanner with that address filled in.'],
        ],
    },
    {
        slug: 'leaked-password-check',
        title: 'Leaked Password Check — Private, Without Sending the Password',
        description: 'Check whether a password appears in known data leaks. It is hashed on your device and only five digits of the hash are sent. Includes a strong password generator.',
        h1: 'Leaked password check',
        lead: 'See whether a password is on the lists attackers use, without revealing it to anyone.',
        app: toolScripts('tool-password'),
        short: 'Leaked password',
        summary: 'Whether a password is already on attackers’ lists, without revealing it.',
        body: `
<h2>How it stays private</h2>
<ol>
<li>Your browser turns the password into a SHA-1 hash: 40 digits that cannot simply be turned back.</li>
<li>Only the first 5 digits are sent. Some thousand leaked passwords share them, so they do not say which one is yours.</li>
<li>The answer lists every leaked hash that starts with those digits, and your browser looks for yours in it.</li>
</ol>
<p>The list is <a href="https://haveibeenpwned.com/Passwords" rel="noopener">Pwned Passwords</a> by Have I Been Pwned.</p>
<h2>If your password was leaked</h2>
<ol>
<li>Change it everywhere you used it, starting with your email: whoever controls it can reset the rest.</li>
<li>Let a password manager create a different one for each site.</li>
<li>Turn on two-factor authentication or a passkey where you can.</li>
</ol>
<p>To see which leaks your address appears in, use the <a href="/data-breach-check/">data breach check</a>.</p>`,
        faq: [
            ['Is it safe to type my real password here?', 'The password never leaves the page, and the code is open source. If you would rather not type it anywhere, a password manager can run the same check for you.'],
            ['The password was not found. Is it strong?', 'Not necessarily. It only means it is not in the known leaks. Short or predictable passwords can still be guessed.'],
        ],
    },
];

export const roToolPages = [
    {
        key: 'tools', slug: 'instrumente',
        title: 'Instrumente gratuite de confidențialitate și securitate',
        description: 'Verifică securitatea emailului unui domeniu, vezi amprenta browserului, șterge metadatele din poze, analizează antetul unui email și află dacă o parolă s-a scurs.',
        h1: 'Instrumente de confidențialitate și securitate',
        lead: 'Cinci verificări rapide, fără cont. Trei dintre ele rulează în întregime în browserul tău.',
        hub: true,
        body: `
<h2>Ce se întâmplă cu datele introduse</h2>
<p>Pozele, antetele de email și amprenta browserului sunt citite pe dispozitivul tău și nu sunt trimise nicăieri. Verificarea parolei trimite cinci cifre dintr-un hash, aceleași pentru vreo mie de alte parole. Verificarea domeniului îi cere serverului nostru să citească înregistrări DNS publice.</p>
<p>Ca să vezi tot ce e public despre un email, un username, un domeniu, un IP sau un număr de telefon, folosește <a href="/">scanerul</a>.</p>`,
        faq: [
            ['Am nevoie de cont?', 'Nu. Instrumentele merg fără autentificare; singura limită e de câteva verificări pe minut.'],
            ['Se păstrează ceva din ce introduc?', 'Nu. Trei instrumente nu trimit deloc datele tale la server. Verificarea domeniului păstrează o zi răspunsul DNS public, ca următorul vizitator să îl primească mai repede, fără să noteze cine a întrebat.'],
        ],
    },
    {
        key: 'browser-fingerprint-test', slug: 'test-amprenta-browser',
        title: 'Test amprentă browser — vezi cum te recunosc site-urile',
        description: 'Vezi amprenta pe care browserul tău o lasă pe orice site: canvas, placă video, fonturi, ecran. Compară fereastra privată cu cea normală. Rulează pe dispozitivul tău.',
        h1: 'Test de amprentă a browserului',
        lead: 'Un site poate recunoaște un browser fără cookie-uri, după micile diferențe dintre dispozitive. Vezi ce dezvăluie al tău și dacă modul privat schimbă ceva.',
        app: toolScripts('tool-fingerprint'),
        short: 'Amprentă browser',
        summary: 'Ce face browserul tău ușor de recunoscut fără cookie-uri.',
        body: `
<h2>Încearcă: te ascunde modul privat?</h2>
<ol>
<li>Rulează testul și copiază amprenta.</li>
<li>Deschide pagina într-o fereastră privată (incognito) și rulează-l din nou.</li>
<li>Lipește prima amprentă în câmpul de comparație. Dacă sunt identice, modul privat nu oprește acest tip de urmărire.</li>
</ol>
<h2>Ce este o amprentă de browser</h2>
<p>O pagină poate întreba browserul despre ecran, limbă, fus orar, placă video și fonturi și îl poate pune să deseneze o imagine ascunsă, ai cărei pixeli diferă puțin de la un dispozitiv la altul. Niciun răspuns nu te identifică singur. Împreună pot fi destul de rare încât să fii recunoscut și, spre deosebire de un cookie, nu ai ce șterge.</p>
<h2>Ce ajută</h2>
<ul>
<li><strong>Tor Browser</strong> și <strong>Mullvad Browser</strong> îi fac pe toți utilizatorii să arate la fel. E cea mai bună protecție.</li>
<li><strong>Firefox</strong>: pune protecția împotriva urmăririi pe „Strictă”. <strong>Brave</strong> și <strong>Safari</strong> reduc sau modifică implicit o parte din răspunsuri.</li>
<li>Extensiile rare, fonturile neobișnuite și ferestrele redimensionate te fac mai ușor de recunoscut.</li>
<li>Un VPN îți schimbă adresa, nu amprenta.</li>
</ul>`,
        faq: [
            ['Amprenta mea e trimisă undeva?', 'Nu. E calculată pe dispozitivul tău și o vezi doar tu. Singura cerere făcută de test întreabă furnizorul nostru de rețea de la ce adresă te conectezi, ca să ți-o arate.'],
            ['Aceeași amprentă înseamnă sigur aceeași persoană?', 'Nu. Dispozitive identice, cu aceleași setări, pot avea aceeași amprentă, de exemplu două telefoane de același model. Cei care urmăresc o combină cu adresa și obiceiurile tale.'],
            ['De ce se schimbă singură amprenta?', 'O schimbă o actualizare a browserului sau a sistemului ori mutarea pe alt ecran. Unele browsere modifică intenționat desenul canvas, iar testul îți spune când se întâmplă.'],
        ],
    },
    {
        key: 'photo-metadata-remover', slug: 'sterge-metadate-poze',
        title: 'Șterge metadatele din poze — EXIF și GPS, fără încărcare',
        description: 'Vezi locația, aparatul, data și autorul ascunse într-o poză și descarcă o copie fără ele. JPEG, PNG și WebP, direct în browser. Poza nu e încărcată nicăieri.',
        h1: 'Vezi și șterge metadatele din poze',
        lead: 'O poză poate conține locul și ora exacte la care a fost făcută. Vezi ce spune a ta și salvează o copie care nu spune nimic.',
        app: toolScripts('tool-photo'),
        short: 'Metadate poze',
        summary: 'Locul, ora și aparatul ascunse într-o poză și o copie fără ele.',
        body: `
<h2>Ce poate dezvălui o poză</h2>
<ul>
<li><strong>Locul</strong>: telefoanele salvează coordonatele GPS, adesea cu o precizie de câțiva metri. O poză făcută acasă îți dă de gol adresa.</li>
<li><strong>Aparatul</strong>: marca, modelul și uneori numărul de serie, care leagă poze diferite de același aparat.</li>
<li><strong>Ora și autorul</strong>: când a fost făcută, programul de editare, numele setat în aparat.</li>
</ul>
<h2>Cum e făcută copia curată</h2>
<p>Sunt scoase doar blocurile de metadate. Imaginea e copiată exact, fără recompresie, deci calitatea rămâne aceeași. Profilul de culoare și rotația se păstrează, altfel poza ar arăta greșit.</p>
<div class="note">Rețelele sociale mari șterg de obicei aceste date când publică o poză. Emailul, linkurile din cloud și fișierele trimise ca document le păstrează.</div>`,
        faq: [
            ['Poza mea e încărcată pe server?', 'Nu. E citită și rescrisă în browser. Poți opri internetul după ce se încarcă pagina și tot merge.'],
            ['Scade calitatea imaginii?', 'Nu. Datele imaginii sunt copiate exact.'],
            ['Merge cu poze de pe iPhone?', 'Cu varianta JPEG, da. Fișierele HEIC nu sunt suportate: trimite întâi poza ca JPEG sau setează camera pe „Cel mai compatibil”.'],
            ['Se mai poate afla locul din imagine?', 'Uneori. Indicatoarele, clădirile cunoscute și reflexiile rămân vizibile. Ștergerea metadatelor elimină doar datele ascunse.'],
        ],
    },
    {
        key: 'email-header-analyzer', slug: 'analiza-antet-email',
        title: 'Analiză antet email — află expeditorul real și semnele de phishing',
        description: 'Lipește antetul unui email și vezi traseul, primul server, rezultatele SPF, DKIM și DMARC și semnele de înșelătorie. Rulează în browser; nu trimite nimic.',
        h1: 'Analiză de antet email',
        lead: 'Află de unde a venit de fapt un email, dacă expeditorul a fost confirmat și ce nu se leagă.',
        app: toolScripts('tool-headers'),
        short: 'Antet email',
        summary: 'De unde a venit de fapt un mesaj și ce pare suspect.',
        body: `
<h2>Cum copiezi antetul</h2>
<ul>
<li><strong>Gmail</strong>: deschide mesajul, apasă pe cele trei puncte, apoi „Afișează originalul”.</li>
<li><strong>Outlook pe web</strong>: trei puncte, „Vizualizare”, apoi „Vizualizare sursă mesaj”.</li>
<li><strong>Apple Mail</strong>: meniul de vizualizare, „Mesaj”, apoi toate antetele.</li>
<li><strong>Thunderbird</strong>: „Vizualizare”, „Sursa mesajului”.</li>
</ul>
<h2>Cum citești rezultatul</h2>
<p><strong>DMARC</strong> contează cel mai mult: trece doar dacă domeniul pe care îl vezi la „De la” e cel confirmat. <strong>SPF</strong> și <strong>DKIM</strong> pot trece pentru cu totul alt domeniu.</p>
<p>Traseul e scris de fiecare server prin care a trecut mesajul, cu cel mai nou sus. Tot ce e înainte de primul server în care ai încredere putea fi inventat de expeditor.</p>
<p>Vrei să nu mai poată trimite nimeni în numele domeniului tău? Rulează <a href="/ro/verificare-securitate-email/">verificarea de securitate a emailului</a>.</p>`,
        faq: [
            ['Pot afla unde se află expeditorul?', 'Rar. Gmail, Outlook și alte servicii mari ascund adresa expeditorului, deci prima adresă publică e a serverelor lor. Un server mic sau prost configurat poate arăta mai mult.'],
            ['Toate verificările au trecut. E sigur mesajul?', 'Nu neapărat. Escrocii își pot configura autentificarea pe propriile domenii. Verificările trecute spun că domeniul e real, nu că proprietarul e cinstit.'],
            ['Antetul lipit e trimis la un server?', 'Nu. E analizat în browser. Un link de căutare deschide scanerul cu adresa respectivă completată.'],
        ],
    },
    {
        key: 'leaked-password-check', slug: 'verificare-parola',
        title: 'Verifică dacă o parolă s-a scurs — fără să o trimiți',
        description: 'Află dacă o parolă apare în scurgerile de date cunoscute. E transformată în hash pe dispozitivul tău și se trimit doar cinci cifre. Include un generator de parole.',
        h1: 'Verificare de parolă compromisă',
        lead: 'Vezi dacă o parolă e pe listele folosite de atacatori, fără să o dezvălui cuiva.',
        app: toolScripts('tool-password'),
        short: 'Parolă scursă',
        summary: 'Dacă o parolă e deja pe listele atacatorilor, fără să o dezvălui.',
        body: `
<h2>Cum rămâne privată</h2>
<ol>
<li>Browserul transformă parola într-un hash SHA-1: 40 de cifre din care nu poți reface direct parola.</li>
<li>Se trimit doar primele 5 cifre. Vreo mie de parole scurse au același început, deci ele nu spun care e a ta.</li>
<li>Răspunsul conține toate hash-urile scurse care încep așa, iar browserul îl caută pe al tău printre ele.</li>
</ol>
<p>Lista este <a href="https://haveibeenpwned.com/Passwords" rel="noopener">Pwned Passwords</a>, de la Have I Been Pwned.</p>
<h2>Dacă parola s-a scurs</h2>
<ol>
<li>Schimb-o peste tot unde ai folosit-o, începând cu emailul: cine îl controlează le poate reseta pe toate celelalte.</li>
<li>Lasă un manager de parole să creeze una diferită pentru fiecare site.</li>
<li>Activează autentificarea în doi pași sau un passkey unde poți.</li>
</ol>
<p>Ca să vezi în ce scurgeri apare adresa ta, folosește <a href="/ro/verificare-bresa-date/">verificarea breșelor de date</a>.</p>`,
        faq: [
            ['E sigur să scriu parola mea reală aici?', 'Parola nu părăsește pagina, iar codul e public. Dacă preferi să nu o scrii nicăieri, un manager de parole poate face aceeași verificare.'],
            ['Parola nu a fost găsită. E puternică?', 'Nu neapărat. Înseamnă doar că nu e în scurgerile cunoscute. Parolele scurte sau previzibile tot pot fi ghicite.'],
        ],
    },
];

/** Added to the existing guide, which is now a live checker too. */
export const domainCheckApp = toolScripts('tool-domain');
export const domainCheckSummary = {
    en: 'Whether anyone can send mail as your domain, and the records that stop it.',
    ro: 'Dacă poate trimite cineva mail în numele domeniului tău și înregistrările care opresc asta.',
};
