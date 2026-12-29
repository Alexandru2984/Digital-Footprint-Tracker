// The interactive tools, in both languages: the hub (/tools/) and one page per
// tool. `app` marks the pages whose content is a tool; its script fills
// #tool-app.
const toolScripts = name => ['/tools.js', `/${name}.js`];

export const toolKeys = ['email-security-check', 'browser-fingerprint-test', 'photo-metadata-remover', 'email-header-analyzer', 'leaked-password-check', 'spf-dmarc-generator', 'privacy-checkup'];

export const toolPages = [
    {
        slug: 'tools',
        title: 'Free Privacy & Security Tools — No Account, Nothing Stored',
        description: 'Check a domain, create SPF and DMARC records, test your browser fingerprint, remove photo metadata, trace an email and check a password. Free, no account.',
        h1: 'Privacy and security tools',
        lead: 'Seven free tools that need no account. Most of them run entirely in your browser.',
        hub: true,
        body: `
<h2>What happens to what you enter</h2>
<p>Photos, email headers, your browser’s fingerprint and your checkup progress stay on your own device and are never sent. The password check sends five digits of a hash that some thousand other passwords share. The domain check asks this server to read public DNS records, and so does the record generator if you start from what is published now.</p>
<p>To see everything public about an email, username, domain, IP address or phone number, use the <a href="/">scanner</a>.</p>`,
        faq: [
            ['Do I need an account for these tools?', 'No. They work without signing in and have no hidden limits beyond a few checks per minute.'],
            ['Is anything I enter stored?', 'No. Most tools never contact the server with your data. The domain check keeps the public DNS answer for a day so the next visitor gets it faster, without recording who asked.'],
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
    {
        slug: 'spf-dmarc-generator',
        title: 'SPF & DMARC Generator — Records Ready to Publish',
        description: 'Pick the services that send your mail and get the SPF and DMARC records to publish. Starts from your current records, counts DNS lookups, covers domains without mail.',
        h1: 'SPF and DMARC record generator',
        lead: 'Say who sends mail as your domain and copy the records that stop everyone else.',
        app: toolScripts('tool-records'),
        short: 'SPF & DMARC generator',
        summary: 'The exact records that stop others from sending mail as your domain.',
        body: `
<h2>How to roll it out without losing mail</h2>
<ol>
<li><strong>Watch.</strong> Publish the records with the first setting and a report address. Nothing is blocked.</li>
<li><strong>Fix.</strong> After two or three weeks the reports name every server that sends as your domain. Add the ones that are yours and turn on DKIM at each.</li>
<li><strong>Tighten.</strong> Move to the spam folder setting, then to reject.</li>
</ol>
<h2>What each record does</h2>
<ul>
<li><strong>SPF</strong> lists the servers that may send. On its own it does not protect the address people see in the From line.</li>
<li><strong>DKIM</strong> signs each message with a key that only the sender has. Your mail provider generates it.</li>
<li><strong>DMARC</strong> ties the two to the From address and says what to do when neither matches.</li>
</ul>
<h2>Domains that never send mail</h2>
<p>Parked and old domains are popular with forgers because nobody watches them. Tick the box for a domain without mail and publish all four records.</p>`,
        faq: [
            ['Is my domain sent anywhere?', 'The records are put together in your browser. Only the button that reads what is published now asks our server, which looks up public DNS records.'],
            ['Can I have two SPF records?', 'No. With two, receivers treat SPF as broken. Put every sender in one record.'],
            ['Why does SPF have a limit of 10 lookups?', 'Each include makes the receiver ask DNS again, and the standard stops at 10. Past that the record counts as an error. The generator adds up the lookups of the services you choose.'],
        ],
    },
    {
        slug: 'privacy-checkup',
        title: 'Privacy Checkup — 15 Steps to Shrink Your Digital Footprint',
        description: 'A practical checklist for securing your accounts and removing what strangers can find about you, with direct links to the right settings. Progress stays in your browser.',
        h1: 'Privacy checkup',
        lead: 'Fifteen steps, the most important first. Tick them off as you go; you can stop and come back.',
        app: toolScripts('tool-checkup'),
        short: 'Privacy checkup',
        summary: 'Fifteen steps to lock your accounts and shrink what is public about you.',
        body: `
<h2>Your email account first</h2>
<p>Whoever controls your email can reset almost every other password.</p>
<ul class="checkup">
<li data-step="email-password"><div><strong>Give your email its own password</strong><p>Long, and used nowhere else. <a href="/leaked-password-check/">Check whether the current one has leaked</a>.</p></div></li>
<li data-step="email-2fa"><div><strong>Turn on a passkey or two-factor authentication</strong><p>Prefer a passkey or an authenticator app to text messages. <a href="https://myaccount.google.com/security-checkup" rel="noopener">Google security checkup</a> · <a href="https://account.microsoft.com/security" rel="noopener">Microsoft security</a> · <a href="https://account.apple.com/" rel="noopener">Apple Account</a>.</p></div></li>
<li data-step="email-recovery"><div><strong>Check the recovery address and phone number</strong><p>Remove old numbers and addresses you no longer control. They are a way in.</p></div></li>
<li data-step="email-forwarding"><div><strong>Look for forwarding rules you did not create</strong><p>Someone who was in your account once can keep receiving copies of your mail through a rule or filter.</p></div></li>
</ul>
<h2>Passwords and old accounts</h2>
<ul class="checkup">
<li data-step="manager"><div><strong>Use a password manager</strong><p>It creates and remembers a different password for each site, so one leak stays one leak.</p></div></li>
<li data-step="breaches"><div><strong>See which leaks you are in</strong><p>Run a <a href="/data-breach-check/">data breach check</a> on your address and change the passwords of the sites it lists.</p></div></li>
<li data-step="old-accounts"><div><strong>Delete accounts you no longer use</strong><p>Search your mailbox for “welcome” and “verify your email” to find them. <a href="https://justdeleteme.xyz/" rel="noopener">JustDeleteMe</a> links to the deletion page of many services.</p></div></li>
<li data-step="connected-apps"><div><strong>Remove apps connected to your accounts</strong><p>Old games and quizzes can still read your data. <a href="https://myaccount.google.com/connections" rel="noopener">Google connections</a>.</p></div></li>
</ul>
<h2>What strangers can see</h2>
<ul class="checkup">
<li data-step="search-yourself"><div><strong>Search for yourself</strong><p>Put your name, your usual username and your phone number in quotes in a search engine, then <a href="/">scan your username and email here</a>.</p></div></li>
<li data-step="google-results"><div><strong>Ask Google to remove your contact details</strong><p><a href="https://myactivity.google.com/results-about-you" rel="noopener">Results about you</a> finds pages with your phone, address or email and takes removal requests. It is not available in every country.</p></div></li>
<li data-step="social-audience"><div><strong>Limit who sees your social profiles</strong><p>Friends list, phone number, email, old posts. <a href="https://www.facebook.com/privacy/checkup" rel="noopener">Facebook</a> · <a href="https://accountscenter.instagram.com/" rel="noopener">Instagram</a> · <a href="https://www.linkedin.com/mypreferences/d/categories/privacy" rel="noopener">LinkedIn</a> · <a href="https://x.com/settings/privacy_and_safety" rel="noopener">X</a>.</p></div></li>
<li data-step="photos"><div><strong>Clean photos before you send them as files</strong><p>They can contain the place where they were taken. <a href="/photo-metadata-remover/">See and remove it</a>.</p></div></li>
</ul>
<h2>Tracking</h2>
<ul class="checkup">
<li data-step="activity"><div><strong>Switch off activity history and ad personalisation</strong><p><a href="https://myaccount.google.com/privacycheckup" rel="noopener">Google privacy checkup</a> · <a href="https://myadcenter.google.com/" rel="noopener">Google ads</a> · <a href="https://account.microsoft.com/privacy" rel="noopener">Microsoft privacy</a>.</p></div></li>
<li data-step="phone-permissions"><div><strong>Review app permissions on your phone</strong><p>Location, microphone, contacts and photos. “Only while using the app” is enough for most.</p></div></li>
<li data-step="browser"><div><strong>Block trackers in your browser</strong><p>Use strict tracking protection, then <a href="/browser-fingerprint-test/">test your browser’s fingerprint</a>.</p></div></li>
</ul>`,
        faq: [
            ['Who can see my progress?', 'Only you. The ticks are kept in this browser and never sent. Clearing the site’s data removes them.'],
            ['I only have ten minutes. What matters most?', 'The first two steps: a password used only for your email, and a passkey or two-factor authentication on it.'],
            ['Can I remove everything about me from the internet?', 'No. Public records, old leaks and copies made by others stay. You can still make yourself much harder to find and to impersonate.'],
        ],
    },
];

export const roToolPages = [
    {
        key: 'tools', slug: 'instrumente',
        title: 'Instrumente gratuite de confidențialitate și securitate',
        description: 'Verifică securitatea emailului unui domeniu, vezi amprenta browserului, șterge metadatele din poze, analizează antetul unui email și află dacă o parolă s-a scurs.',
        h1: 'Instrumente de confidențialitate și securitate',
        lead: 'Șapte instrumente gratuite, fără cont. Cele mai multe rulează în întregime în browserul tău.',
        hub: true,
        body: `
<h2>Ce se întâmplă cu datele introduse</h2>
<p>Pozele, antetele de email, amprenta browserului și progresul verificării rămân pe dispozitivul tău și nu sunt trimise nicăieri. Verificarea parolei trimite cinci cifre dintr-un hash, aceleași pentru vreo mie de alte parole. Verificarea domeniului îi cere serverului nostru să citească înregistrări DNS publice, la fel și generatorul, dacă pornești de la ce e publicat acum.</p>
<p>Ca să vezi tot ce e public despre un email, un username, un domeniu, un IP sau un număr de telefon, folosește <a href="/">scanerul</a>.</p>`,
        faq: [
            ['Am nevoie de cont?', 'Nu. Instrumentele merg fără autentificare; singura limită e de câteva verificări pe minut.'],
            ['Se păstrează ceva din ce introduc?', 'Nu. Cele mai multe instrumente nu trimit deloc datele tale la server. Verificarea domeniului păstrează o zi răspunsul DNS public, ca următorul vizitator să îl primească mai repede, fără să noteze cine a întrebat.'],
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
    {
        key: 'spf-dmarc-generator', slug: 'generator-spf-dmarc',
        title: 'Generator SPF și DMARC — înregistrări gata de publicat',
        description: 'Alege serviciile care îți trimit mailul și primești înregistrările SPF și DMARC de publicat. Pornește de la cele actuale și numără căutările DNS.',
        h1: 'Generator de înregistrări SPF și DMARC',
        lead: 'Spune cine trimite mail în numele domeniului tău și copiază înregistrările care îi opresc pe toți ceilalți.',
        app: toolScripts('tool-records'),
        short: 'Generator SPF și DMARC',
        summary: 'Înregistrările exacte care îi opresc pe alții să trimită mail în numele domeniului tău.',
        body: `
<h2>Cum le introduci fără să pierzi mailuri</h2>
<ol>
<li><strong>Observă.</strong> Publică înregistrările cu prima setare și o adresă pentru rapoarte. Nu se blochează nimic.</li>
<li><strong>Repară.</strong> După două-trei săptămâni, rapoartele arată fiecare server care trimite în numele domeniului. Adaugă-le pe ale tale și activează DKIM la fiecare.</li>
<li><strong>Strânge.</strong> Treci la setarea cu spam, apoi la respingere.</li>
</ol>
<h2>Ce face fiecare înregistrare</h2>
<ul>
<li><strong>SPF</strong> enumeră serverele care au voie să trimită. Singur nu protejează adresa pe care oamenii o văd la expeditor.</li>
<li><strong>DKIM</strong> semnează fiecare mesaj cu o cheie pe care o are doar expeditorul. O generează furnizorul tău de mail.</li>
<li><strong>DMARC</strong> le leagă pe amândouă de adresa expeditorului și spune ce se întâmplă când niciuna nu se potrivește.</li>
</ul>
<h2>Domenii care nu trimit niciodată mail</h2>
<p>Domeniile vechi sau parcate sunt preferate de falsificatori, pentru că nu le urmărește nimeni. Bifează opțiunea pentru domeniu fără mail și publică toate cele patru înregistrări.</p>`,
        faq: [
            ['Domeniul meu e trimis undeva?', 'Înregistrările sunt alcătuite în browserul tău. Doar butonul care citește ce e publicat acum întreabă serverul nostru, care caută înregistrări DNS publice.'],
            ['Pot avea două înregistrări SPF?', 'Nu. Cu două, destinatarii consideră SPF defect. Pune toți expeditorii într-o singură înregistrare.'],
            ['De ce are SPF o limită de 10 căutări?', 'Fiecare include îl pune pe destinatar să întrebe din nou DNS-ul, iar standardul se oprește la 10. Peste limită, înregistrarea e tratată ca eroare. Generatorul adună căutările serviciilor alese.'],
        ],
    },
    {
        key: 'privacy-checkup', slug: 'verificare-confidentialitate',
        title: 'Verificare de confidențialitate — 15 pași practici',
        description: 'O listă practică pentru a-ți securiza conturile și a reduce ce pot găsi străinii despre tine, cu linkuri directe la setări. Progresul rămâne în browserul tău.',
        h1: 'Verificare de confidențialitate',
        lead: 'Cincisprezece pași, cu cei mai importanți la început. Bifează-i pe rând; te poți opri și reveni.',
        app: toolScripts('tool-checkup'),
        short: 'Verificare confidențialitate',
        summary: 'Cincisprezece pași ca să îți blochezi conturile și să reduci ce e public despre tine.',
        body: `
<h2>Întâi contul de email</h2>
<p>Cine îți controlează emailul poate reseta aproape orice altă parolă.</p>
<ul class="checkup">
<li data-step="email-password"><div><strong>Pune la email o parolă doar a lui</strong><p>Lungă și nefolosită în altă parte. <a href="/ro/verificare-parola/">Verifică dacă cea actuală s-a scurs</a>.</p></div></li>
<li data-step="email-2fa"><div><strong>Activează un passkey sau autentificarea în doi pași</strong><p>Preferă un passkey sau o aplicație de autentificare în locul SMS-ului. <a href="https://myaccount.google.com/security-checkup" rel="noopener">Verificarea securității Google</a> · <a href="https://account.microsoft.com/security" rel="noopener">Securitate Microsoft</a> · <a href="https://account.apple.com/" rel="noopener">Contul Apple</a>.</p></div></li>
<li data-step="email-recovery"><div><strong>Verifică adresa și telefonul de recuperare</strong><p>Scoate numerele și adresele vechi pe care nu le mai controlezi. Sunt o cale de intrare.</p></div></li>
<li data-step="email-forwarding"><div><strong>Caută reguli de redirecționare pe care nu le-ai făcut tu</strong><p>Cineva care a intrat o dată în cont poate primi în continuare copii ale mailurilor printr-o regulă sau un filtru.</p></div></li>
</ul>
<h2>Parole și conturi vechi</h2>
<ul class="checkup">
<li data-step="manager"><div><strong>Folosește un manager de parole</strong><p>Creează și ține minte câte o parolă diferită pentru fiecare site, așa că o scurgere rămâne o singură scurgere.</p></div></li>
<li data-step="breaches"><div><strong>Vezi în ce scurgeri apari</strong><p>Fă o <a href="/ro/verificare-bresa-date/">verificare a breșelor de date</a> pentru adresa ta și schimbă parolele site-urilor găsite.</p></div></li>
<li data-step="old-accounts"><div><strong>Șterge conturile pe care nu le mai folosești</strong><p>Caută în mailuri „bun venit” și „confirmă adresa” ca să le găsești. <a href="https://justdeleteme.xyz/" rel="noopener">JustDeleteMe</a> are linkuri către pagina de ștergere a multor servicii.</p></div></li>
<li data-step="connected-apps"><div><strong>Scoate aplicațiile conectate la conturile tale</strong><p>Jocuri și teste vechi îți pot citi încă datele. <a href="https://myaccount.google.com/connections" rel="noopener">Conexiuni Google</a>.</p></div></li>
</ul>
<h2>Ce pot vedea străinii</h2>
<ul class="checkup">
<li data-step="search-yourself"><div><strong>Caută-te pe tine</strong><p>Pune numele, username-ul obișnuit și numărul de telefon între ghilimele într-un motor de căutare, apoi <a href="/">scanează-ți aici username-ul și emailul</a>.</p></div></li>
<li data-step="google-results"><div><strong>Cere-i lui Google să îți scoată datele de contact</strong><p><a href="https://myactivity.google.com/results-about-you" rel="noopener">Rezultate despre tine</a> găsește pagini cu telefonul, adresa sau emailul tău și primește cereri de eliminare. Nu e disponibil în toate țările.</p></div></li>
<li data-step="social-audience"><div><strong>Limitează cine îți vede profilurile</strong><p>Lista de prieteni, telefonul, emailul, postările vechi. <a href="https://www.facebook.com/privacy/checkup" rel="noopener">Facebook</a> · <a href="https://accountscenter.instagram.com/" rel="noopener">Instagram</a> · <a href="https://www.linkedin.com/mypreferences/d/categories/privacy" rel="noopener">LinkedIn</a> · <a href="https://x.com/settings/privacy_and_safety" rel="noopener">X</a>.</p></div></li>
<li data-step="photos"><div><strong>Curăță pozele înainte să le trimiți ca fișiere</strong><p>Pot conține locul în care au fost făcute. <a href="/ro/sterge-metadate-poze/">Vezi-l și șterge-l</a>.</p></div></li>
</ul>
<h2>Urmărire</h2>
<ul class="checkup">
<li data-step="activity"><div><strong>Oprește istoricul activității și reclamele personalizate</strong><p><a href="https://myaccount.google.com/privacycheckup" rel="noopener">Verificarea confidențialității Google</a> · <a href="https://myadcenter.google.com/" rel="noopener">Reclame Google</a> · <a href="https://account.microsoft.com/privacy" rel="noopener">Confidențialitate Microsoft</a>.</p></div></li>
<li data-step="phone-permissions"><div><strong>Verifică permisiunile aplicațiilor din telefon</strong><p>Locație, microfon, contacte și poze. Pentru cele mai multe ajunge „Doar când folosești aplicația”.</p></div></li>
<li data-step="browser"><div><strong>Blochează trackerele din browser</strong><p>Pune protecția împotriva urmăririi pe strict, apoi <a href="/ro/test-amprenta-browser/">testează amprenta browserului</a>.</p></div></li>
</ul>`,
        faq: [
            ['Cine îmi vede progresul?', 'Doar tu. Bifele se păstrează în acest browser și nu sunt trimise nicăieri. Dispar dacă ștergi datele site-ului.'],
            ['Am doar zece minute. Ce contează cel mai mult?', 'Primii doi pași: o parolă folosită doar la email și un passkey sau autentificarea în doi pași pe el.'],
            ['Pot șterge de pe internet tot ce e despre mine?', 'Nu. Registrele publice, scurgerile vechi și copiile făcute de alții rămân. Poți totuși să fii mult mai greu de găsit și de imitat.'],
        ],
    },
];

/** Added to the existing guide, which is now a live checker too. */
export const domainCheckApp = toolScripts('tool-domain');
export const domainCheckSummary = {
    en: 'Whether anyone can send mail as your domain, and the records that stop it.',
    ro: 'Dacă poate trimite cineva mail în numele domeniului tău și înregistrările care opresc asta.',
};
