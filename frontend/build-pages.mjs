#!/usr/bin/env node
// Builds the guide pages (/email-lookup/, /sources/, …) from the definitions
// below into <slug>/index.html, plus sitemap.xml. Static and crawlable: each
// page answers one search intent and links to the scanner. The tool pages
// (guides-tools.mjs) also load a script that fills #tool-app.
// Run with `npm run build:pages`; the output is committed and CI checks that
// a rebuild changes nothing.
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { roHome, roNav, roPages, roSourceGroups } from './guides-ro.mjs';
import { domainCheckApp, domainCheckSummary, roToolPages, toolKeys, toolPages } from './guides-tools.mjs';

const frontendDir = dirname(fileURLToPath(import.meta.url));
const origin = 'https://swift.micutu.com';
const siteName = 'Digital Footprint Tracker';
// Bumped by hand when the guides' content changes; drives <lastmod>.
const contentDate = '2026-12-30';

const escapeHTML = text => String(text)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const jsonLD = data => JSON.stringify(data, null, 2).replace(/</g, '\\u003c');

const nav = [
    ['tools', 'Tools'],
    ['email-lookup', 'Email'], ['username-search', 'Username'], ['domain-osint', 'Domain'],
    ['ip-lookup', 'IP'], ['phone-lookup', 'Phone'], ['data-breach-check', 'Breaches'],
    ['sources', 'Sources'], ['status', 'Status'], ['how-it-works', 'How it works'], ['faq', 'FAQ'],
];

const sourceGroups = [
    ['Email', [
        ['Gravatar', 'Profile, display name and the accounts Gravatar verified for the address'],
        ['GitHub commits and profiles', 'The GitHub account and author name behind an address, from its commits or public profile email'],
        ['keys.openpgp.org', 'Other addresses verified on the same OpenPGP key'],
        ['Ubuntu keyserver', 'Names on public PGP keys that mention the address (unverified, weighed accordingly)'],
        ['Holehe', 'Sites whose account recovery recognises the address (only for an address you have proven is yours)'],
        ['XposedOrNot', 'Data breaches the address appears in, what each exposed and when (free)'],
        ['LeakCheck', 'A second breach index, merged with the first: one breach is counted once, whatever each calls it (free)'],
        ['Have I Been Pwned', 'Breaches and pastes (optional, needs an API key)'],
        ['Email intelligence', 'Deliverability, mailbox provider and disposable-address detection'],
        ['Mail security', 'SPF, DMARC, DKIM, MTA-STS, DNSSEC and CAA of the address’s own domain'],
    ]],
    ['Username', [
        ['480+ sites (Sherlock data)', 'Presence across hundreds of platforms, each hit checked against a name nobody has'],
        ['GitHub', 'Profile, organisations, social accounts, and addresses GitHub verified on the account’s GPG keys'],
        ['GitLab, Codeberg', 'Profiles, names, locations and websites'],
        ['SSH keys', 'The same public SSH key on GitHub, GitLab and Codeberg accounts'],
        ['Profile pictures', 'The same photo on two platforms, compared by a perceptual hash that survives resizing; generated avatars are ignored'],
        ['Keybase', 'Signed proofs tying Twitter, Reddit, Hacker News, GitHub and domains together'],
        ['Mastodon, Bluesky', 'Profiles, verified rel=me links and DNS-verified domain handles'],
        ['DEV Community, Lobsters', 'Profiles and the GitHub, Twitter and Mastodon accounts they list'],
        ['Duolingo', 'A profile’s name, join date and languages; and whether an email address has an account'],
        ['Lichess', 'A player’s real name, country, join date and the accounts the profile lists'],
        ['speedrun.com', 'A runner’s region, join date and the Twitch, YouTube and Twitter accounts they link'],
        ['Linktree', 'Every social account a Linktree page lists, its creation date and country'],
        ['Hugging Face', 'The full name, organisations, homepage and GitHub, Twitter, LinkedIn and Bluesky accounts on a profile'],
        ['Gravatar', 'A profile’s name, location, job and company, and the accounts Gravatar verified by having the owner sign in'],
        ['Codeforces, LeetCode', 'The name, city or country, company and school a programmer gives, and the accounts they list'],
        ['Wattpad', 'A writer’s name, location, join date, website and Facebook'],
        ['TikTok', 'The display name, bio and bio link, and when the account was created'],
        ['YouTube', 'A channel’s name, description, country, join date and the links it lists'],
        ['Substack', 'A writer’s name and bio, the accounts they connected by signing in, and their publication’s domain'],
        ['Mixcloud', 'A DJ’s or show’s name, city, country and join date'],
        ['Wikipedia (Wikimedia)', 'The global account’s home wiki, whose language hints at the editor’s, registration date and edits'],
        ['Telegram, Hacker News, Steam', 'Public profiles'],
        ['Stack Exchange', 'Developer reputation, Stack Overflow profile, location, website and account age'],
        ['npm, PyPI, crates.io, RubyGems, Docker Hub', 'Published packages, gems, crates and container images'],
    ]],
    ['Domain', [
        ['RDAP / WHOIS', 'Registrar, dates and, where not redacted, the registrant’s name, organisation, email and phone'],
        ['DNS', 'A, MX and TXT records, and the services the owner uses (Microsoft 365, Google Workspace, Atlassian, Stripe…)'],
        ['Cloud & edge stack', 'Authoritative DNS, CDN, PaaS and SSO providers detected passively from NS, CNAME and TXT records (Cloudflare, AWS, Fastly, Vercel, Okta…)'],
        ['BIMI & DANE TLSA', 'Brand-authentication BIMI records and SMTP DANE TLSA mail-transport pinning'],
        ['Certificate Transparency', 'Subdomains from issued certificates, and the other domains the same certificates name (crt.sh, with CertSpotter as fallback)'],
        ['Passive DNS & urlscan.io', 'Historical resolutions, observed live hosts, server banners, ASN and TLS issuers'],
        ['Homepage', 'The owner’s accounts marked rel=me, profile links, contact address, phone and author'],
        ['Microsoft 365 tenant', 'The organisation’s name, its tenant and identity provider, and the other domains Microsoft verified for the same owner'],
        ['Tracking IDs', 'The Google Analytics, Tag Manager, AdSense and Meta Pixel IDs the site embeds, and the other sites that embed the same ones (HackerTarget)'],
        ['Web posture', 'TLS, HTTP security headers and server fingerprint'],
        ['Exposed files', 'Content-verified .env, .git, database dumps and backups left public (only on a domain you have proven is yours)'],
        ['Wayback Machine', 'First and last archive snapshot, and how many'],
        ['Typosquats', 'Lookalike domains that resolve'],
        ['Keybase, Bluesky', 'Accounts that proved control of the domain'],
    ]],
    ['IP address', [
        ['InternetDB (Shodan)', 'Open ports, known CVEs and hostnames (free)'],
        ['RIPEstat', 'Routed prefix, origin AS and network operator'],
        ['BGP & RPKI validation', 'Route Origin Authorization (ROA) validity for the routed prefix via RIPEstat'],
        ['RDAP / WHOIS', 'The network the address belongs to'],
        ['Tor Project', 'Whether the address is a current Tor exit relay'],
        ['proxycheck.io', 'Whether the address is a VPN or proxy and which service runs it, or what kind of line it is (residential, business, hosting)'],
        ['GreyNoise', 'Whether the address scans the internet, and its classification'],
        ['Shodan, AbuseIPDB, VirusTotal', 'Services, abuse reports and reputation (optional API keys)'],
    ]],
    ['Phone', [
        ['Abstract phone intelligence', 'Validity, carrier, country, line type and, sometimes, the registered name'],
        ['libphonenumber (offline)', 'Country, the region of the prefix and the range’s original carrier, with no request'],
        ['Found on the way', 'Numbers on a target’s website or domain registration become leads of their own'],
    ]],
];

const pages = [
    {
        slug: 'email-lookup',
        title: 'Email OSINT Lookup — Accounts, Breaches & Owner of an Email',
        description: 'Free email OSINT lookup: find the accounts registered to an address, the person behind it, its PGP keys and the data breaches it appears in — each link scored by how certain it is.',
        h1: 'Email OSINT lookup',
        lead: 'Find out what an email address leads to: the accounts registered with it, the name of the person behind it, the keys and profiles tied to it and the breaches it has leaked in.',
        example: 'name@example.com',
        body: `
<h2>What an email address reveals</h2>
<p>An address is the strongest starting point in open-source intelligence, because platforms verify it. The scanner asks the sources that can tie an address to an account and keeps the reason each one gives:</p>
<ul>
<li><strong>GitHub</strong> links commits to an account only through a verified email, so a commit authored with the address names its owner. A public profile email is checked too.</li>
<li><strong>Gravatar</strong> returns the profile behind the address and the social accounts Gravatar verified for it.</li>
<li><strong>OpenPGP keys</strong>: keys.openpgp.org lists only addresses whose owner confirmed them, so the other addresses on the same key belong to the same person.</li>
<li><strong>Account registrations</strong>: Holehe asks sites’ password-recovery flows whether they know the address, revealing accounts on services such as Spotify, Office 365 or Eventbrite. It runs only on an address you have proven is yours: your account email, or one confirmed with a code.</li>
<li><strong>Data breaches</strong> from XposedOrNot and LeakCheck (both free) and, optionally, Have I Been Pwned: which breaches, when, and what was exposed.</li>
<li><strong>The address’s own domain</strong>: for a mailbox on a domain of its own (not Gmail or Outlook), the domain is scanned too — its registrant, website and the services it uses.</li>
</ul>
<h2>From one address to a whole footprint</h2>
<p>Every confirmed account is followed further. The local part of the address is searched as a username, a GitHub account leads to its Keybase proofs, its SSH keys and the website it lists, and a domain proven on Keybase is scanned in turn. Each step is a link in a chain, and the chain is what decides how sure the tool is that an account belongs to the person.</p>
<div class="note">Links a platform verified count for 98%, links the person published for 90%, a shared username for 40%. An account found only because it shares a name never takes over the profile. <a href="/how-it-works/">How the scoring works</a>.</div>
<h2>Who it is for</h2>
<p>Checking your own exposure, investigating phishing and fraud, due diligence and authorised security assessments. Read the <a href="/acceptable-use.html">acceptable use policy</a> before scanning anyone else.</p>`,
        faq: [
            ['Can I find who owns an email address?', 'Often. When a platform has verified the address — a GitHub commit, a Gravatar profile, an OpenPGP key — the account and the name on it are attributed with high confidence. Addresses that were never used publicly reveal little.'],
            ['Does the lookup alert the owner?', 'No. Every source is queried passively; nothing is sent to the address. Account-recovery checks never complete a reset.'],
            ['Is the email lookup free?', 'Yes. The 480-site username sweep needs a free, verified account, and account registration checks run only on an address you have proven is yours; everything else runs anonymously.'],
        ],
    },
    {
        slug: 'username-search',
        title: 'Username Search Across 480+ Sites — With False Positives Removed',
        description: 'Search a username across 480+ websites and dedicated profile lookups. Every hit is checked against a name nobody has, and accounts are tied together by SSH keys and Keybase proofs.',
        h1: 'Username search across 480+ sites',
        lead: 'See where a username is registered — and which of those accounts actually belong to the same person.',
        example: 'username',
        body: `
<h2>Hundreds of sites, without the noise</h2>
<p>Most username checkers ask each site for a profile URL and report every page that loads. Many sites answer “200 OK” for any name at all — a login wall, a catch-all page — so the result is a long list of accounts that do not exist.</p>
<p>This scanner asks every site that reports a hit about a random name nobody owns as well. A site that “finds” that one too cannot tell real accounts from missing ones, and its hit is dropped. On a typical scan this removes more than half of the raw hits.</p>
<h2>Dedicated profile lookups</h2>
<p>For the platforms that matter most, a profile API is read instead of a status code: GitHub (profile, organisations, social accounts and the addresses GitHub verified on the account’s GPG keys), GitLab, Codeberg, Keybase, Mastodon, Bluesky, Telegram, Hacker News, Steam, DEV Community, Lobsters, Duolingo, Lichess, speedrun.com, Linktree, Hugging Face, Gravatar, Codeforces, LeetCode, Wattpad, TikTok, YouTube, Substack, Mixcloud, Wikipedia, npm, PyPI, crates.io and Docker Hub.</p>
<h2>Is it the same person?</h2>
<p>Two accounts with the same name may belong to strangers. The scanner looks for evidence that ties them:</p>
<ul>
<li><strong>The same SSH key</strong> on GitHub, GitLab and Codeberg accounts.</li>
<li><strong>The same profile picture</strong> on two platforms, compared by a perceptual hash; generated avatars and plain placeholders never count.</li>
<li><strong>What a profile says about its owner</strong>: the contact address and other accounts written in a bio or a GitHub profile README.</li>
<li><strong>Keybase proofs</strong>: signed statements tying a Keybase identity to Twitter, Reddit, Hacker News, GitHub and domains.</li>
<li><strong>Links the person published</strong>: the Twitter on a GitHub profile, the accounts on a DEV or Lobsters profile, the verified rel=me links on Mastodon.</li>
</ul>
<p>Accounts tied by such evidence are reported as confirmed; the rest are kept apart as found by name alone. <a href="/how-it-works/">How attribution works</a>.</p>`,
        faq: [
            ['How many sites are checked?', 'Around 480 through the Sherlock project’s site data, plus about twenty platforms read through their own profile APIs.'],
            ['Why are some accounts marked unconfirmed?', 'A matching username proves only that the name is taken. Unless something ties the account to the others — a shared SSH key, a signed proof, a published link, the same profile picture — it stays unconfirmed.'],
            ['Do I need an account?', 'The 480-site sweep needs a free, verified account. The dedicated profile lookups run anonymously.'],
        ],
    },
    {
        slug: 'domain-osint',
        title: 'Domain OSINT — WHOIS Owner, DNS, Subdomains & Services Used',
        description: 'Domain OSINT in one scan: RDAP/WHOIS registrant, DNS, subdomains from certificate logs, the SaaS services a company uses, exposed files, web security grade and the owner’s accounts.',
        h1: 'Domain OSINT',
        lead: 'Everything public about a domain in one scan: who registered it, what runs on it, what it exposes and which services and accounts its owner uses.',
        example: 'example.com',
        body: `
<h2>Ownership</h2>
<p>The registry’s RDAP record gives the registrar and the registration, update and expiry dates. For thin registries such as .com, the registrar’s own RDAP server is asked as well, where the registrant lives — and where it is not redacted, the name, organisation, email, phone and country are extracted. The registrant’s email and phone then become leads of their own.</p>
<p>A site also gives its owner away through the analytics and advertising accounts it embeds: a Google Analytics, Tag Manager or AdSense ID, or a Meta Pixel. The same ID on another site is the same owner’s — AdSense pays one publisher. The scanner reads them from the homepage and asks HackerTarget which other sites embed them; an ID on dozens of sites belongs to an agency or a platform and ties nothing.</p>
<p>A domain that uses Microsoft 365 names its organisation in Microsoft’s sign-in page, along with the identity provider it signs in through. Microsoft also lists every other domain in the same tenant, and a domain joins a tenant only once its owner proves control of its DNS: an old name, a sister brand or an acquisition shows up there.</p>
<p>Certificates tie domains too: each name on a certificate was proved by whoever asked for it, so another domain on a certificate of the scanned one had the same operator. CDN certificates that bundle unrelated customers are left out.</p>
<h2>Infrastructure and services</h2>
<ul>
<li><strong>DNS</strong>: addresses, mail servers and TXT records.</li>
<li><strong>Services in use</strong>: ownership tokens in TXT records, SPF senders and MX hosts reveal Microsoft 365, Google Workspace, Atlassian, Stripe, Slack, Zoom, OpenAI and dozens more.</li>
<li><strong>Subdomains</strong> from Certificate Transparency logs and passive DNS.</li>
<li><strong>DNS history</strong>: the addresses the domain pointed to over the years, from passive DNS. An address it used before moving behind a CDN may still be its origin server.</li>
<li><strong>Every IP</strong> the domain resolves to is checked for open ports, CVEs and its network operator. A CDN’s edge (Cloudflare, Fastly…) is named as such instead of being reported as the domain’s own open ports.</li>
</ul>
<h2>Exposure</h2>
<ul>
<li><strong>Exposed files</strong>: .env files, .git directories, database dumps and backups, confirmed by their content, not just a 200. Checked only on a domain you have proven is yours, with a DNS TXT record or a file on the site.</li>
<li><strong>Web posture</strong>: TLS and HTTP security headers, graded.</li>
<li><strong>Mail security</strong>: whether mail from the domain can be spoofed (SPF, DMARC, DKIM, MTA-STS).</li>
<li><strong>Lookalike domains</strong> that resolve — candidates for phishing.</li>
<li><strong>Subdomain takeover</strong>: subdomains whose CNAME points at GitHub Pages, S3, Heroku, Azure and other services where nothing is claimed any more — anyone could claim the name and serve content on the subdomain.</li>
<li><strong>Renewals</strong>: a registration close to lapsing, and a TLS certificate near its end with no successor in the certificate logs — automatic renewal has likely stopped.</li>
</ul>
<h2>What to fix</h2>
<p>The findings become a list of fixes, most urgent first: what to change, why it matters, and where one applies the exact DNS record or server configuration to add — a DMARC or SPF record (a “send nothing” one for a domain that receives no mail), the firewall rules for a database left open, the security headers to set. The list is on the Surface tab and in the executive report.</p>
<h2>The people behind it</h2>
<p>The homepage is read for the accounts its owner marks with rel=me, the profiles it links, a contact address and phone. Keybase and Bluesky are asked who proved control of the domain. The Wayback Machine shows how long it has existed.</p>`,
        faq: [
            ['Can I see who owns a domain?', 'When the registration is not redacted, yes — many ccTLDs, organisations and older registrations still name the holder. Otherwise the homepage, Keybase and Bluesky proofs often identify the owner.'],
            ['How are subdomains found?', 'From Certificate Transparency logs, which record every publicly trusted certificate, and from historical DNS.'],
            ['Is the scan intrusive?', 'No. It reads public records and fetches a handful of well-known paths, as a browser would.'],
            ['How is a subdomain takeover detected?', 'From DNS alone, or one page load: the subdomain’s CNAME target no longer exists, or the service it points at answers with its “nothing here” page. Nothing is claimed or registered.'],
        ],
    },
    {
        slug: 'ip-lookup',
        title: 'IP Address OSINT — Open Ports, CVEs, Owner & Reputation',
        description: 'Look up an IP address: open ports and known CVEs, the network and AS that announce it, abuse and scanner reputation, and whether it is a Tor exit relay.',
        h1: 'IP address lookup',
        lead: 'What an IP address exposes, who operates it and whether it has a reputation.',
        example: '8.8.8.8',
        body: `
<h2>What is checked</h2>
<ul>
<li><strong>Open ports and known vulnerabilities</strong> from Shodan’s free InternetDB: ports, CVEs, hostnames and tags. A host answering only on web ports is reported as a website, not as an exposure.</li>
<li><strong>Network ownership</strong>: the routed prefix, origin AS and operator from RIPEstat, and the allocation from the regional registry’s RDAP.</li>
<li><strong>Reputation</strong>: whether GreyNoise has seen the address scanning the internet, and optionally Shodan, AbuseIPDB and VirusTotal.</li>
<li><strong>Tor</strong>: whether the address is a current Tor exit relay, checked against the Tor Project’s list.</li>
<li><strong>Domains it serves</strong>: the host name the address answers to (reverse DNS) and the other domains hosted on it. A meaningful host name is followed as a lead of its own; provider-generated names are not.</li>
</ul>
<p>Clean verdicts are reported as clean and add nothing to the risk score; only real findings do.</p>`,
        faq: [
            ['Can I find who is behind an IP address?', 'You can find the network operator and the organisation the block is allocated to. Identifying an individual requires the provider’s records, which are not public.'],
            ['Are internal addresses supported?', 'No. Private, loopback and cloud-metadata addresses are refused, both as input and when discovered during a scan.'],
        ],
    },
    {
        slug: 'phone-lookup',
        title: 'Phone Number Lookup — Carrier, Country, Line Type & Validity',
        description: 'Phone number OSINT: validity, carrier, country, line type and, where available, the registered name — and phone numbers found on a target’s website or domain registration.',
        h1: 'Phone number lookup',
        lead: 'Check a phone number in international format: whether it is valid, which carrier and country it belongs to and what kind of line it is.',
        example: '+14155550123',
        body: `
<h2>What a lookup returns</h2>
<ul>
<li><strong>Validity</strong> and whether the number is assigned.</li>
<li><strong>Carrier, country and region</strong> of the number — the country, the region its prefix was assigned to and the carrier its range was allocated to are answered offline, from Google’s libphonenumber data, even when no provider answers. A ported number may since have moved carrier.</li>
<li><strong>Line type</strong>: mobile, landline, VoIP, toll-free.</li>
<li><strong>Registered name</strong>, where the provider has one.</li>
</ul>
<h2>Numbers found during other scans</h2>
<p>A phone number on a target’s website (a <code>tel:</code> link) or in a domain registration becomes a lead of its own and is looked up too — but only numbers in international form, since a national number would mean guessing the country. A number read off an account that only shares the target’s name is never added to their profile.</p>`,
        faq: [
            ['Which format should I use?', 'International format with the country code, for example +40 721 234 567 or +1 415 555 0123. A national number such as 0721 234 567 names no country, so the scan asks for the code.'],
            ['Can I find the owner of a phone number?', 'Sometimes: the lookup returns a registered name when the provider has one. The number is also matched against what other sources found about a target.'],
        ],
    },
    {
        slug: 'data-breach-check',
        title: 'Free Data Breach Check — Has Your Email Been Leaked?',
        description: 'Check for free which data breaches an email appears in: when each happened, how many accounts it exposed and what leaked — passwords, card details, identity documents — weighed in a risk score.',
        h1: 'Data breach check',
        lead: 'See which breaches an email address has leaked in, what each one exposed and how serious it is.',
        example: 'name@example.com',
        body: `
<h2>What you get</h2>
<ul>
<li><strong>Every breach</strong> the address appears in, newest first, with the year and how many accounts it exposed.</li>
<li><strong>What leaked</strong>: passwords, card details, identity documents, phone numbers, addresses.</li>
<li><strong>Weak password storage</strong>: breaches where passwords were kept in plain text or in an easily cracked form.</li>
<li><strong>A risk score</strong> that weighs breaches by what they hold, not by how many there are: a recent leak of passwords and card numbers counts far more than an old mailing list.</li>
</ul>
<p>Breach data comes from XposedOrNot and LeakCheck, both free and without a key, and optionally from Have I Been Pwned. The indexes overlap, so a breach both list is counted once, and the risk score weighs an address’s fullest report rather than adding up the copies.</p>
<h2>What to do next</h2>
<ol>
<li>Change the password of every account that shared a leaked password, starting with email and banking.</li>
<li>Turn on two-factor authentication wherever it is offered.</li>
<li>Expect targeted phishing that quotes leaked details, and verify unexpected messages through another channel.</li>
<li>If card or identity data leaked, watch statements and consider a credit freeze.</li>
</ol>`,
        faq: [
            ['Is the breach check free?', 'Yes. It needs no account and no key.'],
            ['Is my email stored?', 'Scans are encrypted at rest and anonymous scans are deleted after 30 days. See the privacy notice.'],
            ['Why does my score rise with breaches that leaked passwords?', 'Because a leaked password is directly usable against you, while a leaked address mostly means more spam.'],
        ],
    },
    {
        slug: 'email-security-check',
        title: 'Free Email Security Checker — SPF, DMARC, DKIM, MTA-STS, BIMI & DANE TLSA',
        description: 'Check any domain’s email authentication and transport hardening: SPF, DMARC enforcement, DKIM selectors, MTA-STS, DNSSEC, CAA, BIMI and SMTP DANE TLSA — plus an embeddable SVG posture badge.',
        h1: 'Email security & DMARC checker',
        lead: 'Find out whether anyone can spoof email from your domain and whether inbound mail is protected in transit across SPF, DMARC, DKIM, MTA-STS, DNSSEC, CAA, BIMI and DANE TLSA.',
        example: 'example.com',
        app: domainCheckApp,
        short: 'Domain email security',
        summary: domainCheckSummary.en,
        body: `
<h2>What the email security check tests</h2>
<p>A single missing or misconfigured DNS record lets attackers send convincing phishing emails that appear to come from your domain, or downgrade SMTP delivery to cleartext. The checker above reads these records over DNS-over-HTTPS and shows the exact one to publish; a full scan also probes DKIM selectors:</p>
<ul>
<li><strong>SPF policy strength</strong>: distinguishes enforced hard-fail (<code>-all</code>) from weak soft-fail (<code>~all</code>), neutral (<code>?all</code>) or dangerous pass-all (<code>+all</code>) policies.</li>
<li><strong>DMARC enforcement</strong>: checks <code>_dmarc.&lt;domain&gt;</code> (including organisational-domain fallback per RFC 7489) for <code>p=reject</code>, <code>p=quarantine</code> or monitoring-only <code>p=none</code>.</li>
<li><strong>DKIM selectors</strong>: probes common signing selectors so you can confirm cryptographic message signing is published.</li>
<li><strong>MTA-STS &amp; TLS-RPT</strong>: verifies whether inbound mail enforces strict TLS certificate validation and failure reporting.</li>
<li><strong>BIMI brand indicators</strong>: inspects <code>default._bimi.&lt;domain&gt;</code> for authenticated logo records (<code>v=BIMI1</code>).</li>
<li><strong>SMTP DANE TLSA</strong>: resolves <code>_25._tcp.&lt;mx&gt;</code> TLSA records to verify DNSSEC-pinned mail transport keys.</li>
<li><strong>DNSSEC &amp; CAA</strong>: checks for DS delegation records and Certificate Authority Authorisation rules that restrict who can issue TLS certificates.</li>
</ul>
<h2>Track it over time</h2>
<p>In a full scan, the Surface tab adds the same records to the rest of your attack surface, and lets a team triage, snooze or accept the risk of each finding.</p>
<h2>Embed a live Security Posture badge in your README</h2>
<p>Any public domain gets a live passive-DNS posture badge cached over DNS-over-HTTPS with zero tracking:</p>
<pre><code>[![Security Posture](https://swift.micutu.com/api/badge/example.com.svg)](https://swift.micutu.com/?q=example.com)</code></pre>
<p>Related guides: <a href="/domain-osint/">Domain OSINT</a> · <a href="/rpki-bgp-check/">BGP &amp; RPKI validation</a> · <a href="/easm-ci-gate/">CI/CD EASM &amp; SARIF gate</a>.</p>`,
        faq: [
            ['Does checking SPF, DMARC, BIMI and DANE send any email?', 'No. All checks are strictly read-only DNS-over-HTTPS lookups. No mail is sent and no SMTP connection is opened to your mail servers.'],
            ['Why does DMARC p=none still flag as spoofable?', 'Because p=none only requests aggregate reports and instructs receiving mail servers to deliver spoofed mail normally. Move to p=quarantine and then p=reject once legitimate senders pass SPF/DKIM alignment.'],
            ['How is the SVG posture badge scored?', 'The badge grades public DNS controls from 0 to 100 (A+ through F) across SPF, DMARC, DNSSEC, CAA, MTA-STS, BIMI and DANE TLSA, cached for 24 hours without accessing any private scan data.'],
            ['Can I monitor my domain for DNS security regressions?', 'Yes. Verify ownership of your domain, enable scheduled monitoring or run our CI/CD SARIF gate to alert via signed webhooks, Slack, Discord or Telegram whenever posture changes.'],
        ],
    },
    {
        slug: 'rpki-bgp-check',
        title: 'Free BGP & RPKI ROA Validator + Cloud & Edge Stack Detector',
        description: 'Validate BGP Route Origin Authorisations (RPKI ROA) via RIPEstat and passively fingerprint Cloudflare, AWS, Fastly, Vercel, Okta and SaaS infrastructure from DNS records.',
        h1: 'BGP, RPKI & cloud stack checker',
        lead: 'Check whether an IP prefix is protected against BGP route hijacking with RPKI ROA validation, and map a domain’s authoritative DNS, CDN, PaaS and SSO stack passively.',
        example: '1.1.1.1',
        body: `
<h2>RPKI Route Origin Validation (BGP)</h2>
<p>Border Gateway Protocol (BGP) routing announcements are vulnerable to accidental leaks and deliberate hijacks unless network operators publish cryptographic Route Origin Authorisations (ROAs). For every IP address, the scanner queries RIPEstat’s live routing and RPKI validation endpoints to report:</p>
<ul>
<li><strong>Origin ASN &amp; announced prefix</strong>: the Autonomous System and CIDR block currently routing the IP.</li>
<li><strong>RPKI status</strong>: <code>valid</code> (announcement matches a signed ROA), <code>unknown</code> (no ROA published yet) or <code>invalid</code> (origin ASN or prefix length violates a published ROA — flagged as a high-priority remediation finding).</li>
<li><strong>Network &amp; exposure context</strong>: combined with Shodan InternetDB open ports/CVEs, Tor exit lists, proxy/VPN intelligence and GreyNoise scanner classification.</li>
</ul>
<h2>Passive cloud, CDN &amp; SSO stack fingerprinting</h2>
<p>For domains, the Cloud &amp; Edge module inspects NS, CNAME and TXT records over DNS-over-HTTPS — never touching origin servers — to map:</p>
<ul>
<li><strong>Authoritative DNS &amp; CDN/WAF</strong>: Cloudflare, Amazon Route 53 &amp; CloudFront, Fastly, Akamai, Azure Front Door, Google Cloud DNS and DigitalOcean.</li>
<li><strong>Hosting &amp; PaaS</strong>: Vercel, Netlify, Fly.io, Render, Heroku, GitHub Pages and AWS S3/Elastic Beanstalk.</li>
<li><strong>Enterprise identity &amp; SaaS</strong>: Okta, Microsoft Entra ID / 365, Google Workspace, Auth0, Atlassian, Stripe and Zendesk.</li>
</ul>
<p>Related guides: <a href="/ip-lookup/">IP address lookup</a> · <a href="/domain-osint/">Domain OSINT</a> · <a href="/email-security-check/">Email security checker</a>.</p>`,
        faq: [
            ['What does an RPKI invalid status mean?', 'It means the ASN currently announcing the IP prefix does not match the signed Route Origin Authorisation registered with the Regional Internet Registry (RIPE, ARIN, APNIC, LACNIC or AFRINIC) — indicating either a stale ROA or an active BGP hijack.'],
            ['Does cloud stack fingerprinting send requests to my web servers?', 'No. Detection is 100% passive via public NS, CNAME and TXT DNS records resolved over DNS-over-HTTPS.'],
            ['Can I track changes to my external cloud footprint over time?', 'Yes. Scheduled monitoring and the side-by-side Attack Surface Diff highlight newly exposed ports, CVEs, subdomains and infrastructure shifts automatically.'],
        ],
    },
    {
        slug: 'easm-ci-gate',
        title: 'Free EASM CI/CD Gate — OASIS SARIF 2.1.0 & Signed Security Webhooks',
        description: 'Run automated External Attack Surface Management (EASM) checks in GitHub Actions or GitLab CI, export OASIS SARIF 2.1.0 to GitHub Code Scanning and receive HMAC-SHA256 signed alerts.',
        h1: 'EASM CI/CD gate & SARIF 2.1.0',
        lead: 'Fail pull requests or scheduled pipelines when external exposure crosses your risk threshold, upload OASIS SARIF 2.1.0 findings straight into GitHub Security and suppress accepted risks natively.',
        example: 'example.com',
        body: `
<h2>Turn passive OSINT into a continuous EASM gate</h2>
<p>Digital Footprint Tracker ships a zero-dependency Node CLI (<code>scripts/dft-cli.mjs</code>) alongside full REST export endpoints so security and platform teams can enforce external attack-surface policies directly in CI/CD:</p>
<ul>
<li><strong>Policy thresholds</strong>: fail a build on active remediation severity (<code>--fail-on critical|high|medium|low</code>) or overall risk score (<code>--min-risk-score 70</code>).</li>
<li><strong>Native OASIS SARIF 2.1.0 export</strong>: generate SARIF bundles synchronously (<code>/api/export/:id/sarif</code>) or asynchronously via export jobs and upload them directly to the GitHub Code Scanning Security tab.</li>
<li><strong>Finding triage &amp; SARIF suppressions</strong>: mark individual findings as <code>accepted_risk</code> or <code>mitigated</code> (with optional 30–365 day snooze expiry) — suppressed findings automatically emit standard SARIF <code>suppressions[]</code> entries and stop triggering duplicate scheduled alerts.</li>
<li><strong>OASIS STIX 2.1 bundles</strong>: export scans and investigation boards to OpenCTI, MISP or any STIX-compatible SIEM.</li>
<li><strong>HMAC-SHA256 signed webhooks</strong>: every outbound webhook carries <code>X-DFT-Timestamp</code> and <code>X-DFT-Signature-256</code> headers with zero-downtime 24-hour key-rotation grace windows and configurable alert policies.</li>
</ul>
<h2>Minimal GitHub Actions example</h2>
<pre><code>- name: Run external attack-surface gate
  env:
    DFT_API_KEY: \${{ secrets.DFT_API_KEY }}
  run: |
    node scripts/dft-cli.mjs \\
      --base-url https://swift.micutu.com/api \\
      --target example.com \\
      --fail-on high \\
      --sarif reports/dft.sarif</code></pre>
<p>Related guides: <a href="/sources/">All 69 OSINT sources</a> · <a href="/email-security-check/">Email security checker</a> · <a href="/osint-alternatives/">Comparing OSINT tools</a>.</p>`,
        faq: [
            ['Do I need an API key for the CI/CD gate?', 'Yes. Create a scoped API key in Settings with scans:read and scans:write scopes and store it in your CI secret manager as DFT_API_KEY. Keys never require browser sessions and cannot access account-management routes.'],
            ['How does finding suppression work across recurring scans?', 'Decisions are stored against the target’s blind index and finding fingerprint. Until an optional snooze expires, both recurring monitor alerts and SARIF exports respect the suppression.'],
            ['How do I verify webhook signatures?', 'Compute HMAC-SHA256 over "{timestamp}.{raw_body}" with your whsec_ signing secret, compare in constant time against X-DFT-Signature-256 (or X-DFT-Signature-Previous-256 during the 24-hour rotation window), and reject timestamps older than 5 minutes.'],
            ['Can I self-host the entire EASM engine?', 'Yes. The backend is open-source Swift + Vapor + PostgreSQL with reproducible builds, SBOM generation and zero proprietary SaaS dependencies.'],
        ],
    },
    {
        slug: 'osint-alternatives',
        title: 'Privacy-First OSINT Tool — Comparing Attribution Scoring vs Single-Purpose Tools',
        description: 'How Digital Footprint Tracker compares to single-purpose breach checks, username sweeps and attack-surface scanners: 69 integrated sources, attribution scoring, graphs and zero tracking.',
        h1: 'Privacy-first OSINT & breach alternative',
        lead: 'Instead of copying one target across ten browser tabs and guessing which results belong to the same person, Digital Footprint Tracker correlates 69 sources into one attribution-scored report and graph.',
        example: 'torvalds',
        body: `
<h2>Why one correlated scan beats isolated lookups</h2>
<p>Single-purpose OSINT tools are great at one slice of data, but leave analysts manually joining dots — and often produce noisy false positives when two strangers share a handle. Digital Footprint Tracker focuses on evidence-backed correlation:</p>
<div class="table-wrap" tabindex="0" role="region" aria-label="Scrollable data table"><table>
<thead><tr><th scope="col">Capability</th><th scope="col">Single-purpose lookup sites</th><th scope="col">Digital Footprint Tracker</th></tr></thead>
<tbody>
<tr><td>Scope in one scan</td><td>One vertical (breaches, DNS, ports or usernames)</td><td>69 modules across email, username (480+ sites), domain, IP, phone, cloud stack, BIMI/DANE &amp; RPKI</td></tr>
<tr><td>False-positive control</td><td>Raw name matches without provenance</td><td>Explicit link provenance (verified 98%, declared 90%, observed 80%, inferred 35–55%) + negative-control checks</td></tr>
<tr><td>Visual investigation</td><td>Flat tables or paid add-ons</td><td>Interactive D3 identity graph &amp; shareable Investigation Boards with GraphML + STIX 2.1 export</td></tr>
<tr><td>DevSecOps &amp; EASM</td><td>Rarely included in free OSINT tools</td><td>Zero-dep CLI CI gate, OASIS SARIF 2.1.0, finding triage, HMAC-SHA256 webhooks &amp; SVG posture badges</td></tr>
<tr><td>Privacy &amp; tracking</td><td>Ad networks, third-party analytics or session replay</td><td>Zero third-party scripts, encrypted at rest, passkeys/2FA, burn-after-reading share links, open source</td></tr>
</tbody></table></div>
<h2>Built to complement — not hide — upstream sources</h2>
<p>Every result names the exact upstream source (GitHub, Gravatar, XposedOrNot, LeakCheck, Shodan InternetDB, crt.sh, RIPEstat, Keybase, OpenPGP and more) and links transparently to our <a href="/status/">live source status</a> page so you always know which checks succeeded and which were skipped.</p>
<p>Explore more: <a href="/how-it-works/">How attribution scoring works</a> · <a href="/sources/">All 69 sources</a> · <a href="/easm-ci-gate/">EASM CI/CD gate</a>.</p>`,
        faq: [
            ['Is Digital Footprint Tracker open source and self-hostable?', 'Yes. The entire Swift/Vapor backend, static frontend and operational scripts are open source under the MIT license and can run on your own VPS or container host.'],
            ['Can I use it without creating an account?', 'Yes. Anonymous scans cover public sources immediately with no sign-up and expire automatically after 30 days. Creating a free account unlocks saved history, investigation boards, monitoring, API keys and ownership-verified checks.'],
            ['Why are there no third-party analytics or trackers?', 'An OSINT and security scanner handles sensitive queries. Serving every script and stylesheet first-party with strict CSP and Subresource Integrity protects users from passive profiling.'],
        ],
    },
    {
        slug: 'sources',
        title: 'OSINT Sources — 69 Data Sources Behind Every Scan',
        description: 'The 69 OSINT sources the scanner queries for emails, usernames, domains, IP addresses and phone numbers, and what each one reveals.',
        h1: 'OSINT sources',
        lead: 'Every scan queries the sources that fit its input. Most are free and need no key; a few take an optional API key.',
        body: () => sourceGroups.map(([group, rows]) => `
<h2>${escapeHTML(group)}</h2>
<div class="table-wrap" tabindex="0" role="region" aria-label="Scrollable data table"><table>
<thead><tr><th scope="col">Source</th><th scope="col">What it reveals</th></tr></thead>
<tbody>
${rows.map(([name, what]) => `<tr><td>${escapeHTML(name)}</td><td>${escapeHTML(what)}</td></tr>`).join('\n')}
</tbody></table></div>`).join('\n') + `
<p>Each source is checked daily against a known account, and a source that starts failing is reported on the <a href="/status/">status page</a> and backed off rather than slowing every scan.</p>`,
        faq: [],
    },
    {
        slug: 'status',
        title: 'Live OSINT Source Status — Upstream Health & Latency',
        description: 'Live operational status, average upstream response latency and daily canary checks across all 69 OSINT data sources.',
        h1: 'Live OSINT source status',
        lead: 'Real-time operational health, average upstream latency and daily canary verification across every OSINT module.',
        script: '/status.js',
        body: `
<section id="live-status-app" aria-live="polite">
<p class="status-loading">Loading real-time OSINT source telemetry…</p>
</section>
<h2>How source health is measured</h2>
<ul>
<li><strong>Live circuit tracking</strong>: every uncached upstream call records whether the remote provider answered, rate-limited or timed out. If a source fails three consecutive live runs, the scanner opens a circuit breaker so broken providers never stall your scans.</li>
<li><strong>Daily canary verification</strong>: once per day, sources with stable public reference records are tested silently to detect silent schema changes or parser breakage before users notice.</li>
<li><strong>Privacy-safe telemetry</strong>: only aggregate module health and response latency are published here — scan targets, raw error payloads and internal credentials are never exposed.</li>
</ul>`,
        faq: [
            ['What happens during a scan if one source is unavailable?', 'The scan continues normally across all remaining modules and explicitly lists any skipped unavailable sources on the result card so an empty answer is never mistaken for a clean bill of health.'],
            ['What does "Ready (idle)" mean?', 'The module is configured and enabled, and has had zero failures since the service last restarted; its live latency appears as soon as an uncached scan exercises it.'],
        ],
    },
    {
        slug: 'how-it-works',
        title: 'How It Works — Attribution Scoring for OSINT Results',
        description: 'How the scanner turns raw OSINT hits into a profile: candidate derivation, pivots, verified, declared, observed and inferred links, attribution scores and a risk score that weighs what leaked.',
        h1: 'How it works',
        lead: 'An OSINT tool that lists every account with the same name is easy to build and hard to trust. This one keeps track of why each finding is connected to the target, and how strongly.',
        body: `
<h2>1. From one input to several</h2>
<p>An email address is also searched by its local part as a username, a username with separators by its variants, and an address on a domain of its own by that domain. Each derived identifier remembers how it was reached.</p>
<h2>2. Following the leads</h2>
<p>Findings name new identifiers: an address on a GitHub key, a domain proven on Keybase, a website on a profile, a phone number on a homepage. Up to two rounds of these leads are scanned, but only from accounts already likely to be the target’s, and never handles under shared platforms such as <code>name.bsky.social</code>.</p>
<h2>3. Links, and how much each is worth</h2>
<div class="table-wrap" tabindex="0" role="region" aria-label="Scrollable data table"><table>
<thead><tr><th scope="col">Kind</th><th scope="col">Example</th><th scope="col">Worth</th></tr></thead>
<tbody>
<tr><td>Verified</td><td>GitHub tied a commit to the account through a verified email; a signed Keybase proof</td><td>98%</td></tr>
<tr><td>Declared</td><td>The person listed the account or website on their profile</td><td>90%</td></tr>
<tr><td>Observed</td><td>The same SSH key on both accounts; a site’s account recovery knows the address</td><td>80%</td></tr>
<tr><td>Inferred</td><td>Same username as the email’s local part / another lead / a spelling variant</td><td>55% / 40% / 35%</td></tr>
</tbody></table></div>
<h2>4. Attribution</h2>
<p>Every identifier gets the score of its strongest chain back to the input — the product of the links along it. An account two verified links away scores 96%; one that only shares a name scores about 40%. Names, places and organisations are weighed by these scores, so a stranger who shares a username cannot take over the profile.</p>
<h2>5. The dossier</h2>
<p>The report opens with the profile at a glance: the likely name, accounts confirmed (80% and up), probable (50–79%) and unconfirmed, the target’s websites and domains, contact details, and what has leaked.</p>
<h2>6. Risk</h2>
<p>The risk score adds up categories — breaches, exposed services, linked identities, contact details, accounts — each saturating so that volume alone cannot max it out. A breach report counts for what it holds: how many breaches, whether passwords, payment or identity data leaked, and how recent. Clean verdicts add nothing.</p>
<h2>7. Checks that need proof</h2>
<p>Most checks read what public sources already publish, and run on any target. Two go further and run only on a target you have proven is yours: probing a website for exposed files, and asking password-recovery pages about an address. Your account email counts as yours once it is verified; another address is proven with a code sent to it, and a domain with a token published in its DNS or on the site, which also covers its subdomains and every address at it. Monitoring needs a proven target too: a monitored domain is rescanned with its whole attack surface (subdomains, open ports, exposed files, lookalikes), and an alert names each new fix it calls for. Full scans of targets you have not proven are limited per day. A scan always says which checks it left out and why.</p>
<h2>Privacy</h2>
<p>Scan inputs and results are encrypted at rest, anonymous scans expire after 30 days, and there are no third-party scripts or analytics on this site. See the <a href="/privacy.html">privacy notice</a>.</p>`,
        faq: [],
    },
    {
        slug: 'faq',
        title: 'FAQ — Digital Footprint Tracker',
        description: 'Answers about the OSINT scanner: what it can find, accuracy, legality, privacy, data retention, cost and API keys.',
        h1: 'Frequently asked questions',
        lead: 'What the scanner does, what it does not, and how it treats the data.',
        body: '',
        faq: [
            ['What can I search for?', 'An email address, a username, a domain, an IP address or a phone number in international format. The scanner recognises which one you typed.'],
            ['Is it free?', 'Yes. Anonymous scans cover most sources; a free, verified account adds the 480-site username sweep, account registration checks, saved scans and monitoring.'],
            ['How accurate are the results?', 'Every finding carries the reason it is connected to the target and an attribution score. Accounts tied by verified or published links are reliable; accounts found by name alone are marked unconfirmed.'],
            ['Is OSINT legal?', 'Collecting public information is legal in most places, but how you use it may not be. Scan yourself, your organisation, or people you are authorised to investigate, and follow the acceptable use policy.'],
            ['Does the person being scanned get notified?', 'No. Sources are queried passively and account recovery checks never send a reset.'],
            ['What happens to my scans?', 'Inputs and results are encrypted at rest. Anonymous scans are deleted after 30 days; account holders choose their own retention.'],
            ['Do I need API keys?', 'No. Shodan, AbuseIPDB, VirusTotal and Have I Been Pwned keys add sources when the operator configures them, but the free sources cover every input type.'],
            ['Can I use it from scripts?', 'Yes, through the REST API with an API key from your account. See the API documentation.'],
            ['Is there tracking on this site?', 'No. There are no third-party scripts, analytics or beacons; every asset is served from this origin.'],
        ],
    },
];
pages.push(...toolPages);
roPages.push(...roToolPages);

const sourceTable = (groups, sourceLabel, revealsLabel) => groups.map(([group, rows]) => `
<h2>${escapeHTML(group)}</h2>
<div class="table-wrap" tabindex="0" role="region" aria-label="Scrollable data table"><table>
<thead><tr><th scope="col">${sourceLabel}</th><th scope="col">${revealsLabel}</th></tr></thead>
<tbody>
${rows.map(([name, what]) => `<tr><td>${escapeHTML(name)}</td><td>${escapeHTML(what)}</td></tr>`).join('\n')}
</tbody></table></div>`).join('\n');

const roByKey = new Map(roPages.map(page => [page.key, page]));
const locales = {
    en: {
        lang: 'en', ogLocale: 'en_US', home: '/', homeLabel: 'Home', nav, navLabel: 'Guides',
        path: key => `/${key}/`, page: key => pages.find(page => page.slug === key),
        cta: 'Open in scanner', how: 'How it works', questions: 'Questions', skip: 'Skip to content',
        inputLabel: 'Target email, username, domain, IP or phone',
        defaultPlaceholder: 'email, username, domain, IP or +phone',
        submitLabel: 'Scan target →',
        toolsLabel: 'Free tools', lookupLabel: 'Look up', aboutLabel: 'About',
        extraNav: [['rpki-bgp-check', 'RPKI & BGP'], ['easm-ci-gate', 'EASM CI / SARIF'], ['osint-alternatives', 'Alternatives']],
        noScript: 'This tool runs in your browser and needs JavaScript.',
        scanner: 'Scanner', privacy: 'Privacy', terms: 'Terms', acceptable: 'Acceptable use',
        tagline: 'privacy-first OSINT, no third-party scripts.', other: 'ro', otherLabel: 'Română',
    },
    ro: {
        lang: 'ro', ogLocale: 'ro_RO', home: '/ro/', homeLabel: 'Acasă', nav: roNav, navLabel: 'Ghiduri',
        path: key => `/ro/${roByKey.get(key).slug}/`, page: key => roByKey.get(key),
        cta: 'Deschide scanerul', how: 'Cum funcționează', questions: 'Întrebări', skip: 'Sari la conținut',
        inputLabel: 'Email, username, domeniu, IP sau telefon de verificat',
        defaultPlaceholder: 'email, username, domeniu, IP sau +telefon',
        submitLabel: 'Verifică acum →',
        toolsLabel: 'Instrumente gratuite', lookupLabel: 'Caută', aboutLabel: 'Despre',
        extraNav: [['rpki-bgp-check', 'RPKI / BGP'], ['easm-ci-gate', 'EASM CI / SARIF'], ['osint-alternatives', 'Alternative OSINT']],
        noScript: 'Instrumentul rulează în browser și are nevoie de JavaScript.',
        scanner: 'Scaner', privacy: 'Confidențialitate', terms: 'Termeni', acceptable: 'Utilizare acceptabilă',
        tagline: 'OSINT cu respect pentru confidențialitate, fără scripturi terțe.', other: 'en', otherLabel: 'English',
    },
};

function lookupForm(l, example) {
    const ph = escapeHTML(example || l.defaultPlaceholder);
    return `<form class="lookup-form" action="/" method="get">
<label class="sr-only" for="guide-target-input">${escapeHTML(l.inputLabel)}</label>
<input id="guide-target-input" name="q" type="text" placeholder="${ph}" autocapitalize="none" spellcheck="false" required>
<button class="button" type="submit">${escapeHTML(l.submitLabel)}</button>
</form>`;
}

function toolCards(l, except) {
    return `<div class="cards">
${toolKeys.filter(key => key !== except).map(key => {
        const page = l.page(key);
        return `<div class="card"><h3><a href="${l.path(key)}">${escapeHTML(page.h1)}</a></h3><p>${escapeHTML(page.summary)}</p></div>`;
    }).join('\n')}
</div>`;
}

// The header stays short enough for one or two lines on a phone; every guide
// is in the footer.
const headerKeys = ['tools', 'sources', 'status', 'how-it-works', 'faq'];

function header(l, current, otherPath) {
    return `<header class="site-header"><div class="wrap">
<a class="brand" href="${l.home}">OSINT <span>Footprint Tracker</span></a>
<nav class="site-nav" aria-label="${l.navLabel}">
${l.nav.filter(([key]) => headerKeys.includes(key)).map(([key, label]) => `<a href="${l.path(key)}"${key === current ? ' aria-current="page"' : ''}>${escapeHTML(label)}</a>`).join('\n')}
<a href="${otherPath}" hreflang="${l.other}" lang="${l.other}">${l.otherLabel}</a>
</nav>
</div></header>`;
}

function footer(l) {
    const labels = new Map(l.nav.concat(l.extraNav));
    const column = (title, links) => `<div><h2>${title}</h2>
${links.map(([href, label]) => `<a href="${href}">${escapeHTML(label)}</a>`).join('\n')}
</div>`;
    const guides = keys => keys.map(key => [l.path(key), labels.get(key)]);
    return `<footer class="site-footer"><div class="wrap">
<nav aria-label="Site">
${column(l.toolsLabel, toolKeys.map(key => [l.path(key), l.page(key).short]))}
${column(l.lookupLabel, guides(['email-lookup', 'username-search', 'domain-osint', 'ip-lookup', 'phone-lookup', 'data-breach-check', 'rpki-bgp-check', 'easm-ci-gate']))}
${column(l.aboutLabel, [['/', l.scanner], ...guides(['sources', 'status', 'how-it-works', 'faq', 'osint-alternatives']),
        ['/privacy.html', l.privacy], ['/terms.html', l.terms], ['/acceptable-use.html', l.acceptable]])}
</nav>
<p>${siteName} — ${l.tagline}</p>
</div></footer>`;
}

function head(l, { title, description, url, alternates, type, robots, extra = '' }) {
    return `<!DOCTYPE html>
<html lang="${l.lang}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>${escapeHTML(title)}</title>
${description ? `<meta name="description" content="${escapeHTML(description)}">\n` : ''}${url ? `<link rel="canonical" href="${url}">\n` : ''}${(alternates || []).map(([lang, href]) => `<link rel="alternate" hreflang="${lang}" href="${href}">`).join('\n')}
<meta name="robots" content="${robots}">
<meta name="theme-color" content="#0f172a">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="manifest" href="/manifest.json">
${url ? `<meta property="og:type" content="${type}">
<meta property="og:site_name" content="${siteName}">
<meta property="og:locale" content="${l.ogLocale}">
<meta property="og:title" content="${escapeHTML(title)}">
<meta property="og:description" content="${escapeHTML(description)}">
<meta property="og:url" content="${url}">
<meta property="og:image" content="${origin}/og-image.png">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${escapeHTML(title)}">
<meta name="twitter:description" content="${escapeHTML(description)}">
<meta name="twitter:image" content="${origin}/og-image.png">
` : ''}<link rel="stylesheet" href="/content.css?v=0" integrity="sha384-0" crossorigin="anonymous">
${extra}</head>`;
}

const alternatesFor = key => [
    ['en', `${origin}${locales.en.path(key)}`], ['ro', `${origin}${locales.ro.path(key)}`],
    ['x-default', `${origin}${locales.en.path(key)}`],
];

function renderGuide(lang, key) {
    const l = locales[lang];
    const page = l.page(key);
    const url = `${origin}${l.path(key)}`;
    let body = typeof page.body === 'function' ? page.body() : page.body;
    if (body === 'SOURCES') {
        body = sourceTable(roSourceGroups, 'Sursă', 'Ce dezvăluie')
            + '\n<p>Fiecare sursă e verificată zilnic pe un cont cunoscut, iar o sursă care începe să pice e raportată pe <a href="/ro/stare/">pagina de stare</a> și ocolită, în loc să încetinească fiecare scanare.</p>';
    }
    const graph = [
        { '@type': 'WebPage', '@id': url, url, name: page.title, description: page.description, inLanguage: l.lang,
          isPartOf: { '@type': 'WebSite', name: siteName, url: `${origin}/` }, dateModified: contentDate },
        { '@type': 'BreadcrumbList', itemListElement: [
            { '@type': 'ListItem', position: 1, name: l.homeLabel, item: `${origin}${l.home}` },
            { '@type': 'ListItem', position: 2, name: page.h1, item: url },
        ] },
    ];
    if (page.app) {
        graph.push({ '@type': 'WebApplication', name: page.h1, url, applicationCategory: 'SecurityApplication',
          operatingSystem: 'Any (modern web browser)', browserRequirements: 'Requires JavaScript', isAccessibleForFree: true,
          inLanguage: l.lang, offers: { '@type': 'Offer', price: '0', priceCurrency: 'EUR' }, description: page.summary });
    }
    if (page.hub) {
        graph.push({ '@type': 'ItemList', itemListElement: toolKeys.map((tool, index) => ({
            '@type': 'ListItem', position: index + 1, name: l.page(tool).h1, url: `${origin}${l.path(tool)}` })) });
    }
    if (page.faq.length) {
        graph.push({ '@type': 'FAQPage', inLanguage: l.lang, mainEntity: page.faq.map(([q, a]) => ({
            '@type': 'Question', name: q, acceptedAnswer: { '@type': 'Answer', text: a } })) });
    }
    const tryLink = page.example ? `/?q=${encodeURIComponent(page.example)}` : '/';
    const other = locales[l.other];
    const scripts = page.app || (page.script ? [page.script] : []);
    const opening = page.app ? `<div id="tool-app"><noscript><p class="note">${escapeHTML(l.noScript)}</p></noscript></div>`
        : page.hub ? toolCards(l)
            : `${lookupForm(l, page.example)}
<div class="cta"><a class="button secondary" href="${tryLink}">${l.cta}</a><a class="button secondary" href="${l.path('how-it-works')}">${l.how}</a></div>`;
    return `${head(l, { title: page.title, description: page.description, url, alternates: alternatesFor(key),
                        type: 'article', robots: 'index, follow, max-image-preview:large',
                        extra: `<script type="application/ld+json">\n${jsonLD({ '@context': 'https://schema.org', '@graph': graph })}\n</script>\n` })}
<body>
<a class="skip-link" href="#main">${l.skip}</a>
${header(l, key, other.path(key))}
<main id="main" class="wrap">
<nav class="crumbs" aria-label="Breadcrumb"><a href="${l.home}">${l.homeLabel}</a> › ${escapeHTML(page.h1)}</nav>
<h1>${escapeHTML(page.h1)}</h1>
<p class="lead">${escapeHTML(page.lead)}</p>
${opening}
${body.trim()}
${page.faq.length ? `<h2>${l.questions}</h2>\n${page.faq.map(([q, a]) => `<details><summary>${escapeHTML(q)}</summary><p>${escapeHTML(a)}</p></details>`).join('\n')}` : ''}
${page.app ? `<h2>${l.toolsLabel}</h2>\n${toolCards(l, key)}` : ''}
<div class="cta"><a class="button${page.app ? ' secondary' : ''}" href="${tryLink}">${l.cta}</a></div>
</main>
${footer(l)}
${scripts.map(script => `<script src="${script}?v=0" integrity="sha384-0" crossorigin="anonymous"></script>\n`).join('')}</body>
</html>
`;
}

const write = (path, html) => {
    mkdirSync(dirname(join(frontendDir, path)), { recursive: true });
    writeFileSync(join(frontendDir, path), html);
};

for (const page of pages) {
    write(`${page.slug}/index.html`, renderGuide('en', page.slug));
    write(`ro/${roByKey.get(page.slug).slug}/index.html`, renderGuide('ro', page.slug));
}

// The Romanian home: what the tool does, and the guides. The scanner itself
// is the English home page, which it links to.
{
    const l = locales.ro;
    const url = `${origin}/ro/`;
    const graph = [
        { '@type': 'WebPage', '@id': url, url, name: roHome.title, description: roHome.description,
          inLanguage: 'ro', isPartOf: { '@type': 'WebSite', name: siteName, url: `${origin}/` }, dateModified: contentDate },
        { '@type': 'SoftwareApplication', name: siteName, url: `${origin}/`, applicationCategory: 'SecurityApplication',
          operatingSystem: 'Any (modern web browser)', isAccessibleForFree: true, inLanguage: 'ro',
          offers: { '@type': 'Offer', price: '0', priceCurrency: 'EUR' }, description: roHome.description },
    ];
    write('ro/index.html', `${head(l, { title: roHome.title, description: roHome.description, url,
                                         alternates: [['en', `${origin}/`], ['ro', url], ['x-default', `${origin}/`]],
                                         type: 'website', robots: 'index, follow, max-image-preview:large',
                                         extra: `<script type="application/ld+json">\n${jsonLD({ '@context': 'https://schema.org', '@graph': graph })}\n</script>\n` })}
<body>
<a class="skip-link" href="#main">${l.skip}</a>
${header(l, '', '/')}
<main id="main" class="wrap">
<h1>${escapeHTML(roHome.h1)}</h1>
<p class="lead">${escapeHTML(roHome.lead)}</p>
${lookupForm(l, 'nume@exemplu.ro')}
<div class="cta"><a class="button secondary" href="/">${l.cta}</a><a class="button secondary" href="${l.path('how-it-works')}">${l.how}</a></div>
<h2>Ce poți căuta</h2>
<div class="cards">
${roPages.filter(page => page.example).map(page => `<div class="card"><h3><a href="${l.path(page.key)}">${escapeHTML(page.h1)}</a></h3><p>${escapeHTML(page.lead)}</p></div>`).join('\n')}
</div>
<h2>${l.toolsLabel}</h2>
${toolCards(l)}
<h2>Mai multe</h2>
<div class="cards">
${roPages.filter(page => !page.example && !page.app).map(page => `<div class="card"><h3><a href="${l.path(page.key)}">${escapeHTML(page.h1)}</a></h3><p>${escapeHTML(page.lead)}</p></div>`).join('\n')}
</div>
</main>
${footer(l)}
</body>
</html>
`);
}

// Served by nginx for any path that is not a page, instead of the scanner
// with a 200 (a "soft 404" search engines index as duplicate content).
{
    const l = locales.en;
    write('404.html', `${head(l, { title: `Page not found — ${siteName}`, robots: 'noindex, follow' })}
<body>
<a class="skip-link" href="#main">${l.skip}</a>
${header(l, '', '/ro/')}
<main id="main" class="wrap">
<h1>Page not found</h1>
<p class="lead">There is nothing at this address. The scanner and the guides are below.</p>
<div class="cta"><a class="button" href="/">Open the scanner</a></div>
<div class="cards">
${pages.map(page => `<div class="card"><h3><a href="/${page.slug}/">${escapeHTML(page.h1)}</a></h3><p>${escapeHTML(page.lead)}</p></div>`).join('\n')}
</div>
</main>
${footer(l)}
</body>
</html>
`);
}

const legal = [['privacy.html', '2026-12-30', 'yearly', '0.3'], ['terms.html', '2026-12-02', 'yearly', '0.3'],
               ['acceptable-use.html', '2026-12-02', 'yearly', '0.3']];
const entry = (loc, lastmod, freq, priority, alternates = []) => `  <url>
    <loc>${loc}</loc>
${alternates.map(([lang, href]) => `    <xhtml:link rel="alternate" hreflang="${lang}" href="${href}"/>`).join('\n')}${alternates.length ? '\n' : ''}    <lastmod>${lastmod}</lastmod>
    <changefreq>${freq}</changefreq>
    <priority>${priority}</priority>
  </url>`;
const homeAlternates = [['en', `${origin}/`], ['ro', `${origin}/ro/`], ['x-default', `${origin}/`]];
const entries = [
    entry(`${origin}/`, contentDate, 'weekly', '1.0', homeAlternates),
    entry(`${origin}/ro/`, contentDate, 'weekly', '0.9', homeAlternates),
    ...pages.flatMap(page => [
        entry(`${origin}/${page.slug}/`, contentDate, 'monthly', '0.8', alternatesFor(page.slug)),
        entry(`${origin}${locales.ro.path(page.slug)}`, contentDate, 'monthly', '0.8', alternatesFor(page.slug)),
    ]),
    ...legal.map(([path, date, freq, priority]) => entry(`${origin}/${path}`, date, freq, priority)),
];
writeFileSync(join(frontendDir, 'sitemap.xml'), `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
${entries.join('\n')}
</urlset>
`);
console.log(`build-pages: wrote ${pages.length * 2 + 1} guide pages, 404.html and sitemap.xml`);
