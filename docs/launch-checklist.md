# Organic Growth, SEO & Community Distribution Checklist

This checklist complements the on-site SEO architecture (`frontend/sitemap.xml`,
`frontend/robots.txt`, 29 static bilingual EN/RO guides, JSON-LD, IndexNow key,
and embeddable `/api/badge/<domain>.svg` posture badges) with off-site discovery
actions that bring initial backlinks and recurring technical users.

## 1. Search Engine Verification & Indexing
- **Google Search Console**
  - Verify `https://swift.micutu.com` via DNS TXT record.
  - Submit `https://swift.micutu.com/sitemap.xml` (33 URLs across EN and RO).
  - Request indexing for the highest-intent landing pages:
    - `/email-security-check/` and `/ro/verificare-securitate-email/`
    - `/rpki-bgp-check/` and `/ro/verificare-rpki-bgp/`
    - `/easm-ci-gate/` and `/ro/easm-ci-cd-sarif/`
    - `/osint-alternatives/` and `/ro/alternative-osint/`
- **Bing Webmaster Tools & IndexNow**
  - After every deploy that adds or updates pages, submit the live sitemap to
    IndexNow (covers Bing, DuckDuckGo, Yandex, Seznam, and Naver):
    ```bash
    node scripts/submit-indexnow.mjs --dry-run
    node scripts/submit-indexnow.mjs --submit
    ```

## 2. Backlink Loop via Embeddable Posture Badges
- Any public domain can embed its passive DNS security posture grade (`A+`–`F`
  across SPF, DMARC, DNSSEC, CAA, MTA-STS, BIMI, and DANE TLSA) in a repository
  `README.md`:
  ```markdown
  [![Security Posture](https://swift.micutu.com/api/badge/example.com.svg)](https://swift.micutu.com/?q=example.com)
  ```
- Domain scans automatically display this copy-paste widget right below the
  posture scorecards.

## 3. High-Signal OSINT & Security Directories
Submit concise, accurate entries (highlighting open-source MIT license, zero
third-party scripts, 69 sources, attribution scoring, and SARIF/STIX exports):
- **Awesome OSINT** (`jivoi/awesome-osint` pull request)
- **OSINT Framework** (`lockfale/osint-framework` pull request)
- **AlternativeTo** (listed under OSINT, Breach Monitoring, and Attack Surface Management)
- **GitHub Topics** on the repository: `osint`, `easm`, `swift`, `vapor`, `sarif`, `stix`, `dmarc`, `rpki`, `threat-intelligence`, `privacy`

## 4. Technical Community Launch Posts
- **Hacker News (`Show HN`)** — focus on engineering substance:
  - *"Show HN: Digital Footprint Tracker – 69-source privacy-first OSINT & EASM scanner in Swift/Vapor with attribution scoring, D3 graphs and SARIF CI gate"*
- **Subreddits** (respect each community's self-promotion rules and share technical
  architecture details, not marketing copy):
  - `r/OSINT`, `r/netsec`, `r/selfhosted`, `r/swift`, `r/cybersecurity`

## 5. Privacy-First Traffic Visibility (Zero Client Tracking)
- Keep zero third-party JS and zero cookies on the frontend.
- Measure organic search referrals and top landing pages server-side by running
  aggregated log reports (e.g., `goaccess` on rotated nginx access logs) or
  Cloudflare's server-side Traffic Analytics dashboard.
