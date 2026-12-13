> DRAFT. Checked against the code on 2026-12-12: statements about retention ("[N] days") describe a deletion job that does not exist yet. Do not publish until retention is implemented or the text says otherwise, and fill every [BRACKET].

# PhishGuard Privacy Policy

> **Draft template, not legal advice.** Fill in every [BRACKET], make sure each statement is true for your own
> deployment (especially your hosting, logging and retention), have it reviewed, and publish it on its own public
> page. The store wants a dedicated policy page, not a code repository.

Effective date: [DATE]
Operator: [YOUR NAME OR COMPANY], contact: [EMAIL]

## Summary
PhishGuard checks links and websites for signs of phishing. By default everything happens inside your browser and
nothing is sent to us. Three optional features, all off until you turn them on, contact our server (the blocklist feature only to download a list that is the same for everyone). We don’t sell
data, show ads, or use it for anything except running these features.

## What stays on your device
- The web addresses of the pages you visit and the links on them are analysed locally to produce warnings.
- To recognise fake login pages, PhishGuard reads each page's title, first headings, and the destinations of its
  password forms. This is analysed locally and is never sent anywhere, including when the optional server features
  are on. (Those send only what the table below lists.) What you type into a page is never read.
- Your settings and your list of trusted domains are stored in your browser’s extension storage until you change
  them or uninstall PhishGuard.
- Short-lived data (findings for each tab, cached lookup results, your “continue anyway” choices) is kept in
  session storage and cleared when your browser session ends.

## Optional features that contact our server
Each is off by default and can be switched off again in the popup.

| Feature | What is sent | What the server does with it |
|---|---|---|
| Blocklist check | The extension downloads the blocklist: a list of 32-bit fingerprints (the first 4 bytes of a hash) of known-bad hostnames, the same for everyone, with no information about you. Visited sites are checked against it locally and nothing is sent. Only if a site's own fingerprint is on the list does the extension send that one 32-bit fingerprint (8 hex characters) to confirm. | Replies with the full hashes listed under that fingerprint, plus how far each listing's source is trusted (verified, unverified or low-confidence), which decides how strongly the extension warns; your browser does the final comparison, so the server cannot tell which site you visited. Most visited sites never reach the server at all. |
| Domain-age check | The registrable domain name (for example example.com) of the current page and up to 30 domains it links to. | Looks up each domain’s registration date from a public registration (RDAP) service and returns it. See “Third parties”. The extension keeps results for the browser session only; the server does not cache them. |
| Report as safe | The one hostname on the blocked page, only when you click the button. | Stores the hostname, a report type and a timestamp so a person can review it. No IP address or user identifier is stored with it. Kept for [N] days, then deleted. |
| Block before load (browser permission) | Nothing by itself. It lets PhishGuard check each page address on your device before the page opens. | The server is contacted only if the two lookup features above are also on. |

## What the server stores
- A blocklist of hashed hostnames from public phishing feeds. It contains no information about you.
- Reported hostnames described above.
- [CONFIRM FOR YOUR HOSTING: the server does not log request contents. Your hosting provider or reverse proxy may
  log IP addresses and request times; we keep such logs for [N] days / we do not keep access logs.]
- Requests are rate-limited per IP address using memory only; those counters are not written to disk.

## Third parties
The domain-age check causes our server to query rdap.org and the relevant domain registry’s RDAP service for the
domain being checked. Those services receive the domain name, not your IP address or any identifier from us. We do
not share data with anyone else, and we do not sell it.

## What we don’t do
We don’t sell or transfer user data to third parties apart from what is needed to provide the features above, use it
for advertising, use it to assess creditworthiness, or build profiles of you. We don’t use or transfer data for
purposes unrelated to PhishGuard’s single purpose: warning you about phishing.

## Your choices
Turn any optional feature off in the popup; remove your trusted-domain list by uninstalling the extension; ask us
to delete anything you reported at [EMAIL] (reports hold only a hostname, so tell us which one).

## Changes
If we change how data is handled we will update this page and the extension’s listing before the change takes
effect, and new data collection will be off until you opt in.
