# Chrome Web Store listing: copy to paste

## Name
PhishGuard

## Short description (limit 132 characters; this one is 125)
Warns you about phishing links and lookalike sites before you click. Checks run in your browser; server lookups are optional.

## Single purpose (privacy tab)
Detect phishing links and websites, and warn the user before they open or trust them.

## Detailed description
PhishGuard warns you when a link or website looks like phishing, so you can stop before you hand over a password.

What it checks, entirely in your browser:
• Lookalike domains, such as “paypa1” or “rnicrosoft” imitating a well-known brand
• Raw IP addresses and “user@” tricks in links
• Look-alike letters from other alphabets (a Cyrillic “а” standing in for a Latin “a”, accented imitations like “paypál”), while leaving genuine international domain names alone
• Link text that names one site while the link goes to another
• Unusual ports, long chains of subdomains, and domains that mimic a brand name
• Links hidden behind mail-scanner and social-network wrappers (Outlook Safe Links, Google and Facebook redirects, Proofpoint and others), judged by where they really lead
• Login pages that call themselves a well-known brand but live elsewhere, or that send your password to a different site

What you see:
• Risky links on a page get an outline. Clicking a high-risk link asks you first.
• If the page you’re on looks like phishing, a warning appears before you interact with it.
• The toolbar popup explains the verdict and lists risky links on the page.
• You can trust a site you know is fine, and report a mistake.

Private by default. Out of the box, nothing leaves your browser, including everything PhishGuard reads from a page (its links, title, headings and where its login forms send data). Three optional features are off until you switch them on in the popup:
1. Blocklist check: downloads a compact list of known-bad site fingerprints and checks the sites you visit in your browser, so for almost every site nothing is sent anywhere. Only if a site matches the list does the extension send the server a short fingerprint to confirm, never the address itself.
2. Domain-age check: sends domain names (for example example.com) to the server, which looks up when each was registered. Newly registered domains are a common phishing sign. This one does reveal domain names, which is why it is separate.
3. Block before load: asks for Chrome’s “read your browsing history” permission so risky pages can be stopped before they open.

Limits, plainly: PhishGuard uses heuristics and an optional blocklist. It will miss some phishing and occasionally flag a legitimate site, especially a brand-new one. It is one safeguard, not a guarantee. Don’t enter passwords on sites you’re unsure about.

No ads, no tracking, no selling of data. Privacy policy: [YOUR PRIVACY POLICY URL]

## Category
Pick the closest security or productivity category offered in the dashboard.

## Assets
- Icon: icons/icon128.png (96×96 artwork with 16px transparent padding, per Google’s guidance)
- Small promo tile: store/promo-small-440x280.png
- Screenshots (1–5, 1280×800, full bleed): see CHECKLIST.md for a shot list. These must be real captures of the installed extension; none are included here.

## Test instructions for reviewers (paste into the dashboard)
No account or login is needed. Install the extension and open https://[YOUR HOST]/phishguard-test.html (a copy of store/test-page.html), and https://[YOUR HOST]/login-test.html (a copy of store/test-login-page.html, a harmless fake “PayPal” login whose form posts to another site; it triggers the full-page warning). Its links point only at reserved example addresses that can’t be reached. Links labelled “Expected: red” get a solid red outline and show a warning dialog when clicked; “Expected: outlined” get a dashed outline. Click the toolbar icon to see the verdict and reasons. The three optional features in the popup are off by default; the extension is fully functional without them. For the optional server checks, the production server is https://[YOUR API HOST]. “Block risky pages before they load” triggers Chrome’s permission prompt for webNavigation; after granting it, visiting http://192.0.2.10/account/verify is redirected to PhishGuard’s blocked page.
