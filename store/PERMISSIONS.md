# Permission justifications (privacy tab)

Paste each into the matching field. Keep them in step with manifest.json.

**storage**
Saves the user’s three settings, their list of trusted domains, and short-lived per-tab results and caches (cleared when the browser session ends). Nothing is synced or sent anywhere.

**activeTab**
When the user opens the toolbar popup, reads the URL of the current tab to show the verdict for that page. Used only on the user’s click.

**Content script on http:// and https:// pages (host access)**
The core feature is checking links on the pages the user visits, and phishing can appear on any website, so no narrower list of sites is possible. The script reads link addresses and their visible text, and, to spot fake login pages, the page title, its first headings, and where password forms send their data. It scores all of this locally and outlines risky links or shows a warning. Page content is not stored or transmitted; only the optional features below send anything, and only the data described in the privacy policy.

**host permission: [YOUR API ORIGIN]/\* **
Lets the extension reach the PhishGuard server for the three optional features, which are off by default: a downloadable blocklist with server confirmation of matches, a domain-age check, and a user-initiated “Report as safe”. Only this one origin is requested.

**optional permission: webNavigation**
Requested at runtime, only if the user turns on “Block risky pages before they load”. It lets PhishGuard check a page’s address before it opens and redirect to a warning page if it is high-risk. It is removed if the user turns the option off.

**Remote code**
None. All code ships in the package.

**Data usage disclosures (verify against the current dashboard form; categories change)**
By default nothing is collected or transmitted. Only if the user enables the optional features: a 32-bit hash fingerprint is sent only when a visited site matches the downloaded blocklist (the list itself is the same for every user), domain names for the age check, and a hostname the user chooses to report. Declare the closest data category (likely “Web history”) conservatively, and certify that data is not sold, not used for unrelated purposes, and not used for creditworthiness or lending.
