// PhishGuard detector: pure functions, no DOM or chrome.* access, so the same
// file runs in the content script, the service worker and the popup.
(function (root) {
  'use strict';

  const BRANDS = [
    'google.com', 'paypal.com', 'microsoft.com', 'apple.com', 'amazon.com',
    'facebook.com', 'instagram.com', 'netflix.com', 'github.com', 'linkedin.com',
    'dropbox.com', 'chase.com', 'wellsfargo.com', 'bankofamerica.com',
    'hdfcbank.com', 'icicibank.com', 'paytm.com', 'binance.com', 'coinbase.com',
    'outlook.com', 'office.com', 'whatsapp.com', 'twitter.com', 'sbi.co.in'
  ];

  const SUSPICIOUS_TLDS = new Set([
    'zip', 'mov', 'top', 'xyz', 'click', 'link', 'country', 'gq', 'tk', 'ml',
    'cf', 'ga', 'work', 'support', 'rest', 'icu', 'cam', 'monster'
  ]);

  const SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'ow.ly',
    'rebrand.ly', 'shorturl.at'
  ]);

  // Use the maintained Public Suffix List implementation in browser builds and Node tests.
  // This avoids incorrect trust boundaries for country-code and wildcard suffixes.
  const PSL = root.tldts || (typeof module !== 'undefined' && module.exports ? require('tldts') : null);

  // Domains where each subdomain belongs to a different, unrelated owner. Trusting one of these
  // as a whole would trust every tenant, phishing pages included, so it is never offered.
  const SHARED_HOSTING = new Set([
    'weebly.com', 'wixsite.com', 'blogspot.com', 'wordpress.com', 'github.io', 'gitlab.io',
    'netlify.app', 'vercel.app', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com',
    'herokuapp.com', 'glitch.me', 'repl.co', 'notion.site', 'godaddysites.com',
    'azurewebsites.net', 'cloudfront.net', 'amazonaws.com', 'sharepoint.com', 'myshopify.com',
    '000webhostapp.com', 'ngrok.io', 'ngrok-free.app'
  ]);
  const isSharedHosting = reg => typeof reg === 'string' && [...SHARED_HOSTING].some(base => reg === base || reg.endsWith('.' + base));

  const KEYWORDS = /(login|signin|verify|secure|account|update|confirm|wallet|billing|support|recover)/;
  const KEYWORDS_G = new RegExp(KEYWORDS.source, 'g');

  function registrable(host) {
    if (typeof host !== 'string' || !host) return '';
    const normalized = host.toLowerCase().replace(/\.+$/, '');
    // Preserve malformed parser outputs rather than letting a PSL parser silently repair them.
    if (/[\u0000-\u0020\/\\:@?#%]/.test(normalized)) return normalized;
    try {
      const domain = PSL && PSL.getDomain(normalized, { allowPrivateDomains: true });
      return domain || normalized;
    } catch (e) {
      return normalized;
    }
  }

  function levenshtein(a, b) {
    const dp = Array.from({ length: a.length + 1 }, (_, i) => [i]);
    for (let j = 1; j <= b.length; j++) dp[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
      for (let j = 1; j <= b.length; j++) {
        dp[i][j] = Math.min(
          dp[i - 1][j] + 1,
          dp[i][j - 1] + 1,
          dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)
        );
      }
    }
    return dp[a.length][b.length];
  }

  // Undo common character swaps: paypa1 -> paypal, rn -> m, vv -> w, 0 -> o.
  function deLeet(s) {
    return s.replace(/0/g, 'o').replace(/[1|]/g, 'l').replace(/3/g, 'e')
      .replace(/5/g, 's').replace(/rn/g, 'm').replace(/vv/g, 'w');
  }

  // Collapse repeated letters: "gooogle" and "goggle" both become "gogle", like "google" does.
  const collapse = s => s.replace(/(.)\1+/g, '$1');

  // Brand labels with their folded form, computed once instead of for every URL.
  const BRAND_LABELS = BRANDS.map(brand => { const bl = brand.split('.')[0]; return { brand, bl, col: collapse(bl) }; })
    .filter(b => b.bl.length >= 5);

  // ccTLDs that are legitimately used for a brand's regional sites (amazon.co.uk, google.de, paypal.me),
  // except the few that are free to register and heavily abused.
  const ABUSED_CC = new Set(['tk', 'ml', 'ga', 'cf', 'gq']);

  // Domains the listed brands really own besides their main one (sign-in, CDN, short links). Without this,
  // login.microsoftonline.com would read as "contains microsoft, but isn't microsoft".
  const BRAND_OWNED = new Set([
    'microsoftonline.com', 'live.com', 'office365.com', 'office.net', 'windows.com', 'msn.com', 'bing.com',
    'googleusercontent.com', 'googleapis.com', 'gstatic.com', 'youtube.com', 'gmail.com', 'goo.gl',
    'icloud.com', 'amazon.jobs', 'primevideo.com', 'fbcdn.net', 'fb.com', 'messenger.com',
    'paypalobjects.com', 'paypal-community.com', 'githubusercontent.com', 'licdn.com', 'twimg.com', 't.co',
    'dropboxusercontent.com', 'whatsapp.net', 'nflxvideo.net', 'nflximg.net'
  ]);

  // Words phishers glue onto a brand: paypalsecure, appleid, secure-paypal.
  const BRAND_WORDS = ['login', 'signin', 'secure', 'security', 'verify', 'account', 'update', 'support', 'billing',
    'id', 'wallet', 'pay', 'help', 'service', 'online', 'confirm', 'recover'];

  // Is `token` a deliberate imitation of brand label `bl`?
  // Short brands (apple, chase, paytm) are one edit away from ordinary words (ample, apply), so they only
  // match on character substitutions and doubled letters; plain edit distance is kept for longer names.
  function lookalike(ti, b) {
    if (ti.t === b.bl) return false;
    if (ti.leet === b.bl || ti.col === b.col) return true;
    if (b.bl.length < 7) return false;
    const max = b.bl.length >= 8 ? 2 : 1;
    if (Math.abs(ti.t.length - b.bl.length) > max) return false; // too different in length to be within `max` edits
    return levenshtein(ti.t, b.bl) <= max;
  }

  function levelFor(score) {
    return score >= 60 ? 'high' : score >= 30 ? 'medium' : 'low';
  }

  // Loopback, private-network and link-local addresses and local-only names. Dev servers, home routers and
  // intranet tools live here and are normally plain http on odd ports, so the "raw IP / http / port"
  // heuristics would only produce false alarms. Phishing kits are not hosted on the visitor's own LAN.
  function isLocalHost(host) {
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true;
    if (host === '[::1]' || /^\[(fc|fd|fe80)/i.test(host)) return true;
    const m = host.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
    if (!m) return false;
    const a = +m[1], b = +m[2];
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }

  // ---- International domain names (IDN) ------------------------------------------------------
  // The URL parser hands us punycode ("xn--pypal-4ve"). Decode it, then ask: does the name mix alphabets,
  // is it built from letters that merely look Latin, and does its "skeleton" (look-alikes folded to Latin)
  // spell a brand? Honest IDNs (münchen, яндекс, 日本語) pass untouched.

  // RFC 3492 decoder for one label (without the "xn--" prefix). Throws on malformed input.
  function punycodeDecode(input) {
    const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
    const digitOf = cp => (cp >= 0x30 && cp < 0x3A ? 26 + (cp - 0x30) : cp >= 0x41 && cp < 0x5B ? cp - 0x41 : cp >= 0x61 && cp < 0x7B ? cp - 0x61 : base);
    const adapt = (delta, numPoints, first) => {
      let k = 0;
      delta = first ? Math.floor(delta / damp) : delta >> 1;
      delta += Math.floor(delta / numPoints);
      for (; delta > ((base - tMin) * tMax) >> 1; k += base) delta = Math.floor(delta / (base - tMin));
      return Math.floor(k + (base - tMin + 1) * delta / (delta + skew));
    };
    const out = [];
    let n = 128, i = 0, bias = 72;
    let basic = input.lastIndexOf('-');
    if (basic < 0) basic = 0;
    for (let j = 0; j < basic; j++) {
      if (input.charCodeAt(j) >= 0x80) throw new RangeError('not-basic');
      out.push(input.charCodeAt(j));
    }
    for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
      const oldi = i;
      for (let w = 1, k = base; ; k += base) {
        if (idx >= input.length) throw new RangeError('invalid-input');
        const digit = digitOf(input.charCodeAt(idx++));
        if (digit >= base) throw new RangeError('invalid-input');
        if (digit > Math.floor((0x7FFFFFFF - i) / w)) throw new RangeError('overflow');
        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        if (w > Math.floor(0x7FFFFFFF / (base - t))) throw new RangeError('overflow');
        w *= base - t;
      }
      const len = out.length + 1;
      bias = adapt(i - oldi, len, oldi === 0);
      if (Math.floor(i / len) > 0x7FFFFFFF - n) throw new RangeError('overflow');
      n += Math.floor(i / len);
      i %= len;
      if (n > 0x10FFFF) throw new RangeError('invalid-input');
      out.splice(i++, 0, n);
    }
    return String.fromCodePoint(...out);
  }

  // Characters that render like a Latin letter in common fonts. A curated subset of the Unicode confusables
  // data (UTS #39), not the whole table: Cyrillic, Greek, Armenian and Latin-extended look-alikes that matter
  // for spoofing. Diacritics (é, ü) are handled separately by stripping combining marks.
  const CONFUSABLE_PAIRS = [
    [0x0430, 'a'], [0x0435, 'e'], [0x043E, 'o'], [0x0440, 'p'], [0x0441, 'c'], [0x0443, 'y'], [0x0445, 'x'],
    [0x0456, 'i'], [0x0458, 'j'], [0x0455, 's'], [0x04CF, 'l'], [0x04BB, 'h'], [0x0501, 'd'], [0x051B, 'q'],
    [0x051D, 'w'], [0x0475, 'v'], [0x0461, 'w'],
    [0x03B1, 'a'], [0x03BF, 'o'], [0x03C1, 'p'], [0x03BD, 'v'], [0x03C5, 'u'], [0x03B9, 'i'], [0x03BA, 'k'],
    [0x03C7, 'x'], [0x03F2, 'c'], [0x03F3, 'j'],
    [0x0585, 'o'], [0x057D, 'u'], [0x0570, 'h'], [0x0578, 'n'],
    [0x0251, 'a'], [0x0261, 'g'], [0x0131, 'i'], [0x0269, 'i'], [0x217C, 'l'], [0x01C0, 'l'], [0x0237, 'j'],
    [0x1D00, 'a'], [0x1D04, 'c'], [0x1D07, 'e'], [0x1D0F, 'o'], [0x1D18, 'p'], [0x1D20, 'v'], [0x1D21, 'w'],
    [0x1D22, 'z'], [0x1D0D, 'm'], [0x0299, 'b'], [0x0262, 'g'], [0x029C, 'h'], [0x026A, 'i'], [0x029F, 'l'],
    [0x0274, 'n'], [0x0280, 'r'], [0x028F, 'y'],
    [0x00F8, 'o'], [0x0142, 'l'], [0x0111, 'd'], [0x0127, 'h'], [0x0167, 't']
  ];
  const CONFUSABLES = new Map(CONFUSABLE_PAIRS.map(([cp, latin]) => [String.fromCodePoint(cp), latin]));

  // Fold a name to what it looks like in Latin: strip accents, then map look-alike letters.
  function skeleton(s) {
    let out = '';
    for (const ch of s.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase()) out += CONFUSABLES.get(ch) || ch;
    return out;
  }

  const SCRIPT_RES = ['Latin', 'Cyrillic', 'Greek', 'Armenian', 'Hebrew', 'Arabic', 'Han', 'Hiragana', 'Katakana',
    'Hangul', 'Bopomofo', 'Thai', 'Devanagari', 'Georgian', 'Cherokee'].map(s => [s, new RegExp('\\p{Script=' + s + '}', 'u')]);

  // The writing systems used by the letters of a name (digits and hyphens belong to every script).
  function scriptsOf(label) {
    const set = new Set();
    for (const ch of label) {
      if (!/\p{L}/u.test(ch)) continue;
      const hit = SCRIPT_RES.find(([, re]) => re.test(ch));
      set.add(hit ? hit[0] : 'Other');
    }
    return set;
  }

  // After UTS #39's "moderately restrictive" profile: Latin plus one non-confusable script is fine (Latin+Han,
  // a Japanese brand in katakana); Han with kana or hangul or bopomofo is fine. Anything involving Cyrillic,
  // Greek or Armenian next to another script is not.
  const CJK_SETS = [['Han', 'Hiragana', 'Katakana'], ['Han', 'Hangul'], ['Han', 'Bopomofo']];
  const CONFUSABLE_SCRIPTS = new Set(['Cyrillic', 'Greek', 'Armenian', 'Cherokee']);
  function suspiciousMix(set) {
    const rest = [...set].filter(s => s !== 'Latin');
    if (set.size < 2 || rest.length === 0) return false;
    if (CJK_SETS.some(cjk => rest.every(s => cjk.includes(s)))) return false;
    return !(rest.length === 1 && !CONFUSABLE_SCRIPTS.has(rest[0]));
  }

  // `host` is the punycode hostname, `reg` its registrable part.
  function analyzeIdn(host, reg) {
    const findings = [];
    let invalid = false;
    const decoded = host.split('.').map(l => {
      if (!l.startsWith('xn--')) return l;
      try {
        const d = punycodeDecode(l.slice(4));
        if (!/[^\x00-\x7f]/.test(d)) throw new RangeError('ascii-only'); // an "xn--" label must encode something non-ASCII
        return d;
      } catch (e) { invalid = true; return l; }
    });
    if (invalid) findings.push([30, 'Contains invalid punycode']);

    for (const l of decoded) {
      if (!/[^\x00-\x7f]/.test(l)) continue;
      const sc = scriptsOf(l);
      if (suspiciousMix(sc)) { findings.push([50, 'Mixes alphabets in one name (' + [...sc].join(' and ') + ')']); break; }
    }

    const split = decoded.length - reg.split('.').length;
    const regLabel = decoded[split];
    const letters = [...regLabel].filter(ch => /\p{L}/u.test(ch));
    return {
      findings,
      regLabel,
      skelLabel: skeleton(regLabel),
      skelSub: decoded.slice(0, split).map(skeleton).join('.'),
      wholeScript: letters.length > 0 && letters.every(ch => CONFUSABLES.has(ch))
    };
  }

  function analyzeUrl(raw, base) {
    let u;
    try { u = new URL(raw, base); } catch (e) { return null; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;

    let score = 0;
    const reasons = [];
    const add = (pts, msg) => { score += pts; reasons.push(msg); };

    const host = u.hostname.toLowerCase().replace(/\.$/, '');
    if (host.length > 253) { // longer than DNS allows, so it can't be visited; don't spend time (or let a page make us)
      return { url: u.href, host, reg: host, score: 0, level: 'low', reasons: [] };
    }
    if (isLocalHost(host) && !u.username && !u.password) {
      return { url: u.href, host, reg: host, score: 0, level: 'low', reasons: [] };
    }
    const reg = registrable(host);
    const label = reg.split('.')[0];
    const tld = host.split('.').pop();
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[');

    if (isIp) add(45, 'Uses a raw IP address instead of a domain name');
    const idn = host.includes('xn--') ? analyzeIdn(host, reg) : null;
    if (idn) for (const [pts, msg] of idn.findings) add(pts, msg);
    if (u.username || u.password) add(/\./.test(u.username) ? 60 : 40, 'Has a user@ prefix that disguises the real destination');
    if (u.protocol === 'http:') add(15, 'Connection is not encrypted (HTTP)');
    if (SUSPICIOUS_TLDS.has(tld) && !isIp) add(15, 'Uses a top-level domain common in abuse (.' + tld + ')');
    if (SHORTENERS.has(reg)) add(10, 'Shortened link hides the final destination');
    if (u.port && u.port !== '80' && u.port !== '443') add(10, 'Uses an unusual port (' + u.port + ')');
    if (!isIp && host.split('.').length - reg.split('.').length >= 3) add(10, 'Has an unusually long chain of subdomains');
    // Count hyphens in the decoded name: the "xn--" prefix of an international name contains two on its own.
    if (((idn ? idn.regLabel : label).match(/-/g) || []).length >= 2) add(10, 'Domain name has several hyphens');
    if (u.href.length > 120) add(5, 'Very long URL');

    if (!isIp && !BRANDS.includes(reg) && !BRAND_OWNED.has(reg)) {
      const hostNoReg = host.slice(0, host.length - reg.length);
      // For international names, judge what the name looks like once look-alike letters are folded to Latin.
      const bLabel = idn ? idn.skelLabel : label;
      const bSub = idn ? idn.skelSub : hostNoReg;
      const spoofed = !!idn && bLabel !== label;
      const spoofedSub = !!idn && bSub !== hostNoReg;
      const labelTokens = bLabel.split('-');
      const tokenInfos = labelTokens.map(t => ({ t, leet: deLeet(t), col: collapse(t) }));
      const subTokens = bSub.split(/[.-]/).filter(Boolean);
      const rtld = reg.split('.').pop();
      const countryDomain = rtld.length === 2 && !ABUSED_CC.has(rtld);
      let spoofHit = false;

      for (const b of BRAND_LABELS) {
        const { brand, bl } = b;
        if ((spoofed && labelTokens.includes(bl)) || (spoofedSub && subTokens.includes(bl))) {
          add(60, 'Uses look-alike characters to imitate ' + brand);
          spoofHit = true;
          break;
        }
        if (bLabel === bl) {
          if (!countryDomain) add(40, 'Uses the name "' + bl + '" but is not ' + brand);
          break;
        }
        if (tokenInfos.some(ti => lookalike(ti, b))) {
          add(60, 'Looks like ' + brand + ' but is a different domain');
          break;
        }
        const asWord = labelTokens.includes(bl) || subTokens.includes(bl);
        const glued = (bLabel.startsWith(bl) && BRAND_WORDS.some(w => bLabel.slice(bl.length).startsWith(w))) ||
                      (bLabel.endsWith(bl) && BRAND_WORDS.some(w => bLabel.slice(0, -bl.length).endsWith(w)));
        if (asWord || glued) {
          add(40, 'Contains "' + bl + '" but belongs to ' + reg);
          break;
        }
      }

      // Built entirely from letters that merely look Latin, even if no brand matched.
      if (idn && idn.wholeScript && !spoofHit) add(20, 'Name is made entirely of look-alike letters from another alphabet');

      const kw = new Set((bLabel + '.' + bSub).match(KEYWORDS_G) || []);
      if (kw.size >= 3) add(20, 'Domain contains several login or account keywords');
      else if (kw.size) add(10, 'Domain contains a login or account keyword');
    }

    score = Math.min(score, 100);
    return { url: u.href, host, reg, score, level: levelFor(score), reasons };
  }

  // For links: also catches visible text that names one site while the link goes to another.
  function analyzeLink(href, text, base) {
    const res = analyzeChain(href, base);
    if (!res) return null;
    const shown = typeof text === 'string' && text.length <= 400 ? text.trim() : ''; // a displayed address is short
    if (/^(https?:\/\/)?[\w-]+(\.[\w-]+)+(\/\S*)?$/i.test(shown)) {
      const shownRes = analyzeUrl(/^https?:/i.test(shown) ? shown : 'https://' + shown);
      if (shownRes && shownRes.reg !== res.reg) {
        res.score = Math.min(res.score + 50, 100);
        res.level = levelFor(res.score);
        res.reasons.push('Link text shows ' + shownRes.reg + ' but it goes to ' + res.reg);
      }
    }
    return res;
  }

  // Newly registered domains are a strong phishing signal, but new legitimate sites exist,
  // so age alone only reaches "medium". Mutates and returns `res` ({ score, level, reasons }).
  function applyAge(res, days) {
    if (typeof days !== 'number' || !(days >= 0)) return res;
    const pts = days < 7 ? 40 : days < 30 ? 25 : days < 90 ? 10 : 0;
    if (!pts) return res;
    const n = Math.floor(days);
    res.score = Math.min(res.score + pts, 100);
    res.level = levelFor(res.score);
    res.reasons.push(n === 0 ? 'Domain was registered today'
      : 'Domain was registered ' + n + (n === 1 ? ' day' : ' days') + ' ago');
    return res;
  }

  // Blocklist lookups: sites are checked against a local list of 32-bit hash prefixes (see prefixlist.js). Only on a
  // local match does the extension send the server that PREFIX_LEN-hex-character (32-bit) prefix, never the hostname.
  // Must match PREFIX_LEN and the normalisation in the server's indicators.py (normalize_hostname).
  const PREFIX_LEN = 8;
  async function hostHash(host) {
    const bytes = new TextEncoder().encode(host.toLowerCase().replace(/\.$/, ''));
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
  }

  // ---- Blocklist listings ---------------------------------------------------------------------------------
  // The server says how far each feed is to be trusted. block = verified: the visit is stopped. warn = unverified: a strong
  // signal (+45): it outlines a link, and warns on a page only with at least 15 more points of real corroboration (no
  // encryption, an abuse-prone TLD, a very young domain, a cross-site password form), so one weak habit (a hyphenated
  // name, a "login" keyword) can't escalate an unverified listing, while several together can. info = low confidence: a nudge (+20).
  const LISTING_RANK = { block: 3, warn: 2, info: 1 };
  const LISTING_CATEGORIES = ['phishing', 'malware'];
  const isLevel = l => typeof l === 'string' && Object.prototype.hasOwnProperty.call(LISTING_RANK, l);

  // Validates hits coming from the background worker (or, through it, the server): drops anything malformed and
  // normalises the category, so nothing downstream has to defend itself.
  function cleanHits(raw) {
    if (!Array.isArray(raw)) return [];
    const out = [];
    for (const h of raw.slice(0, 200)) {
      if (!h || typeof h !== 'object' || typeof h.host !== 'string' || !h.host || h.host.length > 253 || !isLevel(h.level)) continue;
      out.push({ host: h.host, level: h.level, category: LISTING_CATEGORIES.includes(h.category) ? h.category : 'phishing' });
    }
    return out;
  }

  function strongestListing(hits) {
    let best = null;
    for (const h of Array.isArray(hits) ? hits : []) {
      if (h && isLevel(h.level) && (!best || LISTING_RANK[h.level] > LISTING_RANK[best.level])) best = h;
    }
    return best;
  }

  // Mutates and returns `res` ({ score, level, reasons }). A listing only ever adds risk.
  function applyListing(res, hit) {
    if (!hit || !isLevel(hit.level)) return res;
    const cat = LISTING_CATEGORIES.includes(hit.category) ? hit.category : 'phishing';
    if (hit.level === 'block') {
      res.score = 100;
      res.reasons.unshift('Listed in a ' + cat + ' feed');
    } else if (hit.level === 'warn') {
      res.score = Math.min(100, res.score + 45);
      res.reasons.unshift('Reported by an unverified ' + cat + ' feed');
    } else {
      res.score = Math.min(100, res.score + 20);
      res.reasons.unshift('Mentioned in a low-confidence ' + cat + ' feed');
    }
    res.level = levelFor(res.score);
    return res;
  }

  // ---- Page-content signals ------------------------------------------------------------------
  // Judged from a plain snapshot of the page (see snapshot.js), so this stays pure and testable.
  // Everything is gated on a password field being present: phishing exists to collect credentials.

  // How each brand names itself in a page title. Single common words (apple, office, chase) are left out on
  // purpose: "Office Supplies login" or "Chase Hill Farm" would be false alarms.
  const BRAND_NAMES = {
    'PayPal': ['paypal'], 'Microsoft': ['microsoft', 'outlook', 'office 365', 'microsoft 365', 'onedrive'],
    'Google': ['google', 'gmail'], 'Apple': ['apple id', 'icloud'], 'Amazon': ['amazon'], 'Facebook': ['facebook'],
    'Instagram': ['instagram'], 'Netflix': ['netflix'], 'GitHub': ['github'], 'LinkedIn': ['linkedin'],
    'Dropbox': ['dropbox'], 'Chase': ['chase bank', 'chase online'], 'Wells Fargo': ['wells fargo'],
    'Bank of America': ['bank of america'], 'HDFC Bank': ['hdfc bank'], 'ICICI Bank': ['icici bank'],
    'State Bank of India': ['state bank of india'], 'Paytm': ['paytm'], 'Binance': ['binance'],
    'Coinbase': ['coinbase'], 'WhatsApp': ['whatsapp'], 'Twitter': ['twitter']
  };
  const BRAND_NAME_RES = Object.entries(BRAND_NAMES).map(([brand, names]) =>
    [brand, new RegExp('\\b(' + names.map(n => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|') + ')\\b')]);
  const LOGIN_WORDS = /\b(sign[ -]?in|log[ -]?in|login|verify|verification|password|unlock|suspended|confirm|secure)\b/;

  // Identity providers and brands whose sign-in endpoints legitimately receive other sites' password forms.
  const TRUSTED_IDPS = new Set(['okta.com', 'auth0.com', 'onelogin.com', 'amazoncognito.com', 'salesforce.com',
    'duosecurity.com', 'pingidentity.com', 'github.com', 'microsoftonline.com', 'live.com']);
  // Hidden frames from these are ordinary analytics and tag managers.
  const BENIGN_FRAMES = new Set(['googletagmanager.com', 'google-analytics.com', 'doubleclick.net', 'google.com',
    'facebook.com', 'hotjar.com', 'segment.com', 'mixpanel.com', 'newrelic.com', 'recaptcha.net']);

  const arr = x => (Array.isArray(x) ? x : []);
  const strs = xs => xs.filter(s => typeof s === 'string' && s);

  function analyzePageSignals(info) {
    const out = { score: 0, reasons: [] };
    if (!info || typeof info !== 'object' || !info.hasPassword) return out;
    const page = analyzeUrl(typeof info.pageUrl === 'string' ? info.pageUrl : '');
    if (!page || isLocalHost(page.host)) return out; // dev servers, routers and intranet tools
    const add = (pts, msg) => { out.score += pts; out.reasons.push(msg); };
    const pageProto = new URL(page.url).protocol;
    const pageIsBrand = BRANDS.includes(page.reg) || BRAND_OWNED.has(page.reg);
    const IP = /^\d{1,3}(\.\d{1,3}){3}$/;

    if (pageProto === 'http:') add(20, 'Asks for a password on an unencrypted page');

    // Where does the password go? Check every target, including formaction overrides on buttons.
    let worst = null;
    for (const f of arr(info.forms).slice(0, 20)) {
      if (!f || typeof f !== 'object') continue;
      for (const a of arr(f.actions).slice(0, 20)) {
        if (typeof a !== 'string') continue;
        let u;
        try { u = new URL(a); } catch (e) { continue; }
        let hit = null;
        if (u.protocol !== 'http:' && u.protocol !== 'https:') {
          hit = [40, 'Password form sends data somewhere other than a web address (' + u.protocol + ')'];
        } else if (pageProto === 'https:' && u.protocol === 'http:') {
          hit = [30, 'Password form submits over an unencrypted connection'];
        } else {
          const h = u.hostname.toLowerCase();
          const ar = IP.test(h) ? h : registrable(h);
          const trusted = TRUSTED_IDPS.has(ar) || BRANDS.includes(ar) || BRAND_OWNED.has(ar) || isLocalHost(h);
          if (ar !== page.reg && !trusted) hit = [30, 'Password form submits to a different site (' + ar + ')'];
        }
        if (hit && (!worst || hit[0] > worst[0])) worst = hit;
      }
    }
    if (worst) add(worst[0], worst[1]);

    // A page that calls itself a brand's sign-in while living on someone else's domain.
    if (!pageIsBrand) {
      const headings = arr(info.headings).slice(0, 5);
      const clip = xs => strs(xs).map(s => s.slice(0, 200).toLowerCase());
      const brandTexts = clip([info.title, info.siteName, headings[0]]);
      const allText = clip([info.title, info.siteName, ...headings]).join(' | ');
      if (LOGIN_WORDS.test(allText)) {
        const hit = BRAND_NAME_RES.find(([, re]) => brandTexts.some(t => re.test(t)));
        if (hit) add(50, 'Page presents itself as a ' + hit[0] + ' sign-in but is on ' + page.reg);
      }
    }

    const frames = strs(arr(info.hiddenFrames).slice(0, 20)).filter(src => {
      try { const r = registrable(new URL(src).hostname.toLowerCase()); return r !== page.reg && !BENIGN_FRAMES.has(r); }
      catch (e) { return false; }
    });
    if (frames.length) add(10, 'Hidden frame from another site next to a password field');

    out.score = Math.min(out.score, 100);
    return out;
  }

  // ---- Redirect unwrapping -------------------------------------------------------------------
  // Mail scanners, social networks and search engines wrap outbound links ("safe links", l.facebook.com,
  // google.com/url...). The wrapper's domain says nothing about where you'll end up, and phishers abuse
  // open redirects on trusted sites. Everything here is local string handling; nothing is fetched.

  const paramUrl = (u, names) => { for (const n of names) { const v = u.searchParams.get(n); if (v) return v; } return null; };

  // Proofpoint URL Defense v2 escapes "/" as "_" and other characters as "-XX".
  function decodeProofpointV2(v) {
    if (!v) return null;
    try { return decodeURIComponent(v.replace(/_/g, '/').replace(/-([0-9A-Fa-f]{2})/g, '%$1')); } catch (e) { return null; }
  }

  // Bing's /ck/a tracker: u=a1 + base64url(destination).
  function decodeBing(v) {
    if (!v || !v.startsWith('a1')) return null;
    try {
      const b64 = v.slice(2).replace(/-/g, '+').replace(/_/g, '/');
      const bytes = Uint8Array.from(atob(b64 + '='.repeat((4 - b64.length % 4) % 4)), c => c.charCodeAt(0));
      return new TextDecoder().decode(bytes);
    } catch (e) { return null; }
  }

  // Wrappers whose destination is carried in the URL itself.
  // Exact host or a true subdomain (label boundary), so "evilbing.com" is not "bing.com".
  const hostIs = (host, d) => host === d || host.endsWith('.' + d);

  function knownRedirectTarget(u) {
    const host = u.hostname.toLowerCase();
    const path = u.pathname;
    if (hostIs(host, 'safelinks.protection.outlook.com')) return paramUrl(u, ['url']);
    if (/^(www\.)?google\.[a-z]{2,3}(\.[a-z]{2})?$/.test(host) && path === '/url') return paramUrl(u, ['q', 'url']);
    if ((host === 'l.facebook.com' || host === 'lm.facebook.com') && path === '/l.php') return paramUrl(u, ['u']);
    if (host === 'l.instagram.com') return paramUrl(u, ['u']);
    if (host === 'www.linkedin.com' && (path === '/safety/go' || path === '/redir/redirect')) return paramUrl(u, ['url']);
    if (host === 'slack-redir.net' && path === '/link') return paramUrl(u, ['url']);
    if ((host === 'www.youtube.com' || host === 'youtube.com') && path === '/redirect') return paramUrl(u, ['q']);
    if (host === 'urldefense.proofpoint.com' && path === '/v2/url') return decodeProofpointV2(u.searchParams.get('u'));
    if (host === 'urldefense.com' && path.startsWith('/v3/')) { const m = u.href.match(/\/v3\/__(.+?)__;/); return m ? m[1] : null; }
    if (hostIs(host, 'bing.com') && path === '/ck/a') return decodeBing(u.searchParams.get('u'));
    return null;
  }

  // Open-redirect style links on any site: ?url=https://elsewhere. Common in sign-in flows, so these only
  // matter when the destination itself looks bad. "q", "u" and "r" are left out: too many are plain search terms.
  const GENERIC_PARAMS = new Set(['url', 'redirect', 'redirect_url', 'redirect_uri', 'redirecturl', 'next', 'continue',
    'target', 'dest', 'destination', 'goto', 'link', 'return', 'return_to', 'returnurl']);
  function genericRedirectTarget(u) {
    for (const [k, v] of u.searchParams) {
      if (!GENERIC_PARAMS.has(k.toLowerCase())) continue;
      let val = v.trim();
      if (!/^https?:\/\//i.test(val)) { try { val = decodeURIComponent(val); } catch (e) { continue; } }
      if (/^https?:\/\//i.test(val)) return val;
    }
    return null;
  }

  // Follows up to 3 wrappers. Same-site "redirects" (login flows) are ignored. `allKnown` is false if any
  // hop was a generic ?url= parameter rather than a recognised wrapper.
  function followRedirects(u) {
    const via = [];
    let cur = u;
    let allKnown = true;
    for (let hop = 0; hop < 3; hop++) {
      let target = knownRedirectTarget(cur);
      const known = !!target;
      if (!target) target = genericRedirectTarget(cur);
      if (!target) break;
      let next;
      try { next = new URL(target); } catch (e) { break; }
      if (next.protocol !== 'http:' && next.protocol !== 'https:') break;
      if (!known && registrable(next.hostname.toLowerCase()) === registrable(cur.hostname.toLowerCase())) break;
      via.push(cur.hostname.toLowerCase());
      if (!known) allKnown = false;
      cur = next;
    }
    return { final: cur, via, allKnown };
  }

  // The URL a link really leads to, plus the wrapper hosts it passes through.
  function destination(raw, base) {
    let u;
    try { u = new URL(raw, base); } catch (e) { return null; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const { final, via } = followRedirects(u);
    return { url: final, via };
  }

  // analyzeUrl, but judging where the link ends up. Known wrappers take the destination's verdict.
  // Generic redirect parameters are ignored unless the destination is itself suspicious, then +10.
  function analyzeChain(raw, base) {
    let u;
    try { u = new URL(raw, base); } catch (e) { return null; }
    const first = analyzeUrl(u.href);
    if (!first) return null;
    const { final, via, allKnown } = followRedirects(u);
    if (!via.length) return first;
    const last = analyzeUrl(final.href);
    if (!last) return first;
    const res = { ...last, reasons: [...last.reasons], via, original: u.href };
    if (!allKnown) {
      if (last.score < 30) return first;
      res.score = Math.min(100, last.score + 10);
      res.level = levelFor(res.score);
    }
    if (res.score >= 30) res.reasons.unshift('Link passes through ' + via.join(' → ') + ' before reaching ' + last.host);
    return res;
  }

  const api = { cleanHits, strongestListing, applyListing, analyzeIdn, punycodeDecode, skeleton, scriptsOf, analyzePageSignals, analyzeChain, destination, analyzeUrl, analyzeLink, registrable, levelFor, applyAge, hostHash, PREFIX_LEN, isSharedHosting };
  root.PhishGuard = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(globalThis);
