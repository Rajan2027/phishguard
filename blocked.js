(async () => {
  const $ = id => document.getElementById(id);
  const tab = await chrome.tabs.getCurrent();
  const key = 'block:' + tab.id;
  const rec = (await chrome.storage.session.get(key))[key];

  if (!rec) {
    $('host').textContent = 'PhishGuard no longer has details for this page.';
    $('continue').hidden = true;
    $('report').hidden = true;
  } else {
    $('host').textContent = rec.host; // textContent only: hostnames come from the web
    if (rec.reg && !PhishGuard.isSharedHosting(rec.reg)) {
      $('trust').hidden = false;
      $('trust').textContent = 'Always trust ' + rec.reg;
    }
    $('why').hidden = !rec.reasons.length;
    for (const r of rec.reasons) {
      const li = document.createElement('li');
      li.textContent = r;
      $('reasons').appendChild(li);
    }
  }

  $('back').addEventListener('click', async () => {
    await chrome.storage.session.remove(key);
    if (history.length > 1) history.back();
    else chrome.tabs.remove(tab.id);
  });
  // The background worker holds the original URL; this page never handles it.
  $('continue').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'continue' }));
  $('trust').addEventListener('click', () => chrome.runtime.sendMessage({ type: 'trust' }));
  $('report').addEventListener('click', async () => {
    $('report').disabled = true;
    let ok = false;
    try { const r = await chrome.runtime.sendMessage({ type: 'feedback' }); ok = !!(r && r.ok); } catch (e) { /* offline */ }
    $('status').textContent = ok ? 'Thanks. Your report was sent.' : 'Couldn’t reach the PhishGuard server. Nothing was sent.';
    $('report').disabled = ok;
  });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') $('back').click(); });
  $('back').focus();
})();
