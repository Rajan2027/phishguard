(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const API = window.location.origin;
  const domainPattern = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
  async function api(path, options = {}) {
    let response;
    try { response = await fetch(`${API}${path}`, { ...options, headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) }, cache: 'no-store' }); }
    catch { throw new Error('PhishGuard service is unreachable. Please try again later.'); }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);
    return data;
  }
  function hostname(raw) {
    let value = raw.trim();
    if (!value) throw new Error('Enter a website domain.');
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = `https://${value}`;
    let url;
    try { url = new URL(value); } catch { throw new Error('Enter a valid domain such as example.com.'); }
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) throw new Error('Only normal HTTP or HTTPS website addresses are supported.');
    const host = url.hostname.toLowerCase().replace(/\.$/, '');
    if (!domainPattern.test(host) || host.includes('..')) throw new Error('Enter a valid public domain name, not an IP address or local hostname.');
    return host;
  }
  const ICONS = { danger: 'i-alert', safe: 'i-search', warning: 'i-alert', '': 'i-clock' };
  function showResult(kind, title, detail) {
    const node = $('check-result');
    node.className = `result ${kind === '' ? 'loading' : kind}`;
    node.innerHTML = `<svg class="icon" aria-hidden="true"><use href="/static/icons.svg#${ICONS[kind] || 'i-site'}"/></svg><div><strong></strong><p></p>${kind === '' ? '<span class="skeleton w-70" aria-hidden="true"></span>' : ''}</div>`;
    node.querySelector('strong').textContent = title; node.querySelector('p').textContent = detail;
  }
  $('check-form').addEventListener('submit', async (event) => {
    event.preventDefault(); const button = $('check-button'); button.disabled = true;
    try {
      const domain = hostname($('domain-input').value); showResult('', 'Checking domain…', 'Comparing this hostname with active PhishGuard threat indicators.');
      const result = await api('/v1/check', { method: 'POST', body: JSON.stringify({ domain }) });
      if (result.listed) showResult('danger', 'Known threat indicator', `${domain} matches an active ${result.category} indicator (${result.level}). Avoid entering credentials or payment information.`);
      else showResult('safe', 'No exact threat match found', `${domain} is not currently listed in the active PhishGuard database. This is not a safety guarantee; use caution and check the URL carefully.`);
      if ($('include-age').checked) {
        showResult('warning', 'Checking registration age…', 'The domain is being sent to a public RDAP registration service as requested.');
        const age = await api('/v1/age', { method: 'POST', body: JSON.stringify({ domains: [domain] }) });
        const timestamp = age.ages?.[domain];
        if (timestamp) { const days = Math.floor((Date.now() - timestamp) / 86400000); const ageText = days < 365 ? `${days} days` : `${(days / 365.25).toFixed(1)} years`; showResult(result.listed ? 'danger' : 'warning', result.listed ? 'Known threat indicator' : 'No exact threat match found', `${domain}: registration date ${new Date(timestamp).toLocaleDateString()} (${ageText} old). Registration age is only one risk signal and does not prove malicious or safe intent.`); }
        else showResult(result.listed ? 'danger' : 'warning', result.listed ? 'Known threat indicator' : 'No exact threat match found', `${result.message} RDAP registration age was unavailable.`);
      }
    } catch (error) { showResult('warning', 'Could not complete check', error.message); }
    finally { button.disabled = false; }
  });
  $('report-form').addEventListener('submit', async (event) => {
    event.preventDefault(); const button = $('report-button'); const status = $('report-status'); button.disabled = true; status.className = 'form-status'; status.textContent = 'Submitting report…';
    try {
      const domain = hostname($('report-domain').value);
      const result = await api('/v1/feedback', { method: 'POST', body: JSON.stringify({ domain, feedback_type: $('report-type').value, details: $('report-details').value.trim() || null }) });
      status.className = 'form-status success'; status.textContent = `Report received. Reference ID: ${result.report_id}. An administrator can review it; submission does not automatically block the domain.`; $('report-form').reset();
    } catch (error) { status.className = 'form-status error'; status.textContent = error.message; }
    finally { button.disabled = false; }
  });
  $('menu-toggle').addEventListener('click', () => { const open = $('main-nav').classList.toggle('open'); $('menu-toggle').setAttribute('aria-expanded', String(open)); });
  $('main-nav').addEventListener('click', (event) => { if (event.target.closest('a')) { $('main-nav').classList.remove('open'); $('menu-toggle').setAttribute('aria-expanded', 'false'); } });
  $('year').textContent = new Date().getFullYear();
})();
