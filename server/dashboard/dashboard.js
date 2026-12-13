(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const API = window.location.origin;
  const state = {
    token: '',
    indicators: [], indicatorTotal: 0, indicatorOffset: 0,
    feedback: [], feedbackTotal: 0, feedbackOffset: 0,
    activityTotal: 0, activityOffset: 0, activityLabels: null,
    pageSize: 20,
    activeView: 'overview',
  };

  const VIEW_TEXT = {
    overview: ['Security operations', 'Threat intelligence overview', 'Monitor your threat feed, review reports, and manage indicators.'],
    indicators: ['Threat database', 'Threat indicators', 'Manage known phishing and malware domains.'],
    feedback: ['User signals', 'Reports', 'Review suspicious-site reports submitted through the extension and the website.'],
    activity: ['Usage', 'Site activity', 'See when people use the site. Events record what happened, never who did it.'],
    tools: ['Workbench', 'Tools', 'Look up registration dates, confirm hash prefixes, and send test reports.'],
  };

  /* ---------- helpers ---------- */

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function dateLabel(value) {
    if (!value) return 'None';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? 'None' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  }
  function number(value) { return Number(value || 0).toLocaleString(); }
  function debounce(fn, ms) { let t; return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); }; }

  function toast(message, type = 'success') {
    const node = document.createElement('div');
    node.className = `toast ${type}`;
    node.textContent = message;
    $('toast-region').append(node);
    window.setTimeout(() => node.remove(), 4200);
  }

  function setHealth(id, text, status) {
    const node = $(id);
    node.textContent = text;
    node.className = `health-state ${status || ''}`;
  }

  /* ---------- loading, empty and error states ---------- */

  function skeletonRows(columns, rows = 5) {
    const widths = ['w-70', 'w-50', 'w-30', 'w-90', 'w-50'];
    return Array.from({ length: rows }, () =>
      `<tr aria-hidden="true">${Array.from({ length: columns }, (_, i) => `<td><span class="skeleton ${widths[i % widths.length]}"></span></td>`).join('')}</tr>`
    ).join('');
  }
  function stateRow(columns, { title, text, action, kind = '' }) {
    const button = action ? `<button class="btn btn-sm" type="button" data-state-action="${escapeHtml(action.key)}">${escapeHtml(action.label)}</button>` : '';
    return `<tr><td colspan="${columns}" class="state-cell"><div class="state ${kind ? `state-${kind}` : ''}"><h3>${escapeHtml(title)}</h3><p>${escapeHtml(text)}</p>${button}</div></td></tr>`;
  }
  const lockedRow = (columns, what) => stateRow(columns, { title: 'Admin access needed', text: `Connect admin access to see ${what}.`, action: { key: 'connect', label: 'Connect admin access' } });

  /* ---------- API ---------- */

  async function request(path, options = {}, admin = false) {
    const headers = new Headers(options.headers || {});
    if (options.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
    if (admin) {
      const token = typeof admin === 'string' ? admin : state.token;
      if (!token) throw new Error('Connect admin access to use this feature.');
      headers.set('X-Admin-Token', token);
    }
    let response;
    try { response = await fetch(`${API}${path}`, { ...options, headers, cache: 'no-store' }); }
    catch { throw new Error('Could not reach the API. Check that the backend is running and try again.'); }
    if (response.status === 204 || response.status === 304) return { response, data: null };
    const type = response.headers.get('content-type') || '';
    const data = type.includes('application/json') ? await response.json() : await response.arrayBuffer();
    if (!response.ok) {
      const detail = data && typeof data === 'object' ? (data.detail || data.message) : '';
      if (response.status === 401) { clearAuth(); openModal('auth-modal'); }
      throw new Error(typeof detail === 'string' && detail ? detail : `Request failed (${response.status})`);
    }
    return { response, data };
  }

  /* ---------- modals (focus trap, focus return) ---------- */

  let lastFocus = null;
  function focusable(root) {
    return [...root.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')].filter((n) => !n.hidden && n.offsetParent !== null);
  }
  function openModal(id) {
    const modal = $(id);
    if (!modal.hidden) return;
    lastFocus = document.activeElement;
    modal.hidden = false;
    const target = modal.querySelector('input, select, textarea') || focusable(modal)[0];
    if (target) window.setTimeout(() => target.focus(), 30);
  }
  function closeModal(id) {
    $(id).hidden = true;
    if (lastFocus && document.contains(lastFocus)) lastFocus.focus();
    lastFocus = null;
  }
  function confirmAction({ title, text, yes }) {
    return new Promise((resolve) => {
      $('confirm-title').textContent = title; $('confirm-text').textContent = text; $('confirm-yes').textContent = yes;
      const done = (value) => { $('confirm-yes').onclick = null; $('confirm-modal').removeEventListener('close-confirm', cancel); closeModal('confirm-modal'); resolve(value); };
      const cancel = () => done(false);
      $('confirm-modal').addEventListener('close-confirm', cancel, { once: true });
      $('confirm-yes').onclick = () => done(true);
      openModal('confirm-modal');
      $('confirm-cancel').focus();
    });
  }

  /* ---------- views ---------- */

  function showView(name) {
    state.activeView = name;
    document.querySelectorAll('.view').forEach((view) => view.classList.toggle('active', view.id === `view-${name}`));
    document.querySelectorAll('.nav-item').forEach((item) => {
      const active = item.dataset.view === name;
      item.classList.toggle('active', active);
      if (active) item.setAttribute('aria-current', 'page'); else item.removeAttribute('aria-current');
    });
    const [eyebrow, title, subtitle] = VIEW_TEXT[name];
    $('view-eyebrow').textContent = eyebrow; $('view-title').textContent = title; $('view-subtitle').textContent = subtitle; $('breadcrumb-current').textContent = title;
    $('add-indicator-top').hidden = ['feedback', 'tools', 'activity'].includes(name);
    setSidebar(false);
    if (name === 'indicators') loadIndicators();
    if (name === 'feedback') loadFeedback();
    if (name === 'activity') loadActivity();
  }
  function setSidebar(open) {
    $('sidebar').classList.toggle('open', open);
    $('menu-toggle').setAttribute('aria-expanded', String(open));
  }

  function clearAuth() {
    state.token = '';
    $('auth-label').textContent = 'Admin access';
    $('auth-notice').hidden = false;
    setHealth('health-admin', 'Not connected', '');
    $('auth-error').textContent = '';
    $('admin-token').value = '';
  }
  function setAuth(token) {
    state.token = token;
    $('auth-label').textContent = 'Admin connected';
    $('auth-notice').hidden = true;
    setHealth('health-admin', 'Connected', 'good');
  }

  /* ---------- health and feed ---------- */

  async function checkPublicHealth() {
    try {
      const [{ data: health }, { data: ready }] = await Promise.all([request('/healthz'), request('/readyz')]);
      const dbOk = ready.database === 'connected';
      $('sidebar-status').textContent = health.status === 'healthy' ? 'API operational' : 'API degraded';
      $('sidebar-status-detail').textContent = dbOk ? 'Database connected' : 'Database not ready';
      $('sidebar-dot').classList.add('online'); $('api-pill-dot').classList.add('online'); $('api-pill-text').textContent = 'API online';
      setHealth('health-api', 'Operational', 'good');
      setHealth('health-db', dbOk ? 'Connected' : 'Unavailable', dbOk ? 'good' : 'bad');
    } catch {
      $('sidebar-status').textContent = 'API unavailable'; $('sidebar-status-detail').textContent = 'Check the backend process';
      $('sidebar-dot').classList.remove('online'); $('api-pill-dot').classList.remove('online'); $('api-pill-text').textContent = 'API offline';
      setHealth('health-api', 'Unavailable', 'bad'); setHealth('health-db', 'Unknown', 'bad');
    }
  }

  async function loadFeed() {
    try {
      const { response, data } = await request('/v3/prefixes');
      const bytes = data.byteLength;
      const count = Number(response.headers.get('X-Prefix-Count') || Math.floor(bytes / 4));
      $('feed-prefix-count').textContent = count.toLocaleString();
      $('feed-size').textContent = `${bytes.toLocaleString()} bytes`;
      $('feed-etag').textContent = response.headers.get('ETag') || 'Not provided';
      setHealth('health-feed', 'Available', 'good');
    } catch {
      $('feed-prefix-count').textContent = 'n/a'; $('feed-size').textContent = 'Unavailable'; $('feed-etag').textContent = 'n/a';
      setHealth('health-feed', 'Unavailable', 'bad');
    }
  }

  /* ---------- overview ---------- */

  function indicatorBadges(item) {
    const level = { block: 'badge-danger', warn: 'badge-caution', info: 'badge-brand' }[item.level] || '';
    return { level: `<span class="badge ${level}">${escapeHtml(item.level)}</span>`, status: `<span class="badge ${item.active ? 'badge-ok' : ''}">${item.active ? 'Active' : 'Inactive'}</span>` };
  }

  function renderRecent(items) {
    const body = $('recent-indicators');
    if (!items.length) { body.innerHTML = stateRow(5, { title: 'No indicators yet', text: 'Add your first threat indicator to start building the feed.' }); return; }
    body.innerHTML = items.map((item) => {
      const b = indicatorBadges(item);
      return `<tr><td><span class="cell-domain">${escapeHtml(item.domain)}</span></td><td>${escapeHtml(item.category)}</td><td>${b.level}</td><td>${b.status}</td><td>${dateLabel(item.first_seen)}</td></tr>`;
    }).join('');
  }

  async function loadAdminSummary() {
    if (!state.token) { $('recent-indicators').innerHTML = lockedRow(5, 'recent indicators'); return; }
    $('recent-indicators').innerHTML = skeletonRows(5, 4);
    try {
      const [{ data: status }, { data: indicators }] = await Promise.all([
        request('/admin/v1/status', {}, true),
        request('/admin/v1/indicators?limit=6&offset=0', {}, true),
      ]);
      const db = status.database || {};
      $('metric-total').textContent = number(db.total_indicators);
      $('metric-active').textContent = number(db.active_indicators);
      $('metric-inactive').textContent = number(db.expired_or_inactive_indicators);
      $('metric-feedback').textContent = number(db.feedback_reports);
      $('nav-indicator-count').textContent = number(db.active_indicators);
      $('nav-feedback-count').textContent = number(db.feedback_reports);
      renderRecent(indicators.items || []);
    } catch (error) {
      $('recent-indicators').innerHTML = stateRow(5, { kind: 'error', title: 'Could not load indicators', text: error.message, action: { key: 'retry-summary', label: 'Try again' } });
    }
  }

  /* ---------- indicators ---------- */

  function renderIndicators() {
    const rows = state.indicators;
    const q = $('indicator-search').value.trim();
    $('indicator-rows').innerHTML = rows.length ? rows.map((item) => {
      const b = indicatorBadges(item);
      const action = item.active ? `<button class="btn-link" type="button" data-deactivate="${escapeHtml(item.domain)}">Deactivate</button>` : '';
      return `<tr><td><span class="cell-domain">${escapeHtml(item.domain)}</span><span class="cell-sub">${escapeHtml(item.sha256)}</span></td><td>${escapeHtml(item.source)}</td><td>${escapeHtml(item.category)}</td><td>${b.level}</td><td>${b.status}</td><td>${dateLabel(item.first_seen)}</td><td>${action}</td></tr>`;
    }).join('') : stateRow(7, q
      ? { title: 'No matching indicators', text: `Nothing matches "${q}". Try a shorter search or clear the status filter.` }
      : { title: 'No indicators yet', text: 'Add a threat indicator to start building the feed.', action: { key: 'add', label: 'Add indicator' } });
    $('indicator-total').textContent = `${number(state.indicatorTotal)} ${q ? 'matching' : 'stored'} records`;
    $('indicator-summary').textContent = `showing ${rows.length} on this page`;
    const from = state.indicatorTotal ? state.indicatorOffset + 1 : 0;
    $('indicator-pagination').textContent = `${from} to ${Math.min(state.indicatorOffset + state.pageSize, state.indicatorTotal)} of ${state.indicatorTotal}`;
    $('indicator-prev').disabled = state.indicatorOffset <= 0;
    $('indicator-next').disabled = state.indicatorOffset + state.pageSize >= state.indicatorTotal;
  }

  async function loadIndicators() {
    if (!state.token) { $('indicator-rows').innerHTML = lockedRow(7, 'indicators'); openModal('auth-modal'); return; }
    $('indicator-rows').innerHTML = skeletonRows(7);
    const active = $('indicator-filter').value === 'active';
    const q = $('indicator-search').value.trim();
    const params = new URLSearchParams({ limit: state.pageSize, offset: state.indicatorOffset, active_only: active });
    if (q) params.set('q', q);
    try {
      const { data } = await request(`/admin/v1/indicators?${params}`, {}, true);
      state.indicators = data.items || []; state.indicatorTotal = data.total || 0;
      renderIndicators();
    } catch (error) {
      $('indicator-rows').innerHTML = stateRow(7, { kind: 'error', title: 'Could not load indicators', text: error.message, action: { key: 'retry-indicators', label: 'Try again' } });
    }
  }

  async function submitIndicator(event) {
    event.preventDefault();
    if (!state.token) { openModal('auth-modal'); return; }
    const button = $('indicator-submit');
    button.disabled = true; button.textContent = 'Saving…'; $('indicator-error').textContent = '';
    const expiry = $('new-expiry').value ? new Date($('new-expiry').value).toISOString() : null;
    const payload = { domain: $('new-domain').value.trim(), source: $('new-source').value.trim(), level: $('new-level').value, category: $('new-category').value, expires_at: expiry };
    try {
      const { data } = await request('/admin/v1/indicators', { method: 'POST', body: JSON.stringify(payload) }, true);
      closeModal('indicator-modal');
      $('indicator-form').reset(); $('new-source').value = 'manual-review';
      toast(`Indicator stored, prefix ${data.prefix}`);
      state.indicatorOffset = 0;
      await Promise.all([loadAdminSummary(), state.activeView === 'indicators' ? loadIndicators() : Promise.resolve(), loadFeed()]);
    } catch (error) { $('indicator-error').textContent = error.message; }
    finally { button.disabled = false; button.textContent = 'Save indicator'; }
  }

  async function deactivateIndicator(domain) {
    const ok = await confirmAction({ title: 'Deactivate indicator', text: `Deactivate ${domain}? It will no longer be included in the active threat feed.`, yes: 'Deactivate' });
    if (!ok) return;
    try {
      await request(`/admin/v1/indicators/${encodeURIComponent(domain)}`, { method: 'DELETE' }, true);
      toast(`${domain} deactivated`);
      await Promise.all([loadIndicators(), loadAdminSummary(), loadFeed()]);
    } catch (error) { toast(error.message, 'error'); }
  }

  /* ---------- reports ---------- */

  function renderFeedback() {
    const rows = state.feedback;
    const q = $('feedback-search').value.trim();
    $('feedback-rows').innerHTML = rows.length ? rows.map((item) =>
      `<tr><td><span class="cell-domain">${escapeHtml(item.domain)}</span></td><td><span class="badge badge-brand">${escapeHtml(item.feedback_type.replaceAll('_', ' '))}</span></td><td class="cell-wrap">${escapeHtml(item.details || 'No details supplied')}</td><td>${dateLabel(item.created_at)}</td></tr>`
    ).join('') : stateRow(4, q
      ? { title: 'No matching reports', text: `Nothing matches "${q}".` }
      : { title: 'No reports yet', text: 'Reports sent from the extension or the website will appear here.' });
    $('feedback-total').textContent = `${number(state.feedbackTotal)} ${q ? 'matching' : ''} reports`.replace('  ', ' ');
    const from = state.feedbackTotal ? state.feedbackOffset + 1 : 0;
    $('feedback-pagination').textContent = `${from} to ${Math.min(state.feedbackOffset + state.pageSize, state.feedbackTotal)} of ${state.feedbackTotal}`;
    $('feedback-prev').disabled = state.feedbackOffset <= 0;
    $('feedback-next').disabled = state.feedbackOffset + state.pageSize >= state.feedbackTotal;
  }

  async function loadFeedback() {
    if (!state.token) { $('feedback-rows').innerHTML = lockedRow(4, 'reports'); openModal('auth-modal'); return; }
    $('feedback-rows').innerHTML = skeletonRows(4);
    const params = new URLSearchParams({ limit: state.pageSize, offset: state.feedbackOffset });
    const q = $('feedback-search').value.trim();
    if (q) params.set('q', q);
    try {
      const { data } = await request(`/admin/v1/feedback?${params}`, {}, true);
      state.feedback = data.items || []; state.feedbackTotal = data.total || 0;
      renderFeedback();
    } catch (error) {
      $('feedback-rows').innerHTML = stateRow(4, { kind: 'error', title: 'Could not load reports', text: error.message, action: { key: 'retry-feedback', label: 'Try again' } });
    }
  }

  /* ---------- activity ---------- */

  const EVENT_NAMES = { page_view: 'Page view', domain_check: 'Domain check', report_submitted: 'Report submitted', account_created: 'Account created', sign_in: 'Sign-in', admin_token_rejected: 'Admin token rejected' };

  function renderActivity(data) {
    const labels = data.labels || {};
    state.activityLabels = labels;
    const filter = $('activity-filter');
    if (filter.options.length <= 1) {
      Object.keys(labels).forEach((key) => filter.append(new Option(EVENT_NAMES[key] || key, key)));
    }
    const day = data.summary.last_24h || {}, week = data.summary.last_7d || {};
    $('activity-summary').innerHTML = Object.keys(labels).map((key) =>
      `<tr><td>${escapeHtml(EVENT_NAMES[key] || key)}</td><td class="mono">${number(day[key])}</td><td class="mono">${number(week[key])}</td></tr>`).join('');
    const n = data.notifications || {};
    setHealth('activity-alert-state', n.configured ? 'On' : 'Off', n.configured ? 'good' : '');
    $('activity-alert-rate').textContent = n.configured ? `At most one message every ${n.min_interval_seconds} seconds` : 'n/a';
    $('activity-retention').textContent = `${n.retention_days} days`;
    $('activity-alert-note').textContent = n.configured
      ? `Alerts cover: ${(n.events || []).map((key) => (EVENT_NAMES[key] || key).toLowerCase()).join(', ')}.`
      : 'To get a message when someone uses the site, set NOTIFY_WEBHOOK_URL in the server settings and restart.';
    const rows = data.items || [];
    const type = $('activity-filter').value;
    $('activity-rows').innerHTML = rows.length ? rows.map((item) =>
      `<tr><td>${dateLabel(item.created_at)}</td><td>${escapeHtml(EVENT_NAMES[item.event_type] || item.event_type)}</td><td>${escapeHtml((item.detail || 'None').replaceAll('_', ' '))}</td></tr>`
    ).join('') : stateRow(3, type
      ? { title: 'No events of this type', text: 'Nothing has been recorded for this event yet.' }
      : { title: 'No activity yet', text: 'Events appear here when someone views a page, checks a domain, sends a report or signs in.' });
    $('activity-total').textContent = `${number(data.total)} ${type ? 'matching ' : ''}events`;
    const from = data.total ? state.activityOffset + 1 : 0;
    $('activity-pagination').textContent = `${from} to ${Math.min(state.activityOffset + state.pageSize, data.total)} of ${data.total}`;
    $('activity-prev').disabled = state.activityOffset <= 0;
    $('activity-next').disabled = state.activityOffset + state.pageSize >= data.total;
  }

  async function loadActivity() {
    if (!state.token) { $('activity-rows').innerHTML = lockedRow(3, 'site activity'); $('activity-summary').innerHTML = lockedRow(3, 'usage counts'); openModal('auth-modal'); return; }
    $('activity-rows').innerHTML = skeletonRows(3);
    const params = new URLSearchParams({ limit: state.pageSize, offset: state.activityOffset });
    if ($('activity-filter').value) params.set('event_type', $('activity-filter').value);
    try {
      const { data } = await request(`/admin/v1/activity?${params}`, {}, true);
      state.activityTotal = data.total;
      renderActivity(data);
    } catch (error) {
      $('activity-rows').innerHTML = stateRow(3, { kind: 'error', title: 'Could not load activity', text: error.message, action: { key: 'retry-activity', label: 'Try again' } });
    }
  }

  /* ---------- tools ---------- */

  function setResult(node, text, kind = '') { node.textContent = text; node.className = `tool-results ${kind}`.trim(); }

  async function checkAge() {
    const out = $('age-results');
    const domains = [...new Set($('age-domains').value.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean))];
    if (!domains.length || domains.length > 20) { setResult(out, 'Enter between 1 and 20 domain names.', 'error'); return; }
    setResult(out, 'Querying public RDAP registration data…');
    try {
      const { data } = await request('/v1/age', { method: 'POST', body: JSON.stringify({ domains }) });
      out.className = 'tool-results success';
      out.innerHTML = Object.entries(data.ages || {}).map(([domain, timestamp]) => {
        if (!timestamp) return `<div><strong class="mono">${escapeHtml(domain)}</strong>: registration date unavailable</div>`;
        const days = Math.max(0, Math.floor((Date.now() - timestamp) / 86400000));
        const age = days >= 365 ? `${(days / 365.25).toFixed(1)} years` : `${days} days`;
        return `<div><strong class="mono">${escapeHtml(domain)}</strong>: registered ${new Date(timestamp).toLocaleDateString()} (${age} ago)</div>`;
      }).join('');
    } catch (error) { setResult(out, error.message, 'error'); }
  }

  async function checkPrefixes() {
    const out = $('prefix-results');
    const prefixes = [...new Set($('prefix-input').value.split(/[\s,]+/).map((v) => v.trim().toLowerCase()).filter(Boolean))];
    if (!prefixes.length || prefixes.length > 100 || prefixes.some((p) => !/^[0-9a-f]{8}$/.test(p))) { setResult(out, 'Enter 1 to 100 prefixes. Each must contain exactly 8 hexadecimal characters.', 'error'); return; }
    setResult(out, 'Checking prefixes against active indicators…');
    try {
      const { data } = await request('/v3/confirm', { method: 'POST', body: JSON.stringify({ prefixes }) });
      const found = Object.entries(data.matches || {}).filter(([, list]) => list.length);
      setResult(out, found.length ? found.map(([prefix, list]) => `${prefix}: ${list.map((item) => `${item.level}/${item.category} ${item.hash}`).join(', ')}`).join('\n') : 'No active indicators matched these prefixes.', 'success');
    } catch (error) { setResult(out, error.message, 'error'); }
  }

  async function submitFeedback() {
    const out = $('feedback-submit-result');
    const payload = { domain: $('report-domain').value.trim(), feedback_type: $('report-type').value, details: $('report-details').value.trim() || null };
    if (!payload.domain) { setResult(out, 'Enter a domain name.', 'error'); return; }
    setResult(out, 'Submitting report…');
    try {
      const { data } = await request('/v1/feedback', { method: 'POST', body: JSON.stringify(payload) });
      setResult(out, `Report received. Report ID: ${data.report_id}`, 'success');
      toast('Test report submitted');
      if (state.token) await loadAdminSummary();
    } catch (error) { setResult(out, error.message, 'error'); }
  }

  async function refreshAll() {
    $('last-updated').textContent = 'Refreshing…';
    await Promise.all([checkPublicHealth(), loadFeed(), loadAdminSummary(), state.activeView === 'activity' && state.token ? loadActivity() : Promise.resolve()]);
    $('last-updated').textContent = `Updated ${new Date().toLocaleTimeString()}`;
  }

  /* ---------- events ---------- */

  document.querySelectorAll('.nav-item').forEach((button) => button.addEventListener('click', () => showView(button.dataset.view)));
  document.querySelectorAll('[data-go]').forEach((button) => button.addEventListener('click', () => showView(button.dataset.go)));
  document.querySelectorAll('[data-close]').forEach((button) => button.addEventListener('click', () => {
    if (button.dataset.close === 'confirm-modal') $('confirm-modal').dispatchEvent(new Event('close-confirm'));
    else closeModal(button.dataset.close);
  }));
  $('token-open').addEventListener('click', () => openModal('auth-modal'));
  $('notice-connect').addEventListener('click', () => openModal('auth-modal'));
  $('menu-toggle').addEventListener('click', () => setSidebar(!$('sidebar').classList.contains('open')));
  $('refresh-button').addEventListener('click', refreshAll);
  $('refresh-feed').addEventListener('click', loadFeed);
  $('add-indicator-top').addEventListener('click', () => openModal(state.token ? 'indicator-modal' : 'auth-modal'));
  $('add-indicator-button').addEventListener('click', () => openModal(state.token ? 'indicator-modal' : 'auth-modal'));

  $('auth-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const token = $('admin-token').value.trim();
    if (!token) return;
    $('auth-submit').disabled = true; $('auth-error').textContent = '';
    try {
      await request('/admin/v1/status', {}, token);
      setAuth(token); closeModal('auth-modal'); toast('Admin access connected');
      await refreshAll();
      if (state.activeView === 'indicators') await loadIndicators();
      if (state.activeView === 'feedback') await loadFeedback();
    } catch (error) { $('auth-error').textContent = error.message; }
    finally { $('auth-submit').disabled = false; }
  });
  $('indicator-form').addEventListener('submit', submitIndicator);

  const searchIndicators = debounce(() => { state.indicatorOffset = 0; loadIndicators(); }, 300);
  const searchFeedback = debounce(() => { state.feedbackOffset = 0; loadFeedback(); }, 300);
  $('indicator-search').addEventListener('input', searchIndicators);
  $('feedback-search').addEventListener('input', searchFeedback);
  $('indicator-filter').addEventListener('change', () => { state.indicatorOffset = 0; loadIndicators(); });

  $('indicator-rows').addEventListener('click', (event) => {
    const deactivate = event.target.closest('[data-deactivate]');
    if (deactivate) { deactivateIndicator(deactivate.dataset.deactivate); return; }
    stateAction(event);
  });
  function stateAction(event) {
    const button = event.target.closest('[data-state-action]');
    if (!button) return;
    const key = button.dataset.stateAction;
    if (key === 'connect') openModal('auth-modal');
    else if (key === 'add') openModal(state.token ? 'indicator-modal' : 'auth-modal');
    else if (key === 'retry-indicators') loadIndicators();
    else if (key === 'retry-feedback') loadFeedback();
    else if (key === 'retry-summary') loadAdminSummary();
    else if (key === 'retry-activity') loadActivity();
  }
  $('feedback-rows').addEventListener('click', stateAction);
  $('activity-rows').addEventListener('click', stateAction);
  $('activity-summary').addEventListener('click', stateAction);
  $('activity-filter').addEventListener('change', () => { state.activityOffset = 0; loadActivity(); });
  $('activity-prev').addEventListener('click', () => { state.activityOffset = Math.max(0, state.activityOffset - state.pageSize); loadActivity(); });
  $('activity-next').addEventListener('click', () => { state.activityOffset += state.pageSize; loadActivity(); });
  $('recent-indicators').addEventListener('click', stateAction);

  $('indicator-prev').addEventListener('click', () => { state.indicatorOffset = Math.max(0, state.indicatorOffset - state.pageSize); loadIndicators(); });
  $('indicator-next').addEventListener('click', () => { state.indicatorOffset += state.pageSize; loadIndicators(); });
  $('feedback-prev').addEventListener('click', () => { state.feedbackOffset = Math.max(0, state.feedbackOffset - state.pageSize); loadFeedback(); });
  $('feedback-next').addEventListener('click', () => { state.feedbackOffset += state.pageSize; loadFeedback(); });

  $('age-check').addEventListener('click', checkAge);
  $('prefix-check').addEventListener('click', checkPrefixes);
  $('submit-feedback').addEventListener('click', submitFeedback);

  document.addEventListener('keydown', (event) => {
    const open = [...document.querySelectorAll('.modal-backdrop:not([hidden])')].pop();
    if (event.key === 'Escape') {
      if (open) { if (open.id === 'confirm-modal') open.dispatchEvent(new Event('close-confirm')); else closeModal(open.id); }
      else if ($('sidebar').classList.contains('open')) setSidebar(false);
      return;
    }
    if (event.key === 'Tab' && open) {
      const items = focusable(open);
      if (!items.length) return;
      const first = items[0], last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    }
  });

  /* ---------- start ---------- */
  $('recent-indicators').innerHTML = lockedRow(5, 'recent indicators');
  showView('overview');
  refreshAll();
  window.setInterval(() => { checkPublicHealth(); loadFeed(); }, 60000);
})();
