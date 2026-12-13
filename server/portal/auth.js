(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  let accountType = 'individual';
  let mode = 'login';
  let csrfToken = '';
  const status = (message, kind = '') => { $('auth-status').textContent = message; $('auth-status').className = `auth-status ${kind}`; };
  function render() {
    const org = accountType === 'organization';
    const registering = mode === 'register';
    $('auth-mode').textContent = `${org ? 'Organization' : 'Individual'} account`;
    $('auth-title').textContent = registering ? 'Create your account' : 'Sign in';
    $('auth-subtitle').textContent = org ? 'Access your organization space.' : 'Sign in to your personal space.';
    $('name-field').hidden = !registering; $('display-name').required = registering;
    $('org-field').hidden = !(registering && org); $('organization-name').required = registering && org;
    $('password-hint').hidden = !registering; $('password').autocomplete = registering ? 'new-password' : 'current-password';
    $('mode-login').classList.toggle('selected', !registering); $('mode-register').classList.toggle('selected', registering);
    $('mode-login').setAttribute('aria-pressed', String(!registering)); $('mode-register').setAttribute('aria-pressed', String(registering));
    $('submit-button').textContent = registering ? 'Create account' : 'Sign in';
    $('auth-panel').setAttribute('aria-labelledby', org ? 'tab-organization' : 'tab-individual');
  }
  const tabs = [...document.querySelectorAll('.auth-tab')];
  function selectTab(tab, focus) {
    accountType = tab.dataset.type;
    tabs.forEach((item) => { const active = item === tab; item.classList.toggle('active', active); item.setAttribute('aria-selected', String(active)); item.tabIndex = active ? 0 : -1; });
    if (focus) tab.focus();
    status(''); render();
  }
  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => selectTab(tab, false));
    tab.addEventListener('keydown', (event) => {
      if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
      event.preventDefault();
      selectTab(tabs[(index + (event.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length], true);
    });
  });
  $('mode-login').addEventListener('click', () => { mode = 'login'; status(''); render(); });
  $('mode-register').addEventListener('click', () => { mode = 'register'; status(''); render(); });
  $('auth-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = $('submit-button'); button.disabled = true; status(mode === 'register' ? 'Creating your account…' : 'Signing in…');
    const payload = { email: $('email').value.trim(), password: $('password').value };
    if (mode === 'register') {
      payload.display_name = $('display-name').value.trim();
      if (accountType === 'organization') payload.organization_name = $('organization-name').value.trim();
    }
    try {
      const action = mode === 'register' ? 'register' : 'login';
      const response = await fetch(`/auth/${accountType}/${action}`, { method: 'POST', headers: {'Content-Type':'application/json'}, credentials: 'same-origin', cache: 'no-store', body: JSON.stringify(payload) });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || `Request failed (${response.status})`);
      csrfToken = data.csrf_token;
      sessionStorage.setItem(`phishguard_${accountType}_csrf`, csrfToken);
      status(`Signed in as ${data.account.email}. Your ${accountType} session is active.`, 'success');
      // Phase 3 account landing remains intentionally distinct from the admin console.
      const destination = accountType === 'individual' ? '/account/individual' : '/account/organization';
      window.location.assign(destination);
    } catch (error) { status(error.message, 'error'); }
    finally { button.disabled = false; }
  });
  render();
})();
