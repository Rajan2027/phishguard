(() => {
  'use strict';
  const path = window.location.pathname;
  const type = path.endsWith('/organization') ? 'organization' : 'individual';
  let csrf = sessionStorage.getItem(`phishguard_${type}_csrf`) || '';
  const status = document.getElementById('workspace-status');
  async function load() {
    const response = await fetch(`/auth/${type}/me`, {credentials:'same-origin', cache:'no-store'});
    const data = await response.json().catch(() => ({}));
    if (!response.ok) { window.location.replace('/account'); return; }
    if (data.csrf_token) csrf = data.csrf_token;
    document.getElementById('user-name').textContent = data.account.display_name;
    document.getElementById('account-label').textContent = type === 'organization' ? `${data.account.organization_name} · Organization account` : 'Your individual security account is active.';
  }
  document.getElementById('logout').addEventListener('click', async () => {
    const response = await fetch(`/auth/${type}/logout`, {method:'POST', credentials:'same-origin', headers:{'X-CSRF-Token':csrf}});
    if (response.ok) { sessionStorage.removeItem(`phishguard_${type}_csrf`); window.location.replace('/account'); }
    else { status.textContent = 'Could not sign out. Refresh the page and try again.'; }
  });
  load().catch(() => { status.textContent = 'Unable to load your account. Please sign in again.'; });
})();
