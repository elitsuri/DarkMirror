/**
 * DarkMirror — Settings page.
 * Server toggles, credentials editor, banner editor, DB reset.
 */

// ── Init ──────────────────────────────────────────────────────────────── //
window.initSettings = async function() {
  await loadConfig();
  bindServerToggles();
  bindCredButtons();
  bindBannerSave();
  bindDbReset();
};

// ── Load Config ───────────────────────────────────────────────────────── //
async function loadConfig() {
  try {
    const cfg = await api('/api/config');
    renderCredentials(cfg.credentials || []);

    const banner = cfg.honeypot?.banner_telnet || '';
    const bannerEl = document.getElementById('setting-banner');
    if (bannerEl) bannerEl.value = banner.trim();
  } catch (e) {
    showToast('Failed to load config', 'danger');
  }
}

// ── Server Toggles ────────────────────────────────────────────────────── //
function bindServerToggles() {
  const telnetToggle = document.getElementById('toggle-telnet');
  const sshToggle    = document.getElementById('toggle-ssh');

  telnetToggle?.addEventListener('change', async () => {
    await toggleServer('telnet', telnetToggle.checked);
  });

  sshToggle?.addEventListener('change', async () => {
    await toggleServer('ssh', sshToggle.checked);
  });
}

async function toggleServer(protocol, enabled) {
  try {
    await api('/api/servers/toggle', {
      method: 'POST',
      body: JSON.stringify({ protocol, enabled }),
    });
    showToast(
      `${protocol.toUpperCase()} server ${enabled ? 'enabled' : 'disabled'}`,
      enabled ? 'success' : 'warning'
    );
  } catch (e) {
    showToast(`Failed to toggle ${protocol} server`, 'danger');
  }
}

// ── Credentials ───────────────────────────────────────────────────────── //
function renderCredentials(creds) {
  const tbody = document.getElementById('creds-body');
  if (!tbody) return;

  tbody.innerHTML = creds.map((c, i) => buildCredRow(c.username, c.password, i)).join('');
}

function buildCredRow(username, password, index) {
  return `
    <tr data-idx="${index}">
      <td><input class="creds-input" type="text"     data-field="username" value="${escAttr(username)}" placeholder="username" /></td>
      <td><input class="creds-input" type="text"     data-field="password" value="${escAttr(password)}" placeholder="password" /></td>
      <td><button class="btn-remove" title="Remove" onclick="removeCredRow(this)">✕</button></td>
    </tr>
  `;
}

function bindCredButtons() {
  document.getElementById('btn-add-cred')?.addEventListener('click', addCredRow);
  document.getElementById('btn-save-creds')?.addEventListener('click', saveCredentials);
}

function addCredRow() {
  const tbody = document.getElementById('creds-body');
  if (!tbody) return;
  const idx = tbody.rows.length;
  tbody.insertAdjacentHTML('beforeend', buildCredRow('', '', idx));
}

window.removeCredRow = function(btn) {
  btn.closest('tr')?.remove();
};

async function saveCredentials() {
  const tbody = document.getElementById('creds-body');
  if (!tbody) return;

  const credentials = [];
  for (const row of tbody.rows) {
    const username = row.querySelector('[data-field="username"]')?.value?.trim() || '';
    const password = row.querySelector('[data-field="password"]')?.value ?? '';
    if (username) credentials.push({ username, password });
  }

  try {
    await api('/api/config', {
      method: 'POST',
      body: JSON.stringify({ credentials }),
    });
    showToast(`Saved ${credentials.length} credentials`, 'success');
  } catch (e) {
    showToast('Failed to save credentials', 'danger');
  }
}

// ── Banner ────────────────────────────────────────────────────────────── //
function bindBannerSave() {
  document.getElementById('btn-save-banner')?.addEventListener('click', async () => {
    const banner = document.getElementById('setting-banner')?.value || '';
    try {
      await api('/api/config', {
        method: 'POST',
        body: JSON.stringify({ honeypot: { banner_telnet: banner } }),
      });
      showToast('Banner saved', 'success');
    } catch (e) {
      showToast('Failed to save banner', 'danger');
    }
  });
}

// ── DB Reset ──────────────────────────────────────────────────────────── //
function bindDbReset() {
  document.getElementById('btn-reset-db')?.addEventListener('click', () => {
    if (!confirm(
      '⚠️  This will permanently delete ALL sessions, auth logs, commands and payload records.\n\n' +
      'Physical files in the quarantine folder are NOT deleted.\n\n' +
      'Are you absolutely sure?'
    )) return;

    api('/api/db/reset', { method: 'POST' })
      .then(() => showToast('Database has been reset', 'warning'))
      .catch(() => showToast('Reset failed', 'danger'));
  });
}

// ── Helpers ───────────────────────────────────────────────────────────── //
function escAttr(str) {
  return String(str || '').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
