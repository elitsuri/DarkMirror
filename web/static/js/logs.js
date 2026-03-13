/**
 * DarkMirror — Attack Logs page.
 * Session explorer with filters, paginated table, and expandable detail drawer.
 */

const LOGS_PAGE_SIZE = 25;
let logsOffset = 0;
let logsTotal  = 0;

// ── Init ──────────────────────────────────────────────────────────────── //
window.initLogs = async function() {
  logsOffset = 0;
  await fetchSessions();
};

// ── Filter & fetch ────────────────────────────────────────────────────── //
document.getElementById('btn-filter')?.addEventListener('click', () => {
  logsOffset = 0;
  fetchSessions();
});

document.getElementById('btn-filter-reset')?.addEventListener('click', () => {
  document.getElementById('filter-ip').value        = '';
  document.getElementById('filter-protocol').value  = '';
  document.getElementById('filter-auth').value      = '';
  document.getElementById('filter-date-from').value = '';
  document.getElementById('filter-date-to').value   = '';
  logsOffset = 0;
  fetchSessions();
});

async function fetchSessions() {
  const ip       = document.getElementById('filter-ip')?.value?.trim()        || '';
  const protocol = document.getElementById('filter-protocol')?.value          || '';
  const auth     = document.getElementById('filter-auth')?.value              || '';
  const dateFrom = document.getElementById('filter-date-from')?.value         || '';
  const dateTo   = document.getElementById('filter-date-to')?.value           || '';

  const params = new URLSearchParams({ limit: LOGS_PAGE_SIZE, offset: logsOffset });
  if (ip)       params.set('ip',       ip);
  if (protocol) params.set('protocol', protocol);
  if (auth)     params.set('authenticated', auth);
  if (dateFrom) params.set('date_from', dateFrom);
  if (dateTo)   params.set('date_to',   dateTo);

  try {
    const result = await api(`/api/sessions?${params}`);
    logsTotal = result.total;
    renderSessionTable(result.sessions);
    renderPagination();
  } catch (e) {
    console.warn('Sessions fetch failed', e);
  }
}

// ── Table render ──────────────────────────────────────────────────────── //
function renderSessionTable(sessions) {
  const tbody = document.getElementById('sessions-body');
  if (!tbody) return;

  if (!sessions.length) {
    tbody.innerHTML = '<tr class="table-empty"><td colspan="9">No sessions match your filters.</td></tr>';
    return;
  }

  tbody.innerHTML = sessions.map(s => {
    const authed = s.authenticated;
    const proto  = (s.protocol || '').toLowerCase();
    return `
      <tr data-id="${s.id}">
        <td style="color:var(--text-muted);font-family:var(--font-mono)">${s.id}</td>
        <td><span class="ip-text">${esc(s.ip_address)}</span></td>
        <td><span class="proto-badge proto-badge--${proto}">${proto.toUpperCase()}</span></td>
        <td style="font-family:var(--font-mono);font-size:11px;color:var(--text-secondary)">${fmtDate(s.start_time)}</td>
        <td style="font-family:var(--font-mono);font-size:11px;color:var(--text-muted)">${fmtDuration(s.start_time, s.end_time)}</td>
        <td>
          <span class="auth-badge auth-badge--${authed ? 'yes' : 'no'}">
            ${authed ? '✓ YES' : '✗ NO'}
          </span>
        </td>
        <td style="font-family:var(--font-mono);text-align:center">${s.command_count ?? 0}</td>
        <td style="font-family:var(--font-mono);text-align:center;color:${s.payload_count > 0 ? 'var(--accent-orange)' : 'inherit'}">${s.payload_count ?? 0}</td>
        <td>
          <button class="btn-detail" data-id="${s.id}">Details →</button>
        </td>
      </tr>
    `;
  }).join('');

  tbody.querySelectorAll('.btn-detail').forEach(btn => {
    btn.addEventListener('click', e => {
      e.stopPropagation();
      openDrawer(parseInt(btn.dataset.id));
    });
  });

  tbody.querySelectorAll('tr[data-id]').forEach(row => {
    row.addEventListener('click', () => openDrawer(parseInt(row.dataset.id)));
  });
}

// ── Pagination ────────────────────────────────────────────────────────── //
function renderPagination() {
  const container = document.getElementById('sessions-pagination');
  if (!container) return;

  const totalPages = Math.ceil(logsTotal / LOGS_PAGE_SIZE);
  const currentPage = Math.floor(logsOffset / LOGS_PAGE_SIZE);

  if (totalPages <= 1) { container.innerHTML = ''; return; }

  let html = '';

  // Prev
  html += `<button class="page-btn" ${currentPage === 0 ? 'disabled' : ''}
    onclick="logsOffset=Math.max(0,logsOffset-${LOGS_PAGE_SIZE});fetchSessions()">← Prev</button>`;

  // Page numbers (smart truncation)
  const visiblePages = getVisiblePages(currentPage, totalPages);
  let lastP = -1;
  for (const p of visiblePages) {
    if (p - lastP > 1) html += `<span style="color:var(--text-muted);padding:0 4px">…</span>`;
    html += `<button class="page-btn ${p === currentPage ? 'active' : ''}"
      onclick="logsOffset=${p * LOGS_PAGE_SIZE};fetchSessions()">${p + 1}</button>`;
    lastP = p;
  }

  // Next
  html += `<button class="page-btn" ${currentPage >= totalPages - 1 ? 'disabled' : ''}
    onclick="logsOffset=Math.min(${(totalPages-1)*LOGS_PAGE_SIZE},logsOffset+${LOGS_PAGE_SIZE});fetchSessions()">Next →</button>`;

  html += `<span style="font-size:11px;color:var(--text-muted);margin-left:8px;font-family:var(--font-mono)">
    ${logsOffset + 1}–${Math.min(logsOffset + LOGS_PAGE_SIZE, logsTotal)} of ${logsTotal}
  </span>`;

  container.innerHTML = html;
}

function getVisiblePages(current, total) {
  const pages = new Set([0, total - 1]);
  for (let i = Math.max(0, current - 2); i <= Math.min(total - 1, current + 2); i++) pages.add(i);
  return [...pages].sort((a, b) => a - b);
}

// ── Session Detail Drawer ─────────────────────────────────────────────── //
async function openDrawer(sessionId) {
  const drawer = document.getElementById('session-drawer');
  const body   = document.getElementById('drawer-body');
  const title  = document.getElementById('drawer-title');

  if (!drawer || !body) return;

  drawer.classList.add('open');
  body.innerHTML = '<div style="text-align:center;padding:40px;color:var(--text-muted)">Loading…</div>';

  try {
    const detail = await api(`/api/sessions/${sessionId}`);
    const s = detail.session;
    title.textContent = `Session #${s.id} — ${s.ip_address}`;

    body.innerHTML = buildDrawerContent(detail);
  } catch (e) {
    body.innerHTML = `<div style="color:var(--accent-red);padding:20px">Failed to load session: ${e.message}</div>`;
  }
}

function buildDrawerContent(detail) {
  const s = detail.session;
  const proto = (s.protocol || '').toLowerCase();

  // Meta section
  let html = `
    <div class="drawer-section">
      <div class="drawer-section-title">Session Overview</div>
      <div class="drawer-meta">
        <div class="meta-item"><span class="meta-key">IP Address</span><span class="meta-val ip-text">${esc(s.ip_address)}</span></div>
        <div class="meta-item"><span class="meta-key">Protocol</span><span class="meta-val"><span class="proto-badge proto-badge--${proto}">${proto.toUpperCase()}</span></span></div>
        <div class="meta-item"><span class="meta-key">Started</span><span class="meta-val">${fmtDate(s.start_time)}</span></div>
        <div class="meta-item"><span class="meta-key">Duration</span><span class="meta-val">${fmtDuration(s.start_time, s.end_time)}</span></div>
        <div class="meta-item"><span class="meta-key">Auth Attempts</span><span class="meta-val">${detail.auth_logs.length}</span></div>
        <div class="meta-item"><span class="meta-key">Commands</span><span class="meta-val">${detail.commands.length}</span></div>
      </div>
    </div>
  `;

  // Auth log section
  if (detail.auth_logs.length) {
    html += `<div class="drawer-section">
      <div class="drawer-section-title">Authentication Attempts</div>
      <table class="mini-table">
        <thead><tr><th>Username</th><th>Password</th><th>Result</th><th>Time</th></tr></thead>
        <tbody>
          ${detail.auth_logs.map(a => `
            <tr>
              <td>${esc(a.username)}</td>
              <td style="color:var(--accent-yellow)">${esc(a.password)}</td>
              <td><span class="auth-badge auth-badge--${a.success ? 'yes' : 'no'}">${a.success ? '✓ SUCCESS' : '✗ FAILED'}</span></td>
              <td style="color:var(--text-muted)">${fmtTime(a.timestamp)}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>`;
  }

  // Command history — terminal style
  if (detail.commands.length) {
    html += `<div class="drawer-section">
      <div class="drawer-section-title">Command History (${detail.commands.length})</div>
      <div class="terminal-block">
        ${detail.commands.map(c => `
          <div class="terminal-line">
            <span class="terminal-prompt">root@router:~#</span>
            <span class="terminal-cmd">${esc(c.command)}</span>
            <span class="terminal-time">${fmtTime(c.timestamp)}</span>
          </div>
        `).join('')}
      </div>
    </div>`;
  }

  // Payloads
  if (detail.payloads.length) {
    html += `<div class="drawer-section">
      <div class="drawer-section-title">Captured Payloads (${detail.payloads.length})</div>
      ${detail.payloads.map(p => `
        <div style="background:#030508;border:1px solid var(--border-card);border-radius:6px;padding:12px;margin-bottom:8px">
          <div style="font-family:var(--font-mono);font-size:12px;color:var(--accent-orange);margin-bottom:6px">${esc(p.filename)}</div>
          <div style="font-size:11px;color:var(--text-muted);margin-bottom:6px;word-break:break-all">${esc(p.url)}</div>
          <div style="font-family:var(--font-mono);font-size:10px;color:var(--accent-yellow);margin-bottom:8px">SHA256: ${esc(p.sha256)}</div>
          <a href="https://www.virustotal.com/gui/file/${p.sha256}" target="_blank" rel="noopener" class="btn btn--vt">
            🔍 Check on VirusTotal
          </a>
        </div>
      `).join('')}
    </div>`;
  }

  return html;
}

// Drawer close
document.getElementById('drawer-close')?.addEventListener('click', closeDrawer);
document.getElementById('drawer-overlay')?.addEventListener('click', closeDrawer);

function closeDrawer() {
  document.getElementById('session-drawer')?.classList.remove('open');
}

// Keyboard ESC
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') closeDrawer();
});

function esc(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

// Auto-refresh logs when on the page and a new WS event arrives
const _origPushFeed = window.pushFeedEvent;
