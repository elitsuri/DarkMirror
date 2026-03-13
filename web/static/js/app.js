/**
 * DarkMirror — Core app shell.
 * Handles SPA routing, WebSocket lifecycle, toast notifications.
 */

// ── Global state ──────────────────────────────────────────────────────── //
window.DM = {
  ws: null,
  wsReconnectDelay: 2000,
  currentPage: 'dashboard',
  serverStatus: { telnet: false, ssh: false },
};

// ── SPA Router ────────────────────────────────────────────────────────── //
function navigate(page) {
  // Deactivate all pages and nav items
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));

  const pageEl = document.getElementById(`page-${page}`);
  const navEl  = document.querySelector(`.nav-item[data-page="${page}"]`);

  if (pageEl) pageEl.classList.add('active');
  if (navEl)  navEl.classList.add('active');

  DM.currentPage = page;

  // Trigger page-specific init
  if (page === 'dashboard' && window.initDashboard) initDashboard();
  if (page === 'logs'      && window.initLogs)      initLogs();
  if (page === 'payloads'  && window.initPayloads)  initPayloads();
  if (page === 'settings'  && window.initSettings)  initSettings();
}

document.querySelectorAll('.nav-item').forEach(el => {
  el.addEventListener('click', e => {
    e.preventDefault();
    navigate(el.dataset.page);
  });
});

// ── WebSocket ─────────────────────────────────────────────────────────── //
function connectWS() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const url   = `${proto}://${location.host}/ws`;

  DM.ws = new WebSocket(url);

  DM.ws.onopen = () => {
    setWsStatus('connected');
  };

  DM.ws.onmessage = e => {
    try {
      const msg = JSON.parse(e.data);
      handleWsEvent(msg);
    } catch {}
  };

  DM.ws.onclose = () => {
    setWsStatus('disconnected');
    setTimeout(connectWS, DM.wsReconnectDelay);
    DM.wsReconnectDelay = Math.min(DM.wsReconnectDelay * 1.5, 30000);
  };

  DM.ws.onerror = () => {
    DM.ws.close();
  };
}

function setWsStatus(status) {
  const el   = document.getElementById('ws-indicator');
  const text = el.querySelector('.ws-text');
  el.className = 'ws-indicator ' + status;
  text.textContent = status === 'connected' ? 'LIVE' : 'OFFLINE';
  if (status === 'connected') DM.wsReconnectDelay = 2000;
}

function handleWsEvent(msg) {
  const { type, data } = msg;

  // Push to live feed (dashboard)
  if (window.pushFeedEvent) pushFeedEvent(type, data);

  // Update stats cards
  if (['new_connection', 'session_closed', 'payload_captured'].includes(type)) {
    if (DM.currentPage === 'dashboard' && window.refreshStats) refreshStats();
  }

  // Payloads page refresh
  if (type === 'payload_captured' && DM.currentPage === 'payloads' && window.initPayloads) {
    initPayloads();
  }

  // DB reset
  if (type === 'db_reset') {
    if (window.refreshStats) refreshStats();
    if (DM.currentPage === 'logs'     && window.initLogs)     initLogs();
    if (DM.currentPage === 'payloads' && window.initPayloads) initPayloads();
    showToast('Database has been reset.', 'warning');
  }

  // Server status updates
  updateServerStatus(data);
}

// ── Server Status ─────────────────────────────────────────────────────── //
function updateServerStatus(data) {
  // We infer status from events; a real ping would be nicer but this works well
  if (data && data.protocol) {
    const protocol = data.protocol;
    DM.serverStatus[protocol] = true;
    _renderServerBadge(protocol, true);
  }
}

function _renderServerBadge(protocol, online) {
  const itemEl  = document.getElementById(`status-${protocol}`);
  const badgeEl = document.getElementById(`badge-${protocol}`);
  if (!itemEl || !badgeEl) return;
  itemEl.className  = `status-item ${online ? 'online' : 'offline'}`;
  badgeEl.textContent = online ? 'ONLINE' : 'OFFLINE';
}

// Poll server status via stats API
async function pollServerStatus() {
  try {
    const stats = await api('/api/stats');
    // Mark servers online if we have connections
    if (stats.total_connections > 0) {
      _renderServerBadge('telnet', true);
      _renderServerBadge('ssh', true);
    }
  } catch {}
  setTimeout(pollServerStatus, 15000);
}

// ── Toast Notifications ───────────────────────────────────────────────── //
window.showToast = function(message, type = 'info', duration = 4000) {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  toast.className = `toast toast--${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(20px)';
    toast.style.transition = 'all 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, duration);
};

// ── API helper ────────────────────────────────────────────────────────── //
window.api = async function(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
};

// ── Utility: format timestamp ─────────────────────────────────────────── //
window.fmtTime = function(ts) {
  if (!ts) return '—';
  const d = new Date(ts.endsWith('Z') ? ts : ts + 'Z');
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
};

window.fmtDate = function(ts) {
  if (!ts) return '—';
  const d = new Date(ts.endsWith('Z') ? ts : ts + 'Z');
  return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
};

window.fmtDuration = function(start, end) {
  if (!start) return '—';
  const s = new Date(start.endsWith('Z') ? start : start + 'Z');
  const e = end ? new Date(end.endsWith('Z') ? end : end + 'Z') : new Date();
  const sec = Math.round((e - s) / 1000);
  if (sec < 60)  return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec/60)}m ${sec%60}s`;
  return `${Math.floor(sec/3600)}h ${Math.floor((sec%3600)/60)}m`;
};

window.fmtBytes = function(n) {
  if (!n) return '0 B';
  const units = ['B','KB','MB','GB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i > 0 ? 1 : 0)} ${units[i]}`;
};

// ── Boot ──────────────────────────────────────────────────────────────── //
document.addEventListener('DOMContentLoaded', () => {
  connectWS();
  navigate('dashboard');
  pollServerStatus();

  // Update timestamp on dashboard
  setInterval(() => {
    const el = document.getElementById('dashboard-timestamp');
    if (el) el.textContent = new Date().toLocaleString();
  }, 1000);
});
