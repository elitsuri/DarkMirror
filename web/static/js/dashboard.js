/**
 * DarkMirror — Dashboard page logic.
 * Stats cards, activity chart, top-IPs chart, live event feed.
 */

let activityChart = null;
let topIpsChart   = null;
const FEED_MAX    = 50;  // max feed rows before we start dropping old ones

// ── Init ──────────────────────────────────────────────────────────────── //
window.initDashboard = async function() {
  await refreshStats();
  await buildActivityChart();
  await buildTopIpsChart();
  await loadRecentEvents();
};

// ── Stats cards ───────────────────────────────────────────────────────── //
window.refreshStats = async function() {
  try {
    const stats = await api('/api/stats');
    animateCounter('stat-connections', stats.total_connections ?? 0);
    animateCounter('stat-ips',         stats.unique_ips        ?? 0);
    animateCounter('stat-payloads',    stats.total_payloads    ?? 0);
    animateCounter('stat-auths',       stats.successful_auths  ?? 0);
    document.getElementById('stat-active-count').textContent = stats.active_sessions ?? 0;
  } catch (e) {
    console.warn('Stats fetch failed', e);
  }
};

function animateCounter(id, target) {
  const el = document.getElementById(id);
  if (!el) return;
  const current = parseInt(el.textContent.replace(/,/g, ''), 10) || 0;
  const diff     = target - current;
  if (diff === 0) return;
  const steps    = 20;
  const stepVal  = diff / steps;
  let count      = 0;
  const t = setInterval(() => {
    count++;
    el.textContent = Math.round(current + stepVal * count).toLocaleString();
    if (count >= steps) { el.textContent = target.toLocaleString(); clearInterval(t); }
  }, 16);
}

// ── Activity Chart ────────────────────────────────────────────────────── //
async function buildActivityChart() {
  try {
    const data = await api('/api/activity?minutes=60');
    const labels = data.map(d => d.time_bucket);
    const values = data.map(d => d.count);

    const ctx = document.getElementById('chart-activity');
    if (!ctx) return;

    if (activityChart) activityChart.destroy();

    activityChart = new Chart(ctx, {
      type: 'line',
      data: {
        labels,
        datasets: [{
          label: 'Connections',
          data: values,
          borderColor: 'rgba(0,255,136,0.8)',
          backgroundColor: 'rgba(0,255,136,0.06)',
          borderWidth: 2,
          fill: true,
          tension: 0.4,
          pointRadius: 2,
          pointHoverRadius: 5,
          pointBackgroundColor: '#00ff88',
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0f1724',
            borderColor: 'rgba(0,255,136,0.3)',
            borderWidth: 1,
            titleColor: '#94a3b8',
            bodyColor: '#00ff88',
            titleFont: { family: 'JetBrains Mono', size: 11 },
            bodyFont:  { family: 'JetBrains Mono', size: 13 },
          },
        },
        scales: {
          x: {
            grid:  { color: 'rgba(255,255,255,0.03)', drawBorder: false },
            ticks: { color: '#475569', font: { family: 'JetBrains Mono', size: 10 }, maxTicksLimit: 10 },
          },
          y: {
            beginAtZero: true,
            grid:  { color: 'rgba(255,255,255,0.04)', drawBorder: false },
            ticks: { color: '#475569', font: { family: 'JetBrains Mono', size: 10 }, stepSize: 1 },
          },
        },
      },
    });
  } catch (e) {
    console.warn('Activity chart error', e);
  }
}

// Update activity chart with a new data point pushed via WebSocket
function pushActivityPoint() {
  if (!activityChart) return;
  const now = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const labels = activityChart.data.labels;
  const values = activityChart.data.datasets[0].data;

  if (labels[labels.length - 1] === now) {
    values[values.length - 1]++;
  } else {
    labels.push(now);
    values.push(1);
    if (labels.length > 60) { labels.shift(); values.shift(); }
  }
  activityChart.update('none');
}

// ── Top IPs Chart ─────────────────────────────────────────────────────── //
async function buildTopIpsChart() {
  try {
    const data = await api('/api/top-ips?limit=8');
    if (!data.length) return;

    const labels = data.map(d => d.ip_address);
    const values = data.map(d => d.count);

    const ctx = document.getElementById('chart-top-ips');
    if (!ctx) return;

    if (topIpsChart) topIpsChart.destroy();

    topIpsChart = new Chart(ctx, {
      type: 'bar',
      data: {
        labels,
        datasets: [{
          label: 'Connections',
          data: values,
          backgroundColor: [
            'rgba(56,189,248,0.6)',
            'rgba(167,139,250,0.6)',
            'rgba(249,115,22,0.6)',
            'rgba(244,63,94,0.6)',
            'rgba(0,255,136,0.6)',
            'rgba(251,191,36,0.6)',
            'rgba(56,189,248,0.4)',
            'rgba(167,139,250,0.4)',
          ],
          borderColor: [
            'rgba(56,189,248,0.9)',
            'rgba(167,139,250,0.9)',
            'rgba(249,115,22,0.9)',
            'rgba(244,63,94,0.9)',
            'rgba(0,255,136,0.9)',
            'rgba(251,191,36,0.9)',
            'rgba(56,189,248,0.7)',
            'rgba(167,139,250,0.7)',
          ],
          borderWidth: 1,
          borderRadius: 4,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: 'y',
        plugins: {
          legend: { display: false },
          tooltip: {
            backgroundColor: '#0f1724',
            borderColor: 'rgba(56,189,248,0.3)',
            borderWidth: 1,
            titleColor: '#94a3b8',
            bodyColor: '#38bdf8',
            titleFont: { family: 'JetBrains Mono', size: 10 },
            bodyFont:  { family: 'JetBrains Mono', size: 12 },
          },
        },
        scales: {
          x: {
            grid:  { color: 'rgba(255,255,255,0.04)', drawBorder: false },
            ticks: { color: '#475569', font: { family: 'JetBrains Mono', size: 10 } },
          },
          y: {
            grid:  { display: false },
            ticks: { color: '#94a3b8', font: { family: 'JetBrains Mono', size: 10 } },
          },
        },
      },
    });
  } catch (e) {
    console.warn('Top IPs chart error', e);
  }
}

// ── Live Event Feed ───────────────────────────────────────────────────── //
async function loadRecentEvents() {
  try {
    const events = await api('/api/events?limit=15');
    const tbody = document.getElementById('feed-body');
    if (!tbody || !events.length) return;
    tbody.innerHTML = '';
    events.reverse().forEach(e => appendFeedRow({
      time:     e.start_time,
      ip:       e.ip_address,
      protocol: e.protocol,
      type:     e.authenticated ? 'auth' : 'connect',
      detail:   e.username ? `user: ${e.username}` : '',
    }));
  } catch {}
}

window.pushFeedEvent = function(eventType, data) {
  if (!data) return;

  const typeMap = {
    new_connection:   { tag: 'connect',  label: 'NEW CONNECTION',  detail: '' },
    auth_attempt:     { tag: data.success ? 'auth' : 'authfail', label: data.success ? 'AUTH SUCCESS' : 'AUTH FAILED', detail: `${data.username}` },
    command_executed: { tag: 'cmd',     label: 'COMMAND',         detail: data.command },
    payload_captured: { tag: 'payload', label: 'PAYLOAD CAPTURED', detail: data.filename },
    session_closed:   { tag: 'close',   label: 'SESSION CLOSED',  detail: `#${data.session_id}` },
  };

  const info = typeMap[eventType];
  if (!info) return;

  appendFeedRow({
    time:     new Date().toISOString(),
    ip:       data.ip || '—',
    protocol: data.protocol || '—',
    type:     info.tag,
    label:    info.label,
    detail:   info.detail,
  });

  if (eventType === 'new_connection') {
    pushActivityPoint();
    refreshStats();
    buildTopIpsChart();
  }

  if (eventType === 'payload_captured') {
    showToast(`Payload captured: ${data.filename || ''}  (${data.ip})`, 'warning');
    refreshStats();
  }

  if (eventType === 'auth_attempt' && data.success) {
    showToast(`Login success: ${data.username}@${data.ip} [${data.protocol}]`, 'success');
  }
};

function appendFeedRow({ time, ip, protocol, type, label, detail }) {
  const tbody = document.getElementById('feed-body');
  if (!tbody) return;

  // Remove placeholder row
  const empty = tbody.querySelector('.feed-empty');
  if (empty) empty.remove();

  const tr = document.createElement('tr');
  tr.innerHTML = `
    <td>${fmtTime(time)}</td>
    <td><span class="ip-text">${escHtml(ip)}</span></td>
    <td>${protocol ? `<span class="proto-badge proto-badge--${protocol.toLowerCase()}">${protocol.toUpperCase()}</span>` : '—'}</td>
    <td><span class="event-tag event-tag--${type}">${label || type.toUpperCase()}</span></td>
    <td style="font-family:var(--font-mono);font-size:11px;color:var(--text-muted);max-width:200px;overflow:hidden;text-overflow:ellipsis">${escHtml(String(detail || ''))}</td>
  `;

  tbody.insertBefore(tr, tbody.firstChild);

  // Highlight new row
  tr.style.background = 'rgba(0,255,136,0.06)';
  setTimeout(() => tr.style.background = '', 1500);

  // Trim old rows
  while (tbody.rows.length > FEED_MAX) tbody.deleteRow(tbody.rows.length - 1);
}

function escHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// Refresh charts every 60s even without WS events
setInterval(() => {
  if (DM.currentPage === 'dashboard') {
    buildActivityChart();
    buildTopIpsChart();
  }
}, 60000);
