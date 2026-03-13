/**
 * DarkMirror — Payload Gallery page.
 * Card-based view of every captured malware sample with VirusTotal links.
 */

const PAYLOAD_PAGE_SIZE = 20;
let payloadOffset = 0;
let payloadTotal  = 0;

// ── Init ──────────────────────────────────────────────────────────────── //
window.initPayloads = async function() {
  payloadOffset = 0;
  await fetchPayloads();
};

async function fetchPayloads() {
  try {
    const params = new URLSearchParams({ limit: PAYLOAD_PAGE_SIZE, offset: payloadOffset });
    const result = await api(`/api/payloads?${params}`);
    payloadTotal = result.total;

    const label = document.getElementById('payload-count-label');
    if (label) label.textContent = `${payloadTotal} file${payloadTotal !== 1 ? 's' : ''} captured`;

    renderPayloadGrid(result.payloads);
  } catch (e) {
    console.warn('Payloads fetch failed', e);
  }
}

// ── Grid render ───────────────────────────────────────────────────────── //
function renderPayloadGrid(payloads) {
  const grid = document.getElementById('payload-grid');
  if (!grid) return;

  if (!payloads.length) {
    grid.innerHTML = `
      <div class="payload-empty">
        No payloads captured yet.<br/>
        Deploy the honeypot and wait for the bots to arrive.
      </div>
    `;
    return;
  }

  grid.innerHTML = payloads.map(p => buildPayloadCard(p)).join('');

  // Pagination controls
  if (payloadTotal > PAYLOAD_PAGE_SIZE) {
    const pag = document.createElement('div');
    pag.className = 'pagination';
    pag.style.gridColumn = '1 / -1';
    pag.innerHTML = buildPayloadPagination();
    grid.appendChild(pag);
  }
}

function buildPayloadCard(p) {
  const ext  = getFileExt(p.filename);
  const icon = getFileIcon(ext);
  const size = fmtBytes(p.file_size || 0);
  const date = fmtDate(p.timestamp);
  const vtUrl = `https://www.virustotal.com/gui/file/${p.sha256}`;

  return `
    <div class="payload-card">
      <div class="payload-header">
        <div class="payload-icon">${icon}</div>
        <div class="payload-name">${escHtml(p.filename)}</div>
      </div>

      <div class="payload-meta">
        <div class="payload-meta-row">
          <span class="payload-meta-key">Source IP</span>
          <span class="payload-meta-val ip-text">${escHtml(p.ip_address || '—')}</span>
        </div>
        <div class="payload-meta-row">
          <span class="payload-meta-key">Protocol</span>
          <span class="payload-meta-val">
            <span class="proto-badge proto-badge--${(p.protocol||'').toLowerCase()}">${(p.protocol||'').toUpperCase()}</span>
          </span>
        </div>
        <div class="payload-meta-row">
          <span class="payload-meta-key">Size</span>
          <span class="payload-meta-val">${size}</span>
        </div>
        <div class="payload-meta-row">
          <span class="payload-meta-key">Captured</span>
          <span class="payload-meta-val">${date}</span>
        </div>
        <div class="payload-meta-row">
          <span class="payload-meta-key">URL</span>
          <span class="payload-meta-val" style="max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(p.url)}">
            ${escHtml(truncate(p.url, 40))}
          </span>
        </div>
      </div>

      <div class="payload-hash">
        <div class="payload-hash-label">SHA-256</div>
        ${escHtml(p.sha256)}
      </div>

      <div class="payload-actions">
        <a href="${vtUrl}" target="_blank" rel="noopener" class="btn btn--vt">
          🔍 VirusTotal
        </a>
        <button class="btn btn--ghost btn--sm" style="font-size:11px"
          onclick="copyHash('${escHtml(p.sha256)}')">
          Copy Hash
        </button>
      </div>
    </div>
  `;
}

// ── Pagination ────────────────────────────────────────────────────────── //
function buildPayloadPagination() {
  const totalPages  = Math.ceil(payloadTotal / PAYLOAD_PAGE_SIZE);
  const currentPage = Math.floor(payloadOffset / PAYLOAD_PAGE_SIZE);
  let html = '';

  html += `<button class="page-btn" ${currentPage === 0 ? 'disabled' : ''}
    onclick="payloadOffset=Math.max(0,payloadOffset-${PAYLOAD_PAGE_SIZE});fetchPayloads()">← Prev</button>`;

  for (let p = 0; p < totalPages; p++) {
    html += `<button class="page-btn ${p === currentPage ? 'active' : ''}"
      onclick="payloadOffset=${p*PAYLOAD_PAGE_SIZE};fetchPayloads()">${p+1}</button>`;
  }

  html += `<button class="page-btn" ${currentPage >= totalPages - 1 ? 'disabled' : ''}
    onclick="payloadOffset+=${PAYLOAD_PAGE_SIZE};fetchPayloads()">Next →</button>`;

  return html;
}

// ── Helpers ───────────────────────────────────────────────────────────── //
window.copyHash = function(hash) {
  navigator.clipboard?.writeText(hash).then(() => {
    showToast('SHA-256 copied to clipboard', 'success', 2000);
  }).catch(() => {
    showToast('Could not access clipboard', 'warning', 2000);
  });
};

function getFileExt(filename) {
  return (filename || '').split('.').pop().toLowerCase();
}

function getFileIcon(ext) {
  const icons = {
    sh:  '📜', bash: '📜', py: '🐍', pl: '📜', rb: '📜',
    exe: '⚙️', elf: '⚙️', bin: '⚙️', out: '⚙️',
    zip: '📦', gz: '📦', tar: '📦', tgz: '📦', rar: '📦',
    txt: '📄', log: '📄',
  };
  return icons[ext] || '🦠';
}

function truncate(str, n) {
  if (!str) return '';
  return str.length > n ? str.slice(0, n) + '…' : str;
}

function escHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// Auto-refresh when payload event arrives
const _origWS = window.handleWsEvent;
