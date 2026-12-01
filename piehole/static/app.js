/* SPDX-License-Identifier: GPL-3.0-or-later | Copyright (C) 2026 Ramy Reda */
/* Smart PieHOLE admin console (vanilla JS + Chart.js) */
'use strict';
const S = { charts: [], timers: [], groups: [], clients: [], devices: [], range: 24, status: {} };
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const n = x => (x ?? 0).toLocaleString();
const pct = (a, b) => b ? (100 * a / b).toFixed(1) + '%' : '0%';
const css = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

function ago(ts) {
  if (!ts) return 'never';
  const s = Date.now() / 1000 - ts;
  if (s < 60) return Math.max(0, Math.round(s)) + 's ago';
  if (s < 3600) return Math.round(s / 60) + 'm ago';
  if (s < 86400) return Math.round(s / 3600) + 'h ago';
  return Math.round(s / 86400) + 'd ago';
}
const tstr = ts => new Date(ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const dur = s => s >= 86400 ? `${Math.floor(s / 86400)}d ${Math.floor(s % 86400 / 3600)}h` : s >= 3600 ? `${Math.floor(s / 3600)}h ${Math.floor(s % 3600 / 60)}m` : s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s` : `${s}s`;
const bytes = b => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (b >= 1024 && i < 4) { b /= 1024; i++; } return b.toFixed(i ? 1 : 0) + ' ' + u[i]; };

/* ---------------- API ---------------- */
async function api(path, opt = {}) {
  const r = await fetch(path, {
    method: opt.method || 'GET', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'SmartPieHOLE' },
    body: opt.body !== undefined ? JSON.stringify(opt.body) : undefined,
  });
  if (r.status === 401 && !path.startsWith('/api/auth')) { showLogin(); throw new Error('login required'); }
  const data = r.headers.get('content-type')?.includes('json') ? await r.json() : await r.text();
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}
const get = p => api(p), post = (p, b = {}) => api(p, { method: 'POST', body: b });
const patch = (p, b) => api(p, { method: 'PATCH', body: b }), del = p => api(p, { method: 'DELETE' });
async function act(fn, okMsg) {
  try { const r = await fn(); if (okMsg) toast(okMsg); return r; } catch (e) { toast(e.message, true); throw e; }
}

/* ---------------- UI helpers ---------------- */
function toast(msg, err) {
  const t = document.createElement('div'); t.className = 'toast' + (err ? ' err' : ''); t.textContent = msg;
  $('#toasts').append(t); setTimeout(() => t.remove(), err ? 6000 : 3000);
}
function modal(title, html, submitLabel, onSubmit) {
  $('#modalTitle').textContent = title;
  $('#modalBody').innerHTML = `<form class="stack" id="mform">${html}${submitLabel ? `<div class="row" style="justify-content:flex-end"><button type="button" class="btn" data-close>Cancel</button><button class="btn primary">${submitLabel}</button></div>` : ''}</form>`;
  $('#modal').classList.remove('hidden');
  const f = $('#mform');
  f.onsubmit = async e => {
    e.preventDefault();
    try { await onSubmit(formData(f), f); closeModal(); } catch (err) { toast(err.message, true); }
  };
  setTimeout(() => f.querySelector('input:not([type=hidden]),select,textarea')?.focus(), 30);
  return f;
}
function closeModal() { $('#modal').classList.add('hidden'); }
function confirmBox(text, cb, label = 'Confirm') { modal('Please confirm', `<p>${text}</p>`, label, cb); }
function formData(f) {
  const o = {};
  for (const el of f.elements) {
    if (!el.name) continue;
    if (el.name.endsWith('[]')) { const k = el.name.slice(0, -2); o[k] = o[k] || []; if (el.checked) o[k].push(el.value); }
    else if (el.type === 'checkbox') o[el.name] = el.checked;
    else if (el.type === 'radio') { if (el.checked) o[el.name] = el.value; }
    else o[el.name] = el.value;
  }
  return o;
}
const sw = (checked, attrs = '') => `<label class="switch"><input type="checkbox" ${checked ? 'checked' : ''} ${attrs}><span></span></label>`;
function groupChecks(selected = [], name = 'groups[]') {
  return `<div class="row">${S.groups.map(g => `<label class="tag" style="cursor:pointer"><input type="checkbox" name="${name}" value="${g.id}" ${selected.includes(g.id) ? 'checked' : ''}> ${esc(g.name)}</label>`).join('')}</div>`;
}
const gname = id => (S.groups.find(g => g.id === id) || {}).name || '#' + id;
const groupTags = ids => ids?.length ? ids.map(i => `<span class="tag blu">${esc(gname(i))}</span>`).join(' ') : '<span class="tag">everyone</span>';
function clientOptions(sel = '', withAll = true) {
  return (withAll ? '<option value="">All devices</option>' : '') +
    S.devices.map(d => `<option value="${esc(d.ip)}" ${d.ip === sel ? 'selected' : ''}>${esc(devName(d))} (${esc(d.ip)})</option>`).join('');
}
const devName = d => d.client?.name || d.hostname || d.ip;
function statusCat(s) {
  if (['blocked-learned', 'blocked-cname', 'blocked-strict'].includes(s)) return 'smart';
  if (['blocked-rule', 'blocked-service', 'blocked-schedule', 'blocked-app', 'blocked-curfew', 'blocked-mac', 'blocked-bypass'].includes(s)) return 'policy';
  if (s?.startsWith('blocked')) return 'blocked';
  if (s === 'suspect') return 'suspect';
  if (['allowed', 'allowed-rule', 'allowed-app', 'localdns'].includes(s)) return 'allowed';
  return 'other';
}
const LABELS = {
  'blocked-gravity': 'Blocked (adlist)', 'blocked-learned': 'Blocked (AI)', 'blocked-cname': 'Blocked (CNAME cloak)',
  'blocked-strict': 'Blocked (AI strict)', 'blocked-rule': 'Blocked (rule)', 'blocked-service': 'Blocked (service)',
  'blocked-schedule': 'Blocked (schedule)', 'blocked-app': 'Blocked (app firewall)', 'blocked-curfew': 'Blocked (curfew)',
  'blocked-mac': 'Blocked (MAC firewall)', 'blocked-bypass': 'Blocked (DNS bypass)', 'allowed-app': 'Allowed (app firewall)', allowed: 'Allowed', 'allowed-rule': 'Allowed (rule)', suspect: 'Suspect',
  paused: 'Allowed (paused)', 'client-paused': 'Allowed (device paused)', local: 'Local', localdns: 'Local DNS', 'no-group': 'Allowed (no group)'
};
const statusTag = s => `<span class="tag ${{ smart: 'pur', policy: 'amb', blocked: 'red', suspect: 'amb', allowed: 'grn', other: '' }[statusCat(s)]}">${esc(LABELS[s] || s)}</span>`;
function scoreBadge(s) {
  const c = s >= (S.ai?.auto || 85) ? 'var(--red)' : s >= (S.ai?.suspect || 60) ? 'var(--amb)' : 'var(--acc)';
  return `<span class="score" style="background:color-mix(in srgb,${c} 18%,transparent);color:${c}">${Math.round(s)}</span>`;
}
function card(title, body, extra = '', cls = '') { return `<div class="card ${cls}"><h3>${title}<span class="spacer"></span>${extra}</h3>${body}</div>`; }
function table(cols, rows, empty = 'Nothing here yet') {
  if (!rows.length) return `<div class="empty">${empty}</div>`;
  return `<table><thead><tr>${cols.map(c => `<th class="${c.cls || ''}">${c.t}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${cols.map(c => `<td class="${c.cls || ''}">${c.f(r)}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
}
function rangeSeg(cur, opts = [[1, '1h'], [24, '24h'], [168, '7d'], [720, '30d']]) {
  return `<div class="seg">${opts.map(([h, l]) => `<a data-range="${h}" class="${h === cur ? 'active' : ''}">${l}</a>`).join('')}</div>`;
}
function bindRange(el, cb) { $$('[data-range]', el).forEach(a => a.onclick = () => { S.range = +a.dataset.range; cb(); }); }

/* ---------------- charts ---------------- */
function chart(canvas, cfg) {
  const grid = css('--line'), txt = css('--mut');
  Chart.defaults.color = txt; Chart.defaults.borderColor = grid; Chart.defaults.font.family = 'Inter,system-ui,sans-serif';
  cfg.options = Object.assign({ responsive: true, maintainAspectRatio: false, animation: { duration: 300 },
    plugins: { legend: { labels: { boxWidth: 10, boxHeight: 10, usePointStyle: true } }, tooltip: { mode: 'index', intersect: false } } }, cfg.options || {});
  const c = new Chart(canvas, cfg); S.charts.push(c); return c;
}
const PALETTE = ['#4f9cf7', '#22c55e', '#f05d5d', '#a78bfa', '#e3a32b', '#22d3ee', '#f472b6', '#94a3b8', '#84cc16', '#fb923c'];
function timeLabels(rows, bucket) {
  return rows.map(r => { const d = new Date(r.t * 1000); return bucket >= 3600 ? d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit' }) : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); });
}
const STATUS_COLORS = { 'blocked-gravity': '#f05d5d', 'blocked-learned': '#a78bfa', 'blocked-cname': '#22d3ee', 'blocked-strict': '#c4b5fd',
  'blocked-rule': '#e3a32b', 'blocked-service': '#fb923c', 'blocked-schedule': '#f472b6',
  'blocked-app': '#eab308', 'blocked-curfew': '#f97316', 'blocked-mac': '#b91c1c', 'blocked-bypass': '#64748b' };
function doughnut(canvas, rows, labelFn = r => r.k || '(none)') {
  const colors = rows.map((r, i) => STATUS_COLORS[r.k] || PALETTE[i % PALETTE.length]);
  return chart(canvas, { type: 'doughnut', data: { labels: rows.map(labelFn), datasets: [{ data: rows.map(r => r.c), backgroundColor: colors, borderWidth: 0 }] },
    options: { cutout: '62%', plugins: { legend: { position: 'right' }, tooltip: { mode: 'nearest' } } } });
}

/* ---------------- navigation ---------------- */
const NAV = [
  ['§', 'Overview'], ['dashboard', 'Dashboard', '◉'], ['queries', 'Query log', '≣'], ['network', 'Network devices', '⌂'],
  ['§', 'Smart AI'], ['ai', 'Learned & suspects', '✦', 'suspects'],
  ['§', 'Protection'], ['firewall', 'Firewall', '⛨'], ['domains', 'Domains allow / deny', '⊘'], ['parental', 'Services & schedules', '⏱'], ['adlists', 'Adlists & gravity', '☰'],
  ['§', 'Management'], ['groups', 'Groups', '▦'], ['clients', 'Clients', '◫'], ['localdns', 'Local DNS records', '⇄'],
  ['§', 'Tools'], ['search', 'Search & simulate', '⌕'], ['audit', 'Audit log', '✎'], ['teleporter', 'Backup & restore', '⇅'],
  ['§', 'System'], ['settings', 'Settings', '⚙'], ['system', 'System & health', '▣'],
];
const TITLES = Object.fromEntries(NAV.filter(x => x[0] !== '§').map(x => [x[0], x[1]]));
function renderNav() {
  $('#nav').innerHTML = NAV.map(([id, label, icon, badge]) => id === '§' ? `<div class="sec">${label}</div>` :
    `<a href="#/${id}" data-page="${id}"><i>${icon}</i>${label}${badge ? `<span class="badge hidden" id="badge-${badge}"></span>` : ''}</a>`).join('');
}
async function route() {
  S.charts.forEach(c => c.destroy()); S.charts = []; S.timers.forEach(clearInterval); S.timers = [];
  const [page, ...args] = (location.hash.slice(2) || 'dashboard').split('/');
  const fn = PAGES[page] || PAGES.dashboard;
  $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.page === page || (page === 'device' && a.dataset.page === 'network')));
  $('#pageTitle').textContent = page === 'device' ? 'Device details' : (TITLES[page] || 'Dashboard');
  $('#sidebar').classList.remove('open');
  const v = $('#view'); v.innerHTML = '<div class="empty">Loading…</div>';
  try { await refreshShared(); await fn(v, ...args.map(decodeURIComponent)); } catch (e) { if (e.message !== 'login required') v.innerHTML = `<div class="card"><p class="st-blocked">Error: ${esc(e.message)}</p></div>`; }
}
function every(ms, fn) { S.timers.push(setInterval(fn, ms)); }
async function refreshShared() {
  [S.groups, S.devices] = await Promise.all([get('/api/groups'), get('/api/devices')]);
}

/* ---------------- top bar & status ---------------- */
async function pollStatus() {
  try {
    const s = await get('/api/status'); S.status = s;
    const off = s.paused;
    $('#statusDot').classList.toggle('off', off);
    $('#statusText').textContent = off ? (s.paused_left_s === -1 ? 'Blocking disabled' : `Disabled · ${dur(s.paused_left_s)}`) : (s.busy ? s.busy + '…' : 'Protecting network');
    $('#blockBtn').textContent = off ? `Blocking: OFF ${s.paused_left_s > 0 ? '(' + dur(s.paused_left_s) + ')' : ''} ▾` : 'Blocking: ON ▾';
    $('#blockBtn').className = 'btn ' + (off ? 'danger' : 'ok');
    $('#learnBtn').textContent = 'AI learning: ' + (s.learning ? 'ON' : 'OFF');
    $('#learnBtn').className = 'btn ' + (s.learning ? 'ok' : 'danger');
    $('#tempChip').textContent = s.cpu_temp_c != null ? `CPU ${s.cpu_temp_c}°C` : '';
    $('#ver').textContent = 'v' + s.version + ' · Raspberry Pi 5';
    const b = $('#badge-suspects'); if (b) { b.textContent = s.suspects; b.classList.toggle('hidden', !s.suspects); }
  } catch (e) { /* ignore */ }
}
async function pollMessages() {
  try {
    const m = await get('/api/messages');
    $('#messages').innerHTML = m.map(x => `<div class="alert ${x.level}">${esc(x.text)}</div>`).join('');
  } catch (e) { /* ignore */ }
}

/* =================================================================== PAGES */
const PAGES = {};

/* ---------------- Dashboard ---------------- */
PAGES.dashboard = async v => {
  const h = S.range;
  const [sum, hist, ch, bd, top, lt, learned] = await Promise.all([
    get(`/api/stats/summary?hours=${h}`), get(`/api/stats/history?hours=${h}`), get(`/api/stats/clients_history?hours=${h}`),
    get(`/api/stats/breakdown?hours=${h}`), get(`/api/stats/top?hours=${h}&limit=10`), get('/api/stats/learning?days=30'),
    get('/api/ai/learned')]);
  const rl = { 1: 'last hour', 24: 'last 24 h', 168: 'last 7 days', 720: 'last 30 days' }[h];
  v.innerHTML = `
  <div class="row"><span class="mut">Showing ${rl}</span><span class="spacer" style="flex:1"></span>${rangeSeg(h)}</div>
  <div class="kpis">
    <div class="kpi k1"><i>◉</i><span>Total queries</span><b>${n(sum.queries)}</b><small>${n(sum.unique_domains)} unique domains</small></div>
    <div class="kpi k2"><i>⊘</i><span>Queries blocked</span><b>${n(sum.blocked)}</b><small>${n(sum.blocked_smart)} by AI · ${n(sum.blocked_policy)} by rules</small></div>
    <div class="kpi k3"><i>%</i><span>Percent blocked</span><b>${sum.percent_blocked}%</b><small>cache hit rate ${sum.cache_rate}%</small></div>
    <div class="kpi k5"><i>✦</i><span>AI-learned domains</span><b>${n(sum.learned_total)}</b><small>+${n(sum.learned_period)} this period · ${n(sum.suspects)} to review</small></div>
    <div class="kpi k6"><i>☰</i><span>Domains on adlists</span><b>${n(sum.gravity)}</b><small>${sum.adlists} adlists enabled</small></div>
    <div class="kpi k4"><i>⌂</i><span>Active clients</span><b>${n(sum.active_clients)}</b><small>${n(sum.total_clients)} devices seen in total</small></div>
    <div class="kpi k7"><i>⏱</i><span>Active controls</span><b>${n(sum.rules + sum.controls)}</b><small>${n(sum.rules)} domain rules · ${n(sum.controls)} services/schedules</small></div>
    <div class="kpi k8"><i>▣</i><span>Service uptime</span><b>${dur(sum.uptime_s)}</b><small>model ${sum.model_trained ? 'trained' : 'not trained'}</small></div>
  </div>
  <div class="grid g32">
    ${card('Queries over time', '<div class="chart lg"><canvas id="cHist"></canvas></div>')}
    ${card('Live AI feed', `<div class="scroll" style="max-height:300px">${table([
      { t: 'Domain', f: r => `<span class="dom">${esc(r.domain)}</span><br><span class="mut small">${esc(r.reason)}</span>` },
      { t: 'Score', cls: 'num', f: r => scoreBadge(r.score) }, { t: '', cls: 'nowrap mut small', f: r => ago(r.added_at) }],
      learned.slice(0, 12), 'The AI has not learned any domains yet')}</div>`, '<a href="#/ai" class="small">review →</a>')}
  </div>
  <div class="grid g2">
    ${card('Client activity', '<div class="chart"><canvas id="cClients"></canvas></div>')}
    ${card('AI learning (30 days)', '<div class="chart"><canvas id="cLearn"></canvas></div>')}
  </div>
  <div class="grid g3">
    ${card('Why queries were blocked', '<div class="chart sm"><canvas id="cReasons"></canvas></div>')}
    ${card('Query types', '<div class="chart sm"><canvas id="cTypes"></canvas></div>')}
    ${card('Upstream servers', '<div class="chart sm"><canvas id="cUp"></canvas></div>')}
  </div>
  <div class="grid g2">
    ${card('Top permitted domains', topTable(top.permitted, false))}
    ${card('Top blocked domains', topTable(top.blocked, true))}
  </div>
  <div class="grid g2">
    ${card('Top clients (total)', clientTop(top.clients, false))}
    ${card('Top clients (blocked only)', clientTop(top.clients_blocked, true))}
  </div>`;
  bindRange(v, () => route());
  bindTopActions(v);
  const lbl = timeLabels(hist.rows, hist.bucket);
  chart($('#cHist'), { type: 'bar', data: { labels: lbl, datasets: [
    { label: 'Allowed', data: hist.rows.map(r => r.allowed), backgroundColor: '#22c55e99', stack: 's' },
    { label: 'Blocked by adlist', data: hist.rows.map(r => r.gravity), backgroundColor: '#f05d5d', stack: 's' },
    { label: 'Blocked by AI', data: hist.rows.map(r => r.smart), backgroundColor: '#a78bfa', stack: 's' },
    { label: 'Blocked by rules / parental / firewall', data: hist.rows.map(r => r.policy), backgroundColor: '#e3a32b', stack: 's' }] },
    options: { scales: { x: { stacked: true, grid: { display: false }, ticks: { maxTicksLimit: 12 } }, y: { stacked: true, beginAtZero: true } } } });
  const allT = [...new Set(Object.values(ch.series).flat().map(p => p[0]))].sort();
  chart($('#cClients'), { type: 'line', data: { labels: timeLabels(allT.map(t => ({ t })), ch.bucket), datasets: Object.entries(ch.series).map(([ip, pts], i) => {
    const m = Object.fromEntries(pts); return { label: ch.labels[ip] || ip, data: allT.map(t => m[t] || 0), borderColor: PALETTE[i], backgroundColor: PALETTE[i] + '33', fill: true, tension: .35, pointRadius: 0, borderWidth: 1.5 };
  }) }, options: { scales: { x: { stacked: true, grid: { display: false }, ticks: { maxTicksLimit: 10 } }, y: { stacked: true, beginAtZero: true } } } });
  const days = []; for (let i = 29; i >= 0; i--) { const d = new Date(Date.now() - i * 864e5); days.push(d.toLocaleDateString('sv-SE')); }
  const ld = (src) => days.map(d => lt.learned.filter(x => x.d === d && x.source === src).reduce((a, x) => a + x.c, 0));
  chart($('#cLearn'), { type: 'bar', data: { labels: days.map(d => d.slice(5)), datasets: [
    { label: 'Learned by name/AI', data: ld('learned'), backgroundColor: '#a78bfa', stack: 'a' },
    { label: 'Learned by CNAME cloak', data: ld('cname'), backgroundColor: '#22d3ee', stack: 'a' },
    { label: 'New suspects', data: days.map(d => (lt.suspects.find(x => x.d === d) || {}).c || 0), backgroundColor: '#e3a32b88', stack: 'b' }] },
    options: { scales: { x: { stacked: true, grid: { display: false }, ticks: { maxTicksLimit: 10 } }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } } } });
  doughnut($('#cReasons'), bd.statuses.filter(r => r.k.startsWith('blocked')), r => LABELS[r.k] || r.k);
  doughnut($('#cTypes'), bd.types.slice(0, 8));
  doughnut($('#cUp'), bd.upstreams, r => r.k === 'cache' ? 'local cache' : r.k === 'blocked' ? 'blocklist (no upstream)' : r.k === 'local' ? 'local DNS' : `${r.k} (${r.ms} ms)`);
  every(30000, () => { if (location.hash.startsWith('#/dashboard') || !location.hash) route(); });
};
function topTable(rows, blocked) {
  const max = Math.max(1, ...rows.map(r => r.c));
  return table([{ t: 'Domain', f: r => `<a class="dom" href="#/search/${encodeURIComponent(r.k)}">${esc(r.k)}</a>${blocked ? ' ' + statusTag(r.status) : ''}` },
    { t: 'Hits', cls: 'num', f: r => n(r.c) }, { t: '', f: r => `<div class="bar ${blocked ? 'red' : ''}"><div style="width:${100 * r.c / max}%"></div></div>` },
    { t: '', cls: 'num nowrap', f: r => blocked ? `<button class="btn sm ok" data-allow="${esc(r.k)}">Allow</button>` : `<button class="btn sm danger" data-deny="${esc(r.k)}">Block</button>` }], rows);
}
function clientTop(rows, blocked) {
  const max = Math.max(1, ...rows.map(r => r.c));
  return table([{ t: 'Client', f: r => `<a href="#/device/${encodeURIComponent(r.k)}">${esc(r.name)}</a> <span class="mut small">${esc(r.k)}</span>` },
    { t: blocked ? 'Blocked' : 'Queries', cls: 'num', f: r => n(r.c) }, { t: '', f: r => `<div class="bar ${blocked ? 'red' : ''}"><div style="width:${100 * r.c / max}%"></div></div>` }], rows);
}
function bindTopActions(root) {
  $$('[data-deny]', root).forEach(b => b.onclick = () => quickRule(b.dataset.deny, 'deny'));
  $$('[data-allow]', root).forEach(b => b.onclick = () => quickRule(b.dataset.allow, 'allow'));
}
function quickRule(domain, action, ip) {
  const dev = ip ? S.devices.find(d => d.ip === ip) : null;
  modal(`${action === 'deny' ? 'Block' : 'Allow'} ${domain || 'a site'}${ip ? ' for ' + devName(dev || { ip }) : ''}`, `
    <label>Domain<input name="domain" value="${esc(domain)}"></label>
    <label>Match<select name="kind"><option value="exact">Exactly this domain</option><option value="wildcard" selected>This domain and all subdomains</option></select></label>
    <label>Applies to<select name="target" id="qtTarget"><option value="all">Everyone</option><option value="groups">Selected groups</option><option value="device" ${ip ? 'selected' : ''}>One device</option></select></label>
    <div id="qtGroups" class="hidden">${groupChecks([])}</div>
    <label id="qtDev" class="${ip ? '' : 'hidden'}">Device<select name="ip">${clientOptions(ip || '', false)}</select></label>
    <label>Comment<input name="comment" placeholder="optional"></label>`, action === 'deny' ? 'Block' : 'Allow', async f => {
    if (f.target === 'device') { await post(`/api/devices/${encodeURIComponent(f.ip)}/block`, { domain: f.domain, kind: f.kind, action }); }
    else await post('/api/rules', { domain: f.domain, kind: f.kind, action, groups: f.target === 'groups' ? f.groups.map(Number) : [], comment: f.comment });
    toast(`${action === 'deny' ? 'Blocked' : 'Allowed'} ${f.domain}${f.target === 'device' ? ' for ' + (devName(S.devices.find(d => d.ip === f.ip) || {}) || f.ip) : ''}`);
    if (!location.hash.startsWith('#/queries')) route();
  });
  $('#qtTarget').onchange = e => { $('#qtGroups').classList.toggle('hidden', e.target.value !== 'groups'); $('#qtDev').classList.toggle('hidden', e.target.value !== 'device'); };
}

/* ---------------- Query log ---------------- */
PAGES.queries = async (v, preset) => {
  const st = S.qf = S.qf || { hours: 24, status: '', client: '', domain: '', qtype: '', offset: 0, live: false };
  if (preset) st.client = preset;
  v.innerHTML = card('Filters', `<form class="form" id="qform">
      <label class="grow">Domain contains<input name="domain" value="${esc(st.domain)}" placeholder="e.g. tiktok"></label>
      <label>Device<select name="client">${clientOptions(st.client)}</select></label>
      <label>Status<select name="status">${[['', 'All'], ['blocked', 'All blocked'], ['allowed', 'All allowed'], ['gravity', 'Blocked by adlist'], ['smart', 'Blocked by AI'], ['policy', 'Blocked by rule/parental/firewall'], ['firewall', 'Blocked by firewall'], ['suspect', 'AI suspects'], ['blocked-cname', 'CNAME cloaking'], ['client-paused', 'Device paused']].map(([k, l]) => `<option value="${k}" ${k === st.status ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
      <label>Type<select name="qtype">${['', 'A', 'AAAA', 'HTTPS', 'CNAME', 'PTR', 'TXT', 'SRV', 'MX'].map(t => `<option ${t === st.qtype ? 'selected' : ''} value="${t}">${t || 'Any'}</option>`).join('')}</select></label>
      <label>Period<select name="hours">${[[1, '1 hour'], [24, '24 hours'], [168, '7 days'], [720, '30 days']].map(([h, l]) => `<option value="${h}" ${h == st.hours ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
      <button class="btn primary">Apply</button>
      <label class="row" style="flex-direction:row;color:var(--txt)">${sw(st.live, 'id="live"')} Live tail</label>
    </form>`) + card('Queries', '<div id="qtable"></div><div class="pager" id="qpager"></div>', '<span id="qcount" class="mut small"></span>');
  $('#qform').onsubmit = e => { e.preventDefault(); Object.assign(st, formData(e.target), { offset: 0 }); load(); };
  $('#live').onchange = e => { st.live = e.target.checked; };
  let lastId = 0;
  const qs = () => new URLSearchParams({ hours: st.hours, status: st.status, client: st.client, domain: st.domain, qtype: st.qtype, limit: 100, offset: st.offset });
  const render = rows => table([
    { t: 'Time', cls: 'nowrap mut small', f: r => tstr(r.ts) },
    { t: 'Client', f: r => `<a href="#/device/${encodeURIComponent(r.client)}">${esc(r.client_name)}</a>${r.client_name !== r.client ? `<br><span class="mut small">${esc(r.client)}</span>` : ''}` },
    { t: 'Domain', f: r => `<span class="dom">${esc(r.domain)}</span>${r.reason ? `<br><span class="mut small">${esc(r.reason)}</span>` : ''}` },
    { t: 'Type', f: r => esc(r.qtype) }, { t: 'Status', f: r => statusTag(r.status) },
    { t: 'Reply', cls: 'small mut nowrap', f: r => r.cached ? 'cache' : esc(r.upstream) },
    { t: 'ms', cls: 'num small', f: r => r.ms },
    { t: '', cls: 'nowrap', f: r => r.domain === 'hidden' ? '' : (statusCat(r.status) === 'allowed' || statusCat(r.status) === 'suspect' || statusCat(r.status) === 'other'
      ? `<button class="btn sm danger" data-deny="${esc(r.domain)}" data-ip="${esc(r.client)}">Block…</button>`
      : `<button class="btn sm ok" data-allow="${esc(r.domain)}" data-ip="${esc(r.client)}">Allow…</button>`) }], rows, 'No queries match');
  const bind = () => {
    $$('#qtable [data-deny]').forEach(b => b.onclick = () => quickRule(b.dataset.deny, 'deny', b.dataset.ip));
    $$('#qtable [data-allow]').forEach(b => b.onclick = () => quickRule(b.dataset.allow, 'allow', b.dataset.ip));
  };
  async function load() {
    const d = await get('/api/queries?' + qs()); S.qrows = d.rows; lastId = d.rows[0]?.id || lastId;
    $('#qtable').innerHTML = `<div class="scroll" style="max-height:none">${render(d.rows)}</div>`; bind();
    $('#qcount').textContent = `${n(d.total)} queries`;
    $('#qpager').innerHTML = `<span class="mut small">${st.offset + 1}-${Math.min(st.offset + 100, d.total)} of ${n(d.total)}</span>
      <button class="btn sm" id="qprev" ${st.offset ? '' : 'disabled'}>‹ Newer</button><button class="btn sm" id="qnext" ${st.offset + 100 < d.total ? '' : 'disabled'}>Older ›</button>`;
    $('#qprev').onclick = () => { st.offset = Math.max(0, st.offset - 100); load(); };
    $('#qnext').onclick = () => { st.offset += 100; load(); };
  }
  await load();
  every(2000, async () => {
    if (!st.live || st.offset) return;
    const p = qs(); p.set('after', lastId);
    const d = await get('/api/queries?' + p);
    if (d.rows.length) { lastId = d.rows[0].id; S.qrows = [...d.rows, ...S.qrows].slice(0, 300); $('#qtable').innerHTML = `<div class="scroll" style="max-height:none">${render(S.qrows)}</div>`; bind(); }
  });
};

/* ---------------- Network devices ---------------- */
PAGES.network = async v => {
  const rows = S.devices;
  v.innerHTML = card('Devices on your network', `<p class="help">Every device that has used Smart PieHOLE as its DNS server. Give it a name, put it in a group, pause its blocking, block a site just for it, or switch its internet off.</p>
    <div class="scroll" style="max-height:none">${table([
      { t: 'Device', f: d => `<a href="#/device/${encodeURIComponent(d.ip)}"><b>${esc(devName(d))}</b></a><br><span class="mut small">${esc(d.hostname && d.hostname !== devName(d) ? d.hostname : '')}</span>` },
      { t: 'IP', cls: 'nowrap', f: d => esc(d.ip) },
      { t: 'MAC', cls: 'nowrap small', f: d => d.mac ? `${esc(d.mac)}${d.private_mac ? ' <span class="tag amb" title="Randomized private Wi-Fi address">private</span>' : ''}` : '<span class="mut">unknown</span>' },
      { t: 'Groups', f: d => d.client ? groupTags(d.client.groups.length ? d.client.groups : [0]) : '<span class="tag">Default</span>' },
      { t: 'Queries 24h', cls: 'num', f: d => n(d.q24) }, { t: 'Blocked', cls: 'num', f: d => `${n(d.b24)} <span class="mut small">${pct(d.b24, d.q24)}</span>` },
      { t: 'Last seen', cls: 'nowrap small', f: d => ago(d.last_seen) },
      { t: 'State', f: d => d.mac_block?.active ? '<span class="tag red">MAC blocked</span>' : d.mac_block ? `<span class="tag amb">MAC block ${esc(d.mac_block.start)}-${esc(d.mac_block.end)}</span>` : d.internet_off ? '<span class="tag red">internet off</span>' : d.client?.paused_left_s ? `<span class="tag amb">paused ${dur(d.client.paused_left_s)}</span>` : d.client && !d.client.blocking ? '<span class="tag amb">no blocking</span>' : '<span class="tag grn">protected</span>' },
      { t: 'Actions', cls: 'nowrap', f: d => `<button class="btn sm" data-cfg="${esc(d.ip)}">Configure</button>
          <button class="btn sm danger" data-blk="${esc(d.ip)}">Block site</button>
          <button class="btn sm" data-pause="${esc(d.ip)}">${d.client?.paused_left_s ? 'Resume' : 'Pause'}</button>
          <button class="btn sm ${d.internet_off ? 'ok' : 'danger'}" data-net="${esc(d.ip)}" data-off="${d.internet_off ? 0 : 1}">${d.internet_off ? 'Internet on' : 'Internet off'}</button>
          ${d.mac ? `<button class="btn sm danger" data-macb="${esc(d.mac)}" data-n="${esc(devName(d))}">${d.mac_block ? 'MAC rule…' : 'Block MAC'}</button>` : ''}` }],
      rows, 'No devices yet. Point your router DNS to this Pi.')}</div>`);
  $$('[data-cfg]').forEach(b => b.onclick = () => configureDevice(b.dataset.cfg));
  $$('[data-blk]').forEach(b => b.onclick = () => quickRule('', 'deny', b.dataset.blk));
  $$('[data-pause]').forEach(b => b.onclick = () => pauseDevice(b.dataset.pause));
  $$('[data-macb]').forEach(b => b.onclick = async () => { const ex = (await get('/api/macblocks')).find(x => x.mac === b.dataset.macb); macBlockForm(ex || { mac: b.dataset.macb, name: b.dataset.n }); });
  $$('[data-net]').forEach(b => b.onclick = () => act(() => post(`/api/devices/${encodeURIComponent(b.dataset.net)}/internet`, { off: b.dataset.off === '1' }), b.dataset.off === '1' ? 'Internet switched OFF for this device' : 'Internet back ON').then(route));
};
function pauseDevice(ip) {
  const d = S.devices.find(x => x.ip === ip);
  if (d?.client?.paused_left_s) return act(() => post(`/api/devices/${encodeURIComponent(ip)}/pause`, { minutes: 0 }), 'Blocking resumed').then(route);
  modal(`Pause blocking for ${devName(d || { ip })}`, `<label>For how long<select name="minutes"><option value="5">5 minutes</option><option value="15" selected>15 minutes</option><option value="60">1 hour</option><option value="240">4 hours</option><option value="1440">24 hours</option></select></label>
    <p class="mut small">Only this device is affected. Everyone else stays protected.</p>`, 'Pause', async f => { await post(`/api/devices/${encodeURIComponent(ip)}/pause`, { minutes: +f.minutes }); toast('Device paused'); route(); });
}
function configureDevice(ip) {
  const d = S.devices.find(x => x.ip === ip) || { ip };
  modal(`Configure ${devName(d)}`, `<label>Friendly name<input name="name" value="${esc(d.client?.name || d.hostname || '')}" placeholder="e.g. Omar's iPad"></label>
    <label>Groups</label>${groupChecks(d.client?.groups?.length ? d.client.groups : [0])}
    <label class="row" style="color:var(--txt)">${sw(d.client ? d.client.blocking : true, 'name="blocking"')} Ad blocking enabled for this device</label>
    <p class="mut small">The device is identified by ${d.mac ? 'MAC ' + esc(d.mac) : 'IP ' + esc(ip)}. ${d.private_mac ? 'It uses a private (randomized) MAC: keep "Private Wi-Fi address" fixed per network on the phone, or the identity can change.' : ''}</p>`, 'Save', async f => {
    const r = await post(`/api/devices/${encodeURIComponent(ip)}/name`, { name: f.name });
    await patch(`/api/clients/${r.id}`, { groups: f.groups.map(Number), blocking: f.blocking });
    toast('Device saved'); route();
  });
}

/* ---------------- Device detail ---------------- */
PAGES.device = async (v, ip) => {
  const h = S.range;
  const d = await get(`/api/stats/device/${encodeURIComponent(ip)}?hours=${h}`);
  const dev = S.devices.find(x => x.ip === ip) || { ip };
  const t = d.totals || {};
  v.innerHTML = `<div class="row"><a href="#/network">← all devices</a><span style="flex:1"></span>${rangeSeg(h)}</div>
    <div class="card"><div class="row"><div style="flex:1"><h2 style="margin:0">${esc(devName(dev))}</h2><span class="mut">${esc(ip)} · ${esc(d.device.mac || 'MAC unknown')} · ${esc(d.device.hostname || '')} · first seen ${ago(d.device.first_seen)}</span></div>
      <button class="btn" id="dCfg">Configure</button><button class="btn danger" id="dBlk">Block a site</button><button class="btn" id="dPause">Pause / resume</button>
      <button class="btn ${dev.internet_off ? 'ok' : 'danger'}" id="dNet">${dev.internet_off ? 'Internet ON' : 'Internet OFF'}</button>
      <a class="btn" href="#/queries/${encodeURIComponent(ip)}">Query log</a></div></div>
    <div class="kpis"><div class="kpi k1"><span>Queries</span><b>${n(t.total)}</b></div><div class="kpi k2"><span>Blocked</span><b>${n(t.blocked)}</b><small>${pct(t.blocked, t.total)}</small></div>
      <div class="kpi k6"><span>Unique domains</span><b>${n(t.domains)}</b></div><div class="kpi k5"><span>Groups</span><b style="font-size:16px">${(d.client?.groups?.length ? d.client.groups : [0]).map(gname).join(', ')}</b></div></div>
    ${card('Activity', '<div class="chart"><canvas id="dHist"></canvas></div>')}
    <div class="grid g2">${card('Top permitted', table([{ t: 'Domain', f: r => `<span class="dom">${esc(r.k)}</span>` }, { t: 'Hits', cls: 'num', f: r => n(r.c) }, { t: '', cls: 'num', f: r => `<button class="btn sm danger" data-deny="${esc(r.k)}">Block for this device</button>` }], d.top_permitted))}
    ${card('Top blocked', table([{ t: 'Domain', f: r => `<span class="dom">${esc(r.k)}</span> ${statusTag(r.status)}` }, { t: 'Hits', cls: 'num', f: r => n(r.c) }, { t: '', cls: 'num', f: r => `<button class="btn sm ok" data-allow="${esc(r.k)}">Allow for this device</button>` }], d.top_blocked))}</div>
    <div class="grid g2">${card('Rules for this device only', table([{ t: 'Domain', f: r => `<span class="dom">${esc(r.domain)}</span>` }, { t: 'Action', f: r => r.action === 'deny' ? '<span class="tag red">deny</span>' : '<span class="tag grn">allow</span>' }, { t: 'Match', f: r => esc(r.kind) }, { t: '', cls: 'num', f: r => `<button class="btn sm danger" data-delrule="${r.id}">Delete</button>` }], d.rules, 'No device-specific rules'))}
    ${card('Services & schedules for this device', table([{ t: 'Name', f: r => esc(r.name) }, { t: 'What', f: r => r.block_all ? '<span class="tag red">all internet</span>' : JSON.parse(r.services).map(s => `<span class="tag">${esc(s)}</span>`).join(' ') }, { t: 'When', f: r => schedText(r) }], d.controls, 'None. Add one in Services & schedules.'))}</div>`;
  bindRange(v, () => route());
  $$('[data-deny]', v).forEach(b => b.onclick = () => quickRule(b.dataset.deny, 'deny', ip));
  $$('[data-allow]', v).forEach(b => b.onclick = () => quickRule(b.dataset.allow, 'allow', ip));
  $$('[data-delrule]', v).forEach(b => b.onclick = () => act(() => del('/api/rules/' + b.dataset.delrule), 'Rule deleted').then(route));
  $('#dCfg').onclick = () => configureDevice(ip); $('#dBlk').onclick = () => quickRule('', 'deny', ip); $('#dPause').onclick = () => pauseDevice(ip);
  $('#dNet').onclick = () => act(() => post(`/api/devices/${encodeURIComponent(ip)}/internet`, { off: !dev.internet_off }), 'Done').then(route);
  chart($('#dHist'), { type: 'bar', data: { labels: timeLabels(d.history, h <= 1 ? 60 : h <= 24 ? 600 : 3600), datasets: [
    { label: 'Allowed', data: d.history.map(r => r.allowed), backgroundColor: '#22c55e99', stack: 's' },
    { label: 'Blocked', data: d.history.map(r => r.blocked), backgroundColor: '#f05d5d', stack: 's' }] },
    options: { scales: { x: { stacked: true, grid: { display: false }, ticks: { maxTicksLimit: 12 } }, y: { stacked: true, beginAtZero: true } } } });
};

/* ---------------- Smart AI ---------------- */
PAGES.ai = async (v, tab = 'suspects') => {
  const [st, sus, learned] = await Promise.all([get('/api/ai/status'), get('/api/ai/suspects'), get('/api/ai/learned')]);
  const s = st.settings; S.ai = { auto: s.auto_block_threshold, suspect: s.suspect_threshold };
  v.innerHTML = `<div class="grid g32">
    ${card('How the adaptive engine decides', `<div class="kv"><dt>Model</dt><dd>${st.trained ? `<span class="tag grn">trained</span> ${n(st.vocab)} features · ${ago(st.trained_at)}` : '<span class="tag red">not trained</span>'}</dd>
      <dt>Learned domains</dt><dd>${n(st.learned)} on the auto list</dd><dt>Your corrections</dt><dd>${n(st.feedback)} (weighted 5x in training)</dd>
      <dt>Protected sites</dt><dd>${n(st.protected)} popular domains are never auto-blocked</dd></div>
      <form class="stack" id="aiForm" style="margin-top:14px">
        <label>Auto-block when score ≥ <b id="avA">${s.auto_block_threshold}</b><input type="range" min="50" max="99" name="auto_block_threshold" value="${s.auto_block_threshold}" oninput="avA.textContent=this.value"></label>
        <label>Flag as suspect when score ≥ <b id="avS">${s.suspect_threshold}</b><input type="range" min="30" max="99" name="suspect_threshold" value="${s.suspect_threshold}" oninput="avS.textContent=this.value"></label>
        <div class="row"><label class="row" style="color:var(--txt)">${sw(s.learning_enabled, 'name="learning_enabled"')} Auto-learning</label>
        <label class="row" style="color:var(--txt)">${sw(s.strict_mode, 'name="strict_mode"')} Strict mode (block suspects too)</label>
        <label class="row" style="color:var(--txt)">${sw(s.cname_inspection, 'name="cname_inspection"')} CNAME-cloak detection</label></div>
        <label>Max new domains per hour<input type="number" name="max_learned_per_hour" value="${s.max_learned_per_hour}" min="1" style="width:120px"></label>
        <div class="row"><button class="btn primary">Save AI settings</button><button type="button" class="btn" id="retrain">Retrain model now</button></div>
      </form>`)}
    ${card('Test a domain', `<form class="row" id="scoreForm"><input name="domain" placeholder="adserver.example.com" style="flex:1"><button class="btn primary">Score</button></form><div id="scoreOut" style="margin-top:12px"></div>
      <p class="help" style="margin-top:12px">Score 0-99 = AI name model (up to 60) + ad keywords (30) + known ad-company siblings (20) + random-looking name (8). CNAME cloaking scores 100.</p>`)}
  </div>
  <div class="card"><div class="tabs"><a data-tab="suspects" class="${tab === 'suspects' ? 'active' : ''}">Suspects to review (${sus.length})</a><a data-tab="learned" class="${tab === 'learned' ? 'active' : ''}">Auto-learned list (${learned.length})</a></div>
  <div id="aiTab"></div></div>`;
  $$('[data-tab]', v).forEach(a => a.onclick = () => { location.hash = '#/ai/' + a.dataset.tab; });
  $('#aiForm').onsubmit = e => { e.preventDefault(); const f = formData(e.target); f.max_learned_per_hour = +f.max_learned_per_hour; act(() => post('/api/settings', f), 'AI settings saved').then(pollStatus); };
  $('#retrain').onclick = () => act(() => post('/api/ai/retrain'), 'Retraining started (about a minute)');
  $('#scoreForm').onsubmit = async e => {
    e.preventDefault(); const r = await act(() => get('/api/ai/score?domain=' + encodeURIComponent(formData(e.target).domain)));
    $('#scoreOut').innerHTML = `<div class="row">${scoreBadge(r.score)} <b class="dom">${esc(r.domain)}</b> → ${r.protected ? '<span class="tag blu">protected: flag only</span>' : r.score >= r.auto ? '<span class="tag red">would be auto-blocked</span>' : r.score >= r.suspect ? '<span class="tag amb">would be flagged</span>' : '<span class="tag grn">looks normal</span>'}</div>
      <div class="row" style="margin-top:8px">${r.reasons.map(x => `<span class="tag pur">${esc(x)}</span>`).join(' ')}</div>`;
  };
  const box = $('#aiTab');
  if (tab === 'suspects') {
    box.innerHTML = `<p class="help">Borderline domains the AI noticed but did not block. Your choice trains the model.</p><div class="scroll" style="max-height:none">${table([
      { t: 'Domain', f: r => `<a class="dom" href="#/search/${encodeURIComponent(r.domain)}">${esc(r.domain)}</a>` }, { t: 'Score', cls: 'num', f: r => scoreBadge(r.score) },
      { t: 'Why', f: r => r.reason.split(' ').map(x => `<span class="tag">${esc(x)}</span>`).join(' ') }, { t: 'Hits', cls: 'num', f: r => n(r.hits) },
      { t: 'Last seen', cls: 'nowrap small', f: r => ago(r.last_seen) },
      { t: '', cls: 'nowrap num', f: r => `<button class="btn sm danger" data-confirm="${esc(r.domain)}">Block for all</button> <button class="btn sm" data-dismiss="${esc(r.domain)}">Not an ad</button>` }], sus, 'Nothing to review. 🎉')}</div>`;
  } else {
    box.innerHTML = `<div class="row" style="margin-bottom:10px"><input id="lf" placeholder="filter…" style="flex:1"><a class="btn" href="/api/teleporter/export" download>Export backup</a></div><div class="scroll" style="max-height:none" id="lt"></div>`;
    const draw = q => { $('#lt').innerHTML = table([
      { t: 'Domain', f: r => `<span class="dom">${esc(r.domain)}</span>` }, { t: 'How', f: r => r.source === 'cname' ? '<span class="tag blu">CNAME cloak</span>' : '<span class="tag pur">AI name model</span>' },
      { t: 'Score', cls: 'num', f: r => scoreBadge(r.score) }, { t: 'Evidence', cls: 'small mut', f: r => esc(r.reason) }, { t: 'Added', cls: 'nowrap small', f: r => ago(r.added_at) },
      { t: '', cls: 'nowrap num', f: r => `<button class="btn sm ok" data-reject="${esc(r.domain)}">Wrong: allow</button> <button class="btn sm" data-unlearn="${esc(r.domain)}">Remove</button>` }],
      learned.filter(r => !q || r.domain.includes(q)), 'The AI has not learned any domains yet'); bindAi(); };
    $('#lf').oninput = e => draw(e.target.value.toLowerCase()); draw('');
  }
  bindAi();
  function bindAi() {
    $$('[data-confirm]').forEach(b => b.onclick = () => act(() => post('/api/ai/confirm', { domain: b.dataset.confirm }), 'Blocked and learned').then(route));
    $$('[data-dismiss]').forEach(b => b.onclick = () => act(() => post('/api/ai/dismiss', { domain: b.dataset.dismiss }), 'Marked as normal').then(route));
    $$('[data-reject]').forEach(b => b.onclick = () => act(() => post('/api/ai/reject', { domain: b.dataset.reject }), 'Allowed and the model was corrected').then(route));
    $$('[data-unlearn]').forEach(b => b.onclick = () => act(() => post('/api/ai/unlearn', { domain: b.dataset.unlearn }), 'Removed from learned list').then(route));
  }
};

/* ---------------- Domains (rules) ---------------- */
PAGES.domains = async (v, tab = 'all') => {
  const [rules, clients] = await Promise.all([get('/api/rules'), get('/api/clients')]);
  S.clients = clients;
  const cname = id => (clients.find(c => c.id === id) || {}).name || '#' + id;
  const filt = { all: () => true, deny: r => r.action === 'deny', allow: r => r.action === 'allow', regex: r => r.kind === 'regex', device: r => r.client_id }[tab] || (() => true);
  v.innerHTML = card('Add a domain rule', `<form class="form" id="rf">
      <label class="grow">Domain or regex<input name="domain" required placeholder="ads.example.com  /  (^|\\.)tiktok\\.com$"></label>
      <label>Match<select name="kind"><option value="exact">Exact</option><option value="wildcard">Domain + subdomains</option><option value="regex">Regex</option></select></label>
      <label>Applies to<select name="target" id="rt"><option value="all">Everyone</option><option value="groups">Groups</option><option value="client">One client</option></select></label>
      <label id="rcl" class="hidden">Client<select name="client_id">${clients.map(c => `<option value="${c.id}">${esc(c.name)} (${esc(c.ident)})</option>`).join('')}</select></label>
      <label class="grow">Comment<input name="comment"></label>
      <button class="btn danger" name="act" value="deny">Add to deny list</button><button class="btn ok" name="act" value="allow">Add to allow list</button>
      <div id="rgr" class="hidden" style="width:100%">${groupChecks([])}</div></form>
      <p class="help" style="margin-top:10px">Allow rules always win over deny rules, adlists and the AI. Device rules let you block a site for one child or one TV only.${clients.length ? '' : ' To target one device, configure it first on the Network page.'}</p>`) +
    `<div class="card"><div class="tabs">${[['all', 'All'], ['deny', 'Deny'], ['allow', 'Allow'], ['regex', 'Regex'], ['device', 'Device-specific']].map(([k, l]) => `<a data-tab="${k}" class="${k === tab ? 'active' : ''}">${l} (${rules.filter({ all: () => true, deny: r => r.action === 'deny', allow: r => r.action === 'allow', regex: r => r.kind === 'regex', device: r => r.client_id }[k]).length})</a>`).join('')}</div>
    <div class="scroll" style="max-height:none">${table([
      { t: 'On', f: r => sw(r.enabled, `data-ren="${r.id}"`) },
      { t: 'Domain', f: r => `<span class="dom">${esc(r.domain)}</span>` },
      { t: 'Type', f: r => `${r.action === 'deny' ? '<span class="tag red">deny</span>' : '<span class="tag grn">allow</span>'} <span class="tag">${r.kind}</span>` },
      { t: 'Applies to', f: r => r.client_id ? `<span class="tag pur">device: ${esc(cname(r.client_id))}</span>` : groupTags(r.groups) },
      { t: 'Comment', cls: 'small mut', f: r => esc(r.comment) }, { t: 'Added', cls: 'nowrap small', f: r => ago(r.created) },
      { t: '', cls: 'nowrap num', f: r => `${r.client_id ? '' : `<button class="btn sm" data-rgr="${r.id}">Groups</button>`} <button class="btn sm danger" data-rdel="${r.id}">Delete</button>` }],
      rules.filter(filt), 'No rules')}</div></div>`;
  $$('[data-tab]', v).forEach(a => a.onclick = () => { location.hash = '#/domains/' + a.dataset.tab; });
  $('#rt').onchange = e => { $('#rgr').classList.toggle('hidden', e.target.value !== 'groups'); $('#rcl').classList.toggle('hidden', e.target.value !== 'client'); };
  $('#rf').onsubmit = e => {
    e.preventDefault(); const f = formData(e.target); const a = e.submitter.value;
    act(() => post('/api/rules', { domain: f.domain, kind: f.kind, action: a, comment: f.comment, groups: f.target === 'groups' ? f.groups.map(Number) : [], client_id: f.target === 'client' ? +f.client_id : 0 }), 'Rule added').then(route);
  };
  $$('[data-ren]').forEach(i => i.onchange = () => act(() => patch('/api/rules/' + i.dataset.ren, { enabled: i.checked }), 'Saved'));
  $$('[data-rdel]').forEach(b => b.onclick = () => act(() => del('/api/rules/' + b.dataset.rdel), 'Deleted').then(route));
  $$('[data-rgr]').forEach(b => b.onclick = () => {
    const r = rules.find(x => x.id == b.dataset.rgr);
    modal('Groups for ' + r.domain, `<p class="mut small">No group ticked = applies to everyone.</p>${groupChecks(r.groups)}`, 'Save', async f => { await patch('/api/rules/' + r.id, { groups: f.groups.map(Number) }); toast('Saved'); route(); });
  });
};

/* ---------------- Services & schedules ---------------- */
function schedText(c) {
  if (!c.scheduled) return '<span class="tag">always</span>';
  const days = c.days.length === 7 ? 'every day' : [...c.days].map(d => DAYS[d]).join(' ');
  return `<span class="tag blu">${days} ${esc(c.start)}-${esc(c.end)}</span>`;
}
function isActive(c) {
  if (!c.enabled) return false; if (!c.scheduled) return true;
  const now = new Date(), wd = (now.getDay() + 6) % 7, m = now.getHours() * 60 + now.getMinutes();
  const hm = s => +s.split(':')[0] * 60 + +s.split(':')[1]; const s = hm(c.start), e = hm(c.end);
  return s <= e ? c.days.includes(wd) && s <= m && m < e : (c.days.includes(wd) && m >= s) || (c.days.includes((wd + 6) % 7) && m < e);
}
PAGES.parental = async v => {
  const [svcs, ctr, clients] = await Promise.all([get('/api/services'), get('/api/controls'), get('/api/clients')]);
  S.svcs = svcs; S.clients = clients;
  const tgt = c => c.target_type === 'all' ? '<span class="tag">everyone</span>' : c.target_type === 'group' ? `<span class="tag blu">group: ${esc(gname(c.target_id))}</span>` : `<span class="tag pur">device: ${esc((clients.find(x => x.id === c.target_id) || {}).name || '#' + c.target_id)}</span>`;
  v.innerHTML = card('Quick templates', `<p class="help">One-click parental and productivity controls. Pick a template, choose who it applies to, done.</p><div class="row">
      <button class="btn" data-tpl="bed">🌙 Bedtime: no internet 22:00-06:00</button><button class="btn" data-tpl="hw">📚 Homework: no games & social Mon-Fri 16:00-19:00</button>
      <button class="btn" data-tpl="tt">⛔ Block TikTok always</button><button class="btn" data-tpl="game">🎮 Games only on weekends</button><button class="btn primary" data-tpl="new">+ Custom control</button></div>`) +
    card('Active services & schedules', table([
      { t: 'On', f: c => sw(c.enabled, `data-cen="${c.id}"`) }, { t: 'Name', f: c => `<b>${esc(c.name)}</b>${isActive(c) ? ' <span class="tag red">active now</span>' : ''}` },
      { t: 'Who', f: tgt }, { t: 'Blocks', f: c => c.block_all ? '<span class="tag red">ALL internet</span>' : c.services.map(s => `<span class="tag">${esc((svcs.find(x => x.id === s) || {}).name || s)}</span>`).join(' ') },
      { t: 'When', f: schedText }, { t: '', cls: 'nowrap num', f: c => `<button class="btn sm" data-cedit="${c.id}">Edit</button> <button class="btn sm danger" data-cdel="${c.id}">Delete</button>` }],
      ctr, 'No controls yet. Start with a template above.')) +
    card('Service catalog', `<div class="svc-grid">${svcs.map(s => `<div class="svc" title="${esc(s.domains.join(', '))}"><b>${esc(s.name)}</b><span class="mut small">${s.category}</span></div>`).join('')}</div><p class="help" style="margin-top:10px">Each service covers its known domains and CDNs (hover to see them). Need another? Add a wildcard rule on the Domains page.</p>`);
  const tpl = {
    bed: { name: 'Bedtime', block_all: true, scheduled: true, days: '0123456', start: '22:00', end: '06:00', services: [] },
    hw: { name: 'Homework time', scheduled: true, days: '01234', start: '16:00', end: '19:00', services: svcs.filter(s => ['gaming', 'social'].includes(s.category)).map(s => s.id) },
    tt: { name: 'No TikTok', services: ['tiktok'] },
    game: { name: 'Games on weekends only (blocked Mon-Fri)', scheduled: true, days: '01234', start: '00:00', end: '23:59', services: svcs.filter(s => s.category === 'gaming').map(s => s.id) },
    new: { name: '', services: [] } };
  $$('[data-tpl]').forEach(b => b.onclick = () => controlForm(tpl[b.dataset.tpl]));
  $$('[data-cen]').forEach(i => i.onchange = () => act(() => patch('/api/controls/' + i.dataset.cen, { enabled: i.checked }), 'Saved').then(route));
  $$('[data-cdel]').forEach(b => b.onclick = () => act(() => del('/api/controls/' + b.dataset.cdel), 'Deleted').then(route));
  $$('[data-cedit]').forEach(b => b.onclick = () => controlForm(ctr.find(c => c.id == b.dataset.cedit)));
};
function controlForm(c) {
  const cats = [...new Set(S.svcs.map(s => s.category))];
  const f = modal(c.id ? 'Edit control' : 'New control', `
    <label>Name<input name="name" required value="${esc(c.name || '')}"></label>
    <label>Applies to<select name="target_type" id="ctt"><option value="all">Everyone</option><option value="group" ${c.target_type === 'group' ? 'selected' : ''}>A group</option><option value="client" ${c.target_type === 'client' ? 'selected' : ''}>One device</option></select></label>
    <label id="ctg" class="hidden">Group<select name="tg">${S.groups.map(g => `<option value="${g.id}" ${c.target_type === 'group' && c.target_id === g.id ? 'selected' : ''}>${esc(g.name)}</option>`).join('')}</select></label>
    <label id="ctc" class="hidden">Device<select name="tc">${S.clients.map(x => `<option value="${x.id}" ${c.target_type === 'client' && c.target_id === x.id ? 'selected' : ''}>${esc(x.name)}</option>`).join('')}${S.clients.length ? '' : '<option value="">configure a device on the Network page first</option>'}</select></label>
    <label class="row" style="color:var(--txt)">${sw(c.block_all, 'name="block_all" id="cba"')} Block ALL internet (internet off)</label>
    <div id="csv">${cats.map(cat => `<div class="mut small" style="margin:6px 0 4px;text-transform:uppercase">${cat}</div><div class="svc-grid">${S.svcs.filter(s => s.category === cat).map(s => `<label class="svc"><input type="checkbox" name="services[]" value="${s.id}" ${(c.services || []).includes(s.id) ? 'checked' : ''}>${esc(s.name)}</label>`).join('')}</div>`).join('')}</div>
    <label class="row" style="color:var(--txt)">${sw(c.scheduled, 'name="scheduled" id="csc"')} Only at certain times</label>
    <div id="csd" class="stack"><div class="days">${DAYS.map((d, i) => `<label><input type="checkbox" name="days[]" value="${i}" ${(c.days ?? '0123456').includes(i) ? 'checked' : ''}>${d}</label>`).join('')}</div>
    <div class="row"><label>From<input type="time" name="start" value="${c.start || '22:00'}"></label><label>To<input type="time" name="end" value="${c.end || '06:00'}"></label></div>
    <p class="mut small">Windows can cross midnight, e.g. 22:00 to 06:00.</p></div>`, c.id ? 'Save' : 'Create', async v => {
    const body = { name: v.name, target_type: v.target_type, target_id: v.target_type === 'group' ? +v.tg : v.target_type === 'client' ? +v.tc : 0,
      block_all: v.block_all, services: v.services, scheduled: v.scheduled, days: v.days.join(''), start: v.start, end: v.end };
    if (c.id) await patch('/api/controls/' + c.id, body); else await post('/api/controls', body);
    toast('Control saved'); route();
  });
  const sync = () => { $('#ctg').classList.toggle('hidden', $('#ctt').value !== 'group'); $('#ctc').classList.toggle('hidden', $('#ctt').value !== 'client');
    $('#csv').classList.toggle('hidden', $('#cba').checked); $('#csd').classList.toggle('hidden', !$('#csc').checked); };
  f.onchange = sync; sync();
}

/* ---------------- Adlists & gravity ---------------- */
const SUGGESTED = [
  ['https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt', 'HaGeZi Threat Intelligence (malware, phishing, scams)'],
  ['https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/gambling.txt', 'HaGeZi Gambling'],
  ['https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/nsfw.txt', 'HaGeZi Adult content (NSFW)'],
  ['https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/native.tiktok.txt', 'HaGeZi TikTok native trackers'],
  ['https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/native.winoffice.txt', 'HaGeZi Windows/Office telemetry'],
];
PAGES.adlists = async v => {
  const [lists, gs] = await Promise.all([get('/api/adlists'), get('/api/gravity/status')]);
  v.innerHTML = `<div class="grid g32">${card('Add an adlist', `<form class="form" id="af"><label class="grow">List URL<input name="url" required placeholder="https://…"></label><label class="grow">Comment<input name="comment"></label><button class="btn primary">Add</button>
      <div style="width:100%"><span class="mut small">Groups (none ticked = everyone):</span> ${groupChecks([])}</div></form>
      <p class="help" style="margin-top:12px">Suggested lists:</p>${SUGGESTED.map(([u, l]) => `<div class="row" style="margin:4px 0"><button class="btn sm" data-sug="${esc(u)}" data-c="${esc(l)}" ${lists.some(x => x.url === u) ? 'disabled' : ''}>+ add</button><span class="small">${esc(l)}</span></div>`).join('')}`)}
    ${card('Gravity (download all lists)', `<div class="kv"><dt>Domains on lists</dt><dd><b>${n(gs.size)}</b>${gs.unique ? ` (${n(gs.unique)} unique)` : ''}</dd><dt>Last update</dt><dd>${ago(gs.updated)}</dd></div>
      <div class="row" style="margin:12px 0"><button class="btn primary" id="gup" ${gs.busy ? 'disabled' : ''}>${gs.busy ? 'Running…' : 'Update gravity + retrain AI'}</button></div><div class="log" id="glog">${esc(gs.log.join('\n')) || 'No update run since start.'}</div>`)}</div>
    ${card('Adlists', table([
      { t: 'On', f: a => sw(a.enabled, `data-aen="${a.id}"`) }, { t: '#', f: a => a.id },
      { t: 'Address', f: a => `<span class="dom small">${esc(a.url)}</span><br><span class="mut small">${esc(a.comment)}</span>` },
      { t: 'Status', f: a => a.status === 'ok' ? '<span class="tag grn">ok</span>' : a.status === 'pending' ? '<span class="tag amb">pending update</span>' : `<span class="tag red" title="${esc(a.status)}">error</span>` },
      { t: 'Domains', cls: 'num', f: a => n(a.count) }, { t: 'Updated', cls: 'nowrap small', f: a => ago(a.updated) }, { t: 'Groups', f: a => groupTags(a.groups) },
      { t: '', cls: 'nowrap num', f: a => `<button class="btn sm" data-agr="${a.id}">Groups</button> <button class="btn sm danger" data-adel="${a.id}">Delete</button>` }], lists))}`;
  $('#af').onsubmit = e => { e.preventDefault(); const f = formData(e.target); act(() => post('/api/adlists', { url: f.url, comment: f.comment, groups: f.groups.map(Number) }), 'Added. Run gravity update to download it.').then(route); };
  $$('[data-sug]').forEach(b => b.onclick = () => act(() => post('/api/adlists', { url: b.dataset.sug, comment: b.dataset.c }), 'Added').then(route));
  $$('[data-aen]').forEach(i => i.onchange = () => act(() => patch('/api/adlists/' + i.dataset.aen, { enabled: i.checked }), 'Saved'));
  $$('[data-adel]').forEach(b => b.onclick = () => confirmBox('Delete this adlist?', async () => { await del('/api/adlists/' + b.dataset.adel); route(); }, 'Delete'));
  $$('[data-agr]').forEach(b => b.onclick = () => { const a = lists.find(x => x.id == b.dataset.agr);
    modal('Groups for adlist #' + a.id, `<p class="mut small">Only devices in the ticked groups use this list. None ticked = everyone.</p>${groupChecks(a.groups)}`, 'Save', async f => { await patch('/api/adlists/' + a.id, { groups: f.groups.map(Number) }); toast('Saved'); route(); }); });
  $('#gup').onclick = () => act(() => post('/api/gravity/update'), 'Gravity update started').then(watch);
  function watch() {
    every(1500, async () => { const g = await get('/api/gravity/status'); $('#glog').textContent = g.log.join('\n'); $('#glog').scrollTop = 1e6;
      if (!g.busy) { S.timers.forEach(clearInterval); S.timers = []; toast('Gravity update finished'); route(); } });
  }
  if (gs.busy) watch();
};


/* ---------------- Firewall: MAC blocking + per-device app control ---------------- */
const MODES = { '': ['·', 'inherit', ''], allow: ['✓', 'Allow', 'grn'], curfew: ['⏰', 'Curfew', 'amb'], block: ['✕', 'Block', 'red'] };
const NEXT_MODE = { '': 'block', block: 'curfew', curfew: 'allow', allow: '' };
const curfewText = c => c ? `${c.start}-${c.end}${c.days.length === 7 ? '' : ' ' + [...c.days].map(d => DAYS[d][0] + DAYS[d][1]).join('')}` : '';
PAGES.firewall = async (v, tab = 'apps') => {
  const [st, mbs, fw] = await Promise.all([get('/api/firewall/status'), get('/api/macblocks'), get('/api/appfw')]);
  const b24 = st.blocked_24h || {};
  const bridge = st.mode === 'bridge';
  v.innerHTML = `<div class="grid g32">
    ${card('Enforcement', `<div class="row" style="margin-bottom:10px"><div class="seg"><a data-mode="dns" class="${!bridge ? 'active' : ''}">DNS mode</a><a data-mode="bridge" class="${bridge ? 'active' : ''}">Bridge mode (in-line firewall)</a></div>
        ${bridge ? (st.last_error ? '<span class="tag red">not applied</span>' : st.last_applied ? '<span class="tag grn">rules active</span>' : '<span class="tag amb">pending</span>') : '<span class="tag blu">DNS-level</span>'}</div>
      <p class="help">${bridge ? `The Pi sits between the router and your Wi-Fi/switch as a transparent bridge (<b>${esc(st.bridge)}</b>${st.ports?.length ? ': ' + st.ports.map(esc).join(' + ') : ''}). Blocked MACs are dropped at layer 2 and devices cannot bypass the Pi's DNS.`
        : 'The Pi is the DNS server only. MAC blocks and app rules stop name lookups, which stops normal devices. A device with a hard-coded DNS server or a VPN can get around it: use Bridge mode for a real firewall.'}</p>
      ${st.last_error ? `<div class="alert danger" style="margin:0 0 10px">${esc(st.last_error)}</div>` : ''}
      <form class="stack" id="fwf">
        <label class="row">${sw(st.enforce_dns, 'name="enforce_dns"')} Force all devices to use the Pi for DNS (block other DNS servers, port 53/853) <span class="tag">bridge</span></label>
        <label class="row">${sw(st.block_doh, 'name="block_doh"')} Block encrypted DNS (DoH/DoT) to public resolvers <span class="tag">bridge</span></label>
        <label class="row">${sw(st.block_bypass, 'name="block_bypass"')} Switch off Firefox DoH and iCloud Private Relay via canary domains <span class="tag">both modes</span></label>
        <label>Exempt MACs from DNS enforcement (comma separated, e.g. a work laptop on VPN)<input name="exempt_macs" value="${esc((st.exempt_macs || []).join(', '))}"></label>
        <div class="row"><button class="btn primary">Save</button>${bridge ? `<span class="mut small">Last applied ${ago(st.last_applied)} · Pi ${esc(st.pi_ip)}</span>` : ''}</div></form>`)}
    ${card('Firewall activity (24 h)', `<dl class="kv"><dt>Blocked by app rules</dt><dd><b>${n(b24['blocked-app'] || 0)}</b></dd><dt>Blocked by curfew</dt><dd><b>${n(b24['blocked-curfew'] || 0)}</b></dd>
      <dt>Blocked MAC lookups</dt><dd><b>${n(b24['blocked-mac'] || 0)}</b></dd><dt>Bypass attempts stopped</dt><dd><b>${n(b24['blocked-bypass'] || 0)}</b></dd>
      <dt>MAC blocks active now</dt><dd><b>${n(st.active_blocks?.length || 0)}</b> of ${mbs.length}</dd>
      ${bridge ? Object.entries(st.counters || {}).map(([k, c]) => `<dt>nft ${esc(k)}</dt><dd>${n(c)} packets</dd>`).join('') : ''}</dl>`)}
  </div>
  <div class="card"><div class="tabs"><a data-tab="apps" class="${tab === 'apps' ? 'active' : ''}">App control per device</a><a data-tab="mac" class="${tab === 'mac' ? 'active' : ''}">MAC address blocking (${mbs.length})</a></div><div id="fwTab"></div></div>`;
  $$('[data-tab]', v).forEach(a => a.onclick = () => { location.hash = '#/firewall/' + a.dataset.tab; });
  $$('[data-mode]', v).forEach(a => a.onclick = () => {
    if (a.dataset.mode === st.mode) return;
    if (a.dataset.mode === 'bridge') confirmBox('Switch to <b>Bridge mode</b>? This needs the Pi wired in-line with a second Ethernet port and the bridge created by <code>tools/setup-bridge.sh</code> (see README). If the bridge does not exist yet, the rules simply stay inactive.', async () => { await post('/api/firewall/settings', { mode: 'bridge' }); route(); }, 'Use bridge mode');
    else act(() => post('/api/firewall/settings', { mode: 'dns' }), 'DNS mode: in-line rules removed').then(route);
  });
  $('#fwf').onsubmit = e => { e.preventDefault(); const f = formData(e.target); act(() => post('/api/firewall/settings', f), 'Firewall settings saved').then(route); };
  const box = $('#fwTab');
  if (tab === 'mac') return macTab(box, mbs);
  appMatrix(box, fw);
};
function macTab(box, mbs) {
  box.innerHTML = `<div class="row" style="margin-bottom:12px"><button class="btn primary" id="mbAdd">+ Block a MAC address</button><span class="mut small">Cuts a device off the internet completely, always or on a schedule (e.g. every night after 22:00).</span></div>
    ${table([{ t: 'On', f: r => sw(r.enabled, `data-mben="${r.id}"`) },
      { t: 'MAC address', cls: 'nowrap', f: r => `<b>${esc(r.mac)}</b>` },
      { t: 'Device', f: r => `${esc(r.name || '')}${r.device ? `<br><span class="mut small">${esc(r.device.ip)} · ${esc(r.device.hostname || '')}</span>` : '<br><span class="mut small">not seen on the network</span>'}` },
      { t: 'When', f: r => r.scheduled ? schedText(r) : '<span class="tag red">always</span>' },
      { t: 'Now', f: r => r.active ? '<span class="tag red">BLOCKED</span>' : r.enabled ? '<span class="tag grn">online allowed</span>' : '<span class="tag">disabled</span>' },
      { t: 'Note', cls: 'small mut', f: r => esc(r.comment) },
      { t: '', cls: 'nowrap num', f: r => `<button class="btn sm" data-mbed="${r.id}">Edit</button> <button class="btn sm ok" data-mbdel="${r.id}">Unblock</button>` }], mbs, 'No MAC addresses blocked')}`;
  $('#mbAdd').onclick = () => macBlockForm({});
  $$('[data-mben]').forEach(i => i.onchange = () => act(() => patch('/api/macblocks/' + i.dataset.mben, { enabled: i.checked }), 'Saved').then(route));
  $$('[data-mbdel]').forEach(b => b.onclick = () => act(() => del('/api/macblocks/' + b.dataset.mbdel), 'MAC unblocked').then(route));
  $$('[data-mbed]').forEach(b => b.onclick = () => macBlockForm(mbs.find(x => x.id == b.dataset.mbed)));
}
function macBlockForm(m) {
  const devs = S.devices.filter(d => d.mac);
  const f = modal(m.id ? 'Edit MAC block' : 'Block a MAC address from the internet', `
    <label>Pick a known device<select id="mbPick"><option value="">or type a MAC below…</option>${devs.map(d => `<option value="${esc(d.mac)}" data-n="${esc(devName(d))}" ${d.mac === m.mac ? 'selected' : ''}>${esc(devName(d))} · ${esc(d.ip)} · ${esc(d.mac)}</option>`).join('')}</select></label>
    <label>MAC address<input name="mac" required value="${esc(m.mac || '')}" placeholder="aa:bb:cc:dd:ee:ff"></label>
    <label>Name<input name="name" value="${esc(m.name || '')}" placeholder="e.g. Omar PS5"></label>
    <label class="row">${sw(m.scheduled, 'name="scheduled" id="mbSc"')} Only at certain times (otherwise blocked always)</label>
    <div id="mbSd" class="stack"><div class="days">${DAYS.map((d, i) => `<label><input type="checkbox" name="days[]" value="${i}" ${(m.days ?? '0123456').includes(i) ? 'checked' : ''}>${d}</label>`).join('')}</div>
    <div class="row"><label>From<input type="time" name="start" value="${m.start || '22:00'}"></label><label>To<input type="time" name="end" value="${m.end || '06:00'}"></label></div></div>
    <label>Note<input name="comment" value="${esc(m.comment || '')}"></label>
    <p class="mut small">DNS mode: the device gets no name lookups. Bridge mode: every packet from and to this MAC is dropped. Phones with a private Wi-Fi address use a different MAC per network: block the address shown on the Network page.</p>`,
    m.id ? 'Save' : 'Block', async x => {
      const b = { mac: x.mac, name: x.name, comment: x.comment, scheduled: x.scheduled, days: x.days.join(''), start: x.start, end: x.end };
      if (m.id) await patch('/api/macblocks/' + m.id, b); else await post('/api/macblocks', b);
      toast(x.scheduled ? `MAC ${x.mac} will be blocked ${x.start}-${x.end}` : `MAC ${x.mac} blocked`); route();
    });
  $('#mbPick').onchange = e => { if (e.target.value) { f.mac.value = e.target.value; if (!f.name.value) f.name.value = e.target.selectedOptions[0].dataset.n; } };
  const sync = () => $('#mbSd').classList.toggle('hidden', !$('#mbSc').checked); $('#mbSc').onchange = sync; sync();
}
function appMatrix(box, fw) {
  const cols = [{ id: 0, name: 'All devices', ip: '' }, ...fw.clients];
  const rule = (cid, app) => (fw.rules[cid] || {})[app] || '';
  const cf = cid => fw.curfews[cid] || null;
  const cats = fw.category_order || Object.keys(fw.categories);
  const cell = (c, a) => {
    const own = rule(c.id, a.id), inh = c.id ? rule(0, a.id) : '';
    const m = own || inh, [ic, label, cls] = MODES[m];
    return `<td class="num"><button class="btn sm ${cls ? 'tag ' + cls : ''}" style="min-width:74px;${!own && inh ? 'opacity:.45;border-style:dashed' : ''}" data-cell="${c.id}|${a.id}" data-m="${own}" title="${own ? label : inh ? 'inherited from All devices: ' + label : 'not set'}">${ic} ${m ? label : ''}</button></td>`;
  };
  box.innerHTML = `<p class="help">Choose, for every device, which apps may run. Click a cell to cycle: <b>· not set</b> → <span class="tag red">✕ Block</span> → <span class="tag amb">⏰ Curfew</span> (blocked during the device's curfew, e.g. after 22:00) → <span class="tag grn">✓ Allow</span> (always allowed, even if a group schedule blocks it).
    The <b>All devices</b> column is the default; faded cells show what a device inherits. Click a ⏰ time to change a device's curfew.${fw.clients.length ? '' : ' <b>Configure devices on the Network page first to give each its own column.</b>'}</p>
    <div class="scroll" style="max-height:none;overflow-x:auto"><table class="matrix"><thead><tr><th>App</th>${cols.map(c => `<th class="num" style="min-width:96px">${esc(c.name)}<br><span class="mut small">${esc(c.ip || '')}</span><br><a class="small" data-curf="${c.id}">⏰ ${esc(curfewText(cf(c.id)) || (c.id ? 'inherits ' + curfewText(cf(0)) : 'set curfew'))}</a></th>`).join('')}</tr></thead>
    <tbody>${cats.map(cat => `<tr><td colspan="${cols.length + 1}" style="background:var(--hov)"><b>${esc(fw.categories[cat])}</b>
      <span class="mut small" style="margin-left:8px">set all for</span> <select data-bulkdev="${cat}" style="padding:2px 6px">${cols.map(c => `<option value="${c.id}">${esc(c.name)}</option>`).join('')}</select>
      <select data-bulk="${cat}" style="padding:2px 6px"><option value="">choose…</option><option value="block">✕ Block</option><option value="curfew">⏰ Curfew</option><option value="allow">✓ Allow</option><option value="clear">· Clear</option></select></td></tr>` +
      fw.apps.filter(a => a.category === cat).map(a => `<tr><td title="${esc(a.domains.join(', '))}"><b>${esc(a.name)}</b></td>${cols.map(c => cell(c, a)).join('')}</tr>`).join('')).join('')}</tbody></table></div>`;
  $$('[data-cell]', box).forEach(b => b.onclick = async () => {
    const [cid, app] = b.dataset.cell.split('|'); const next = NEXT_MODE[b.dataset.m];
    await act(() => post('/api/appfw/rule', { client_id: +cid, app, mode: next }));
    fw.rules[cid] = fw.rules[cid] || {}; if (next) fw.rules[cid][app] = next; else delete fw.rules[cid][app];
    appMatrix(box, fw);
  });
  $$('[data-bulk]', box).forEach(sel => sel.onchange = async () => {
    const cat = sel.dataset.bulk, cid = +$(`[data-bulkdev="${cat}"]`, box).value, mode = sel.value === 'clear' ? '' : sel.value;
    if (!sel.value) return;
    await act(() => post('/api/appfw/rule', { client_id: cid, category: cat, mode }), 'Updated ' + fw.categories[cat]);
    fw.apps.filter(a => a.category === cat).forEach(a => { fw.rules[cid] = fw.rules[cid] || {}; if (mode) fw.rules[cid][a.id] = mode; else delete fw.rules[cid][a.id]; });
    appMatrix(box, fw);
  });
  $$('[data-curf]', box).forEach(a => a.onclick = () => {
    const cid = +a.dataset.curf, c = cf(cid) || cf(0) || { start: '22:00', end: '06:00', days: '0123456' };
    const name = cols.find(x => x.id === cid).name;
    modal(`Curfew for ${name}`, `<p class="mut small">Apps set to ⏰ Curfew are blocked on this device during this window. Windows can cross midnight (22:00 → 06:00).</p>
      <div class="days">${DAYS.map((d, i) => `<label><input type="checkbox" name="days[]" value="${i}" ${c.days.includes(i) ? 'checked' : ''}>${d}</label>`).join('')}</div>
      <div class="row"><label>From<input type="time" name="start" value="${c.start}"></label><label>To<input type="time" name="end" value="${c.end}"></label></div>
      ${cid ? `<label class="row">${sw(!fw.curfews[cid], 'name="inherit"')} Use the All devices curfew (${esc(curfewText(cf(0)))})</label>` : ''}`, 'Save', async f => {
      await post('/api/appfw/curfew', { client_id: cid, start: f.start, end: f.end, days: f.days.join(''), inherit: f.inherit });
      toast('Curfew saved'); route();
    });
  });
}

/* ---------------- Groups ---------------- */
PAGES.groups = async v => {
  v.innerHTML = card('Add a group', `<form class="form" id="gf"><label class="grow">Name<input name="name" required placeholder="Kids"></label><label class="grow">Description<input name="description"></label><button class="btn primary">Add group</button></form>
    <p class="help" style="margin-top:10px">Groups let you give devices different protection: e.g. Kids (adlists + AI + bedtime), Parents (ads only), Guests, IoT (strict). Devices not in any group belong to Default.</p>`) +
    card('Groups', table([
      { t: 'Enabled', f: g => sw(g.enabled, `data-gk="enabled" data-g="${g.id}"`) }, { t: 'Name', f: g => `<b>${esc(g.name)}</b>${g.id === 0 ? ' <span class="tag">built-in</span>' : ''}<br><span class="mut small">${esc(g.description)}</span>` },
      { t: 'Use adlists', f: g => sw(g.use_gravity, `data-gk="use_gravity" data-g="${g.id}"`) }, { t: 'Use AI blocking', f: g => sw(g.use_learned, `data-gk="use_learned" data-g="${g.id}"`) },
      { t: 'Clients', cls: 'num', f: g => g.clients }, { t: 'Rules', cls: 'num', f: g => g.rules },
      { t: '', cls: 'nowrap num', f: g => `<button class="btn sm" data-gren="${g.id}">Rename</button> ${g.id ? `<button class="btn sm danger" data-gdel="${g.id}">Delete</button>` : ''}` }], S.groups));
  $('#gf').onsubmit = e => { e.preventDefault(); act(() => post('/api/groups', formData(e.target)), 'Group added').then(route); };
  $$('[data-gk]').forEach(i => i.onchange = () => act(() => patch('/api/groups/' + i.dataset.g, { [i.dataset.gk]: i.checked }), 'Saved'));
  $$('[data-gdel]').forEach(b => b.onclick = () => confirmBox('Delete this group? Its schedules are removed and its devices fall back to Default.', async () => { await del('/api/groups/' + b.dataset.gdel); route(); }, 'Delete'));
  $$('[data-gren]').forEach(b => b.onclick = () => { const g = S.groups.find(x => x.id == b.dataset.gren);
    modal('Edit group', `<label>Name<input name="name" value="${esc(g.name)}"></label><label>Description<input name="description" value="${esc(g.description)}"></label>`, 'Save', async f => { await patch('/api/groups/' + g.id, f); route(); }); });
};

/* ---------------- Clients ---------------- */
PAGES.clients = async v => {
  const clients = await get('/api/clients');
  v.innerHTML = card('Add a client', `<form class="form" id="cf"><label>Known device<select id="cpick"><option value="">type below…</option>${S.devices.map(d => `<option value="${esc(d.mac || d.ip)}" data-n="${esc(d.hostname || '')}">${esc(devName(d))} · ${esc(d.ip)}${d.mac ? ' · ' + esc(d.mac) : ''}</option>`).join('')}</select></label>
      <label class="grow">IP or MAC<input name="ident" required placeholder="192.168.1.50 or aa:bb:cc:dd:ee:ff"></label><label class="grow">Name<input name="name"></label><button class="btn primary">Add client</button>
      <div style="width:100%"><span class="mut small">Groups:</span> ${groupChecks([0])}</div></form>
      <p class="help" style="margin-top:10px">MAC is the best identity (stays the same when the IP changes). Use IP for devices behind another router.</p>`) +
    card('Configured clients', table([
      { t: 'Name', f: c => `<b>${esc(c.name)}</b><br><span class="mut small">${esc(c.comment)}</span>` }, { t: 'Identity', cls: 'small', f: c => esc(c.ident) },
      { t: 'Device', cls: 'small', f: c => c.device ? `<a href="#/device/${encodeURIComponent(c.device.ip)}">${esc(c.device.ip)}</a> · ${ago(c.device.last_seen)}` : '<span class="mut">not seen</span>' },
      { t: 'Groups', f: c => groupTags(c.groups.length ? c.groups : [0]) }, { t: 'Blocking', f: c => sw(c.blocking, `data-cb="${c.id}"`) },
      { t: 'Paused', cls: 'small', f: c => c.paused_left_s ? `<span class="tag amb">${dur(c.paused_left_s)}</span>` : '' },
      { t: '', cls: 'nowrap num', f: c => `<button class="btn sm" data-ced="${c.id}">Edit</button> <button class="btn sm danger" data-cdl="${c.id}">Delete</button>` }], clients));
  $('#cpick').onchange = e => { $('#cf [name=ident]').value = e.target.value; $('#cf [name=name]').value = e.target.selectedOptions[0].dataset.n || ''; };
  $('#cf').onsubmit = e => { e.preventDefault(); const f = formData(e.target); act(() => post('/api/clients', { ...f, groups: f.groups.map(Number) }), 'Client added').then(route); };
  $$('[data-cb]').forEach(i => i.onchange = () => act(() => patch('/api/clients/' + i.dataset.cb, { blocking: i.checked }), 'Saved'));
  $$('[data-cdl]').forEach(b => b.onclick = () => confirmBox('Delete this client and its device-only rules?', async () => { await del('/api/clients/' + b.dataset.cdl); route(); }, 'Delete'));
  $$('[data-ced]').forEach(b => b.onclick = () => { const c = clients.find(x => x.id == b.dataset.ced);
    modal('Edit ' + c.name, `<label>Name<input name="name" value="${esc(c.name)}"></label><label>Comment<input name="comment" value="${esc(c.comment)}"></label><label>Groups</label>${groupChecks(c.groups)}
      <label>Pause blocking<select name="pause"><option value="">no change</option><option value="0">resume now</option><option value="15">15 min</option><option value="60">1 hour</option><option value="1440">24 hours</option></select></label>`, 'Save',
      async f => { const b = { name: f.name, comment: f.comment, groups: f.groups.map(Number) }; if (f.pause !== '') b.pause_minutes = +f.pause; await patch('/api/clients/' + c.id, b); route(); }); });
};

/* ---------------- Local DNS ---------------- */
PAGES.localdns = async v => {
  const recs = await get('/api/localdns');
  v.innerHTML = `<div class="grid g2">${card('Add DNS record', `<form class="form" id="lf1"><label class="grow">Domain<input name="name" required placeholder="nas.home"></label><label>Type<select name="type"><option>A</option><option>AAAA</option></select></label><label class="grow">IP address<input name="value" required placeholder="192.168.1.20"></label><button class="btn primary">Add</button></form>`)}
    ${card('Add CNAME record', `<form class="form" id="lf2"><input type="hidden" name="type" value="CNAME"><label class="grow">Domain<input name="name" required placeholder="media.home"></label><label class="grow">Target<input name="value" required placeholder="nas.home"></label><button class="btn primary">Add</button></form>`)}</div>
    ${card('Local records', table([{ t: 'Domain', f: r => `<b>${esc(r.name)}</b>` }, { t: 'Type', f: r => `<span class="tag">${r.type}</span>` }, { t: 'Value', f: r => esc(r.value) }, { t: '', cls: 'num', f: r => `<button class="btn sm danger" data-ldel="${r.id}">Delete</button>` }], recs, 'No local records. Give your NAS, printer or cameras easy names.'))}`;
  ['#lf1', '#lf2'].forEach(s => $(s).onsubmit = e => { e.preventDefault(); act(() => post('/api/localdns', formData(e.target)), 'Record added').then(route); });
  $$('[data-ldel]').forEach(b => b.onclick = () => act(() => del('/api/localdns/' + b.dataset.ldel), 'Deleted').then(route));
};

/* ---------------- Search & simulate ---------------- */
PAGES.search = async (v, q = '') => {
  v.innerHTML = card('Search a domain', `<form class="form" id="sf"><label class="grow">Domain<input name="domain" value="${esc(q)}" required placeholder="ads.example.com"></label><label>Simulate as<select name="client"><option value="">all configured clients</option>${clientOptions('', false)}</select></label><button class="btn primary">Search</button></form>
    <p class="help" style="margin-top:10px">Shows which adlists contain the domain, which rules match, what the AI thinks, and exactly what each device would get.</p>`) + '<div id="sres" class="grid"></div>';
  $('#sf').onsubmit = async e => {
    e.preventDefault(); const f = formData(e.target);
    const r = await act(() => get(`/api/search?domain=${encodeURIComponent(f.domain)}&client=${encodeURIComponent(f.client)}`));
    $('#sres').innerHTML = card('Verdict per device', table([{ t: 'Device', f: x => `${esc(x.name)} <span class="mut small">${esc(x.client)}</span>` },
      { t: 'Result', f: x => x.blocked ? '<span class="tag red">BLOCKED</span>' : '<span class="tag grn">allowed</span>' }, { t: 'Status', f: x => statusTag(x.status) }, { t: 'Reason', cls: 'small mut', f: x => esc(x.reason) }], r.simulation)) +
      `<div class="grid g3">${card('Adlists', r.lists.length ? r.lists.map(l => `<div class="small">#${l.id} <span class="dom">${esc(l.url)}</span><br><span class="mut">matched ${esc(l.match)}</span></div>`).join('<hr style="border-color:var(--line)">') : '<div class="empty">Not on any adlist</div>')}
      ${card('Matching rules', r.rules.length ? table([{ t: 'Rule', f: x => `<span class="dom">${esc(x.domain)}</span>` }, { t: 'Type', f: x => `${x.action} / ${x.kind}` }, { t: 'Device', f: x => x.client_id ? 'yes' : 'no' }], r.rules) : '<div class="empty">No rules match</div>')}
      ${card('AI opinion', `<div class="row">${scoreBadge(r.score)} ${r.protected ? '<span class="tag blu">protected site</span>' : ''} ${r.learned ? `<span class="tag pur">on learned list (${esc(r.learned.source)})</span>` : ''}</div><div class="row" style="margin-top:8px">${r.reasons.map(x => `<span class="tag pur">${esc(x)}</span>`).join(' ')}</div>${r.services.length ? `<p class="small">Part of service: <b>${r.services.join(', ')}</b></p>` : ''}
        <div class="row" style="margin-top:12px"><button class="btn sm danger" data-deny="${esc(r.domain)}">Block…</button><button class="btn sm ok" data-allow="${esc(r.domain)}">Allow…</button></div>`)}</div>`;
    bindTopActions($('#sres'));
  };
  if (q) $('#sf').requestSubmit();
};

/* ---------------- Audit ---------------- */
PAGES.audit = async v => {
  const rows = await get('/api/audit?limit=500');
  v.innerHTML = card('Audit log: who changed what', `<div class="scroll" style="max-height:none">${table([{ t: 'Time', cls: 'nowrap small', f: r => tstr(r.ts) }, { t: 'User', f: r => esc(r.user) }, { t: 'From', cls: 'small', f: r => esc(r.ip) },
    { t: 'Action', f: r => `<span class="tag ${r.action === 'login' && r.detail === 'FAILED' ? 'red' : ''}">${esc(r.action)}</span>` }, { t: 'Detail', cls: 'small mut dom', f: r => esc(r.detail) }], rows)}</div>`);
};

/* ---------------- Teleporter ---------------- */
PAGES.teleporter = async v => {
  v.innerHTML = `<div class="grid g2">${card('Export', `<p class="help">Downloads groups, clients, rules, adlists, schedules, local DNS, AI-learned domains, your AI corrections and settings as one JSON file.</p><a class="btn primary" href="/api/teleporter/export" download>Download backup</a>`)}
    ${card('Import', `<p class="help">Restores a backup. This replaces the current configuration.</p><form class="form" id="tf"><input type="file" accept=".json,application/json" name="file" required><button class="btn danger">Restore</button></form>`)}</div>`;
  $('#tf').onsubmit = e => { e.preventDefault(); const file = e.target.file.files[0];
    confirmBox(`Replace the current configuration with <b>${esc(file.name)}</b>?`, async () => { const data = JSON.parse(await file.text()); await post('/api/teleporter/import', data); toast('Backup restored'); route(); }, 'Restore'); };
};

/* ---------------- Settings ---------------- */
PAGES.settings = async v => {
  const s = await get('/api/settings'); const x = s.values;
  v.innerHTML = `<div class="grid g2">
    ${card('DNS', `<form class="stack" id="sd"><label>Upstream DNS servers (comma separated, ip or ip#port)<input name="upstreams" value="${esc(x.upstreams.join(', '))}"></label>
      <div class="row"><button type="button" class="btn sm" data-up="1.1.1.1, 1.0.0.1">Cloudflare</button><button type="button" class="btn sm" data-up="9.9.9.9, 149.112.112.112">Quad9</button><button type="button" class="btn sm" data-up="8.8.8.8, 8.8.4.4">Google</button><button type="button" class="btn sm" data-up="1.1.1.3, 1.0.0.3">Cloudflare Family</button><button type="button" class="btn sm" data-up="127.0.0.1#5335">Local Unbound</button></div>
      <label>Blocking reply<select name="block_mode"><option value="null" ${x.block_mode === 'null' ? 'selected' : ''}>0.0.0.0 / :: (recommended)</option><option value="nxdomain" ${x.block_mode === 'nxdomain' ? 'selected' : ''}>NXDOMAIN</option></select></label>
      <div class="row"><label>Blocked TTL (s)<input type="number" name="blocked_ttl" value="${x.blocked_ttl}" style="width:110px"></label><label>Upstream timeout (s)<input type="number" step="0.1" name="upstream_timeout" value="${x.upstream_timeout}" style="width:110px"></label></div>
      <button class="btn primary">Save DNS settings</button></form>`)}
    ${card('Privacy & logging', `<form class="stack" id="sp"><label>Privacy level<select name="privacy_level">${[[0, 'Show everything'], [1, 'Hide domains'], [2, 'Hide domains and clients'], [3, 'Anonymous: no query log']].map(([k, l]) => `<option value="${k}" ${x.privacy_level == k ? 'selected' : ''}>${k}: ${l}</option>`).join('')}</select></label>
      <label>Keep query log for (days)<input type="number" name="log_retention_days" value="${x.log_retention_days}" min="1" max="365"></label>
      <label>Daily adlist update + AI retrain at<input type="time" name="update_time" value="${x.update_time}"></label>
      <label>Front-panel button pause (minutes)<input type="number" name="pause_minutes" value="${x.pause_minutes}"></label>
      <button class="btn primary">Save</button></form>`)}
    ${card('Admin password', `<form class="stack" id="spw">${s.default_password ? '<div class="alert danger" style="margin:0">You are using the default password.</div>' : ''}<label>Current password<input type="password" name="current" required></label><label>New password (min 8)<input type="password" name="new" required minlength="8"></label><label>Repeat<input type="password" name="new2" required></label><button class="btn primary">Change password</button></form>`)}
    ${card('Point your network here', `<ol class="small" style="line-height:1.8;margin:0;padding-left:18px"><li>Give the Pi a fixed IP (see README).</li><li>Router → LAN / DHCP settings → <b>Primary DNS = this Pi's IP</b>.</li><li>Leave secondary DNS empty, or ads leak through.</li><li>Turn off "Secure DNS / DNS over HTTPS" in browsers, or devices bypass the Pi.</li><li>Reconnect devices; they appear on the Network page.</li></ol>`)}</div>`;
  $$('[data-up]').forEach(b => b.onclick = () => { $('#sd [name=upstreams]').value = b.dataset.up; });
  $('#sd').onsubmit = e => { e.preventDefault(); const f = formData(e.target); act(() => post('/api/settings', { upstreams: f.upstreams, block_mode: f.block_mode, blocked_ttl: +f.blocked_ttl, upstream_timeout: +f.upstream_timeout }), 'DNS settings saved'); };
  $('#sp').onsubmit = e => { e.preventDefault(); const f = formData(e.target); act(() => post('/api/settings', { privacy_level: +f.privacy_level, log_retention_days: +f.log_retention_days, update_time: f.update_time, pause_minutes: +f.pause_minutes }), 'Saved'); };
  $('#spw').onsubmit = e => { e.preventDefault(); const f = formData(e.target); if (f.new !== f.new2) return toast('Passwords do not match', true); act(() => post('/api/settings/password', f), 'Password changed').then(() => { e.target.reset(); pollMessages(); }); };
};

/* ---------------- System ---------------- */
PAGES.system = async v => {
  const s = await get('/api/system');
  const gauge = (val, max, warn) => `<div class="gauge"><div class="bar ${val / max > warn ? 'red' : ''}"><div style="width:${Math.min(100, 100 * val / max)}%"></div></div><span class="small nowrap">${Math.round(100 * val / max)}%</span></div>`;
  v.innerHTML = `<div class="grid g3">
    ${card('Raspberry Pi', `<dl class="kv"><dt>Model</dt><dd>${esc(s.model)}</dd><dt>Hostname</dt><dd>${esc(s.hostname)}</dd><dt>OS</dt><dd>${esc(s.os)}</dd><dt>Kernel</dt><dd>${esc(s.kernel)}</dd>
      <dt>CPU temp</dt><dd>${s.cpu_temp_c != null ? `<b style="color:${s.cpu_temp_c > 75 ? 'var(--red)' : s.cpu_temp_c > 60 ? 'var(--amb)' : 'var(--acc)'}">${s.cpu_temp_c} °C</b>` : 'n/a'}</dd><dt>Fan</dt><dd>${s.fan_rpm != null ? n(s.fan_rpm) + ' rpm' : 'n/a'}</dd>
      <dt>Load (1/5/15)</dt><dd>${s.load.join(' / ')} <span class="mut small">${s.cpu_count} cores</span></dd><dt>Uptime</dt><dd>${dur(s.uptime_s)}</dd></dl>`)}
    ${card('Resources', `<dl class="kv"><dt>Memory</dt><dd>${bytes(s.mem_total - s.mem_available)} / ${bytes(s.mem_total)}${gauge(s.mem_total - s.mem_available, s.mem_total, .85)}</dd>
      <dt>Disk</dt><dd>${bytes(s.disk_used)} / ${bytes(s.disk_total)}${gauge(s.disk_used, s.disk_total, .9)}</dd><dt>Database</dt><dd>${bytes(s.db_size)} · ${n(s.queries_logged)} queries</dd></dl>`)}
    ${card('Smart PieHOLE', `<dl class="kv"><dt>Version</dt><dd>${esc(s.version)}</dd><dt>Service uptime</dt><dd>${dur(s.service_uptime_s)}</dd><dt>Adlists updated</dt><dd>${ago(s.gravity_updated)}</dd><dt>AI trained</dt><dd>${ago(s.model_trained)}</dd>
      <dt>Gateway</dt><dd>${esc(s.gateway || 'n/a')}</dd><dt>Python</dt><dd>${esc(s.python)}</dd></dl>`)}</div>
    <div class="grid g2">${card('DNS engine', `<dl class="kv"><dt>Queries since start</dt><dd>${n(s.engine.queries)}</dd><dt>Blocked since start</dt><dd>${n(s.engine.blocked)}</dd><dt>Cache hits</dt><dd>${n(s.engine.cache_hits)} (${pct(s.engine.cache_hits || 0, s.engine.queries || 0)})</dd>
      <dt>Cache entries</dt><dd>${n(s.cache_entries)}</dd><dt>Learned since start</dt><dd>${n(s.engine.learned)}</dd></dl>`)}
      ${card('Upstream servers', table([{ t: 'Server', f: u => esc(u) }, { t: 'Avg latency', cls: 'num', f: u => s.upstream_ms[u] != null ? s.upstream_ms[u] + ' ms' : '-' }, { t: 'Failures', cls: 'num', f: u => n(s.upstream_fail[u] || 0) }], s.upstreams))}</div>
    ${card('Actions', `<div class="row"><button class="btn" data-a="flush_cache">Flush DNS cache</button><button class="btn danger" data-a="flush_log">Flush query log</button><button class="btn" data-a="restart">Restart Smart PieHOLE</button><button class="btn danger" data-a="reboot">Reboot Pi</button><button class="btn danger" data-a="poweroff">Power off Pi</button></div>`)}`;
  $$('[data-a]').forEach(b => b.onclick = () => confirmBox(`Run "${b.textContent}"?`, async () => { await post('/api/system/action', { action: b.dataset.a }); toast('Done: ' + b.textContent); if (b.dataset.a === 'restart') setTimeout(() => location.reload(), 6000); }, b.textContent));
  every(10000, () => route());
};

/* ---------------- boot ---------------- */
function showLogin() { $('#app').classList.add('hidden'); $('#login').classList.remove('hidden'); }
async function start() {
  $('#login').classList.add('hidden'); $('#app').classList.remove('hidden');
  renderNav(); pollStatus(); pollMessages(); setInterval(pollStatus, 5000); setInterval(pollMessages, 60000);
  window.onhashchange = route; route();
}
$('#loginForm').onsubmit = async e => {
  e.preventDefault(); $('#loginErr').textContent = '';
  try { await post('/api/auth/login', formData(e.target)); start(); } catch (err) { $('#loginErr').textContent = err.message; }
};
$('#logoutBtn').onclick = async () => { await post('/api/auth/logout'); location.reload(); };
$('#menuBtn').onclick = () => $('#sidebar').classList.toggle('open');
$('#themeBtn').onclick = () => { const t = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'; document.documentElement.dataset.theme = t; try { localStorage.setItem('theme', t); } catch (e) { } route(); };
try { document.documentElement.dataset.theme = localStorage.getItem('theme') || 'dark'; } catch (e) { }
$('#blockBtn').onclick = e => { e.stopPropagation(); $('#blockDrop').classList.toggle('open'); };
document.addEventListener('click', () => $('#blockDrop').classList.remove('open'));
$$('#blockDrop [data-sec]').forEach(a => a.onclick = () => act(() => post('/api/blocking', { seconds: +a.dataset.sec }), +a.dataset.sec ? 'Blocking disabled' : 'Blocking enabled').then(() => { pollStatus(); pollMessages(); }));
$('#learnBtn').onclick = () => act(() => post('/api/learning', { enabled: !S.status.learning })).then(pollStatus);
$('#modal').onclick = e => { if (e.target.id === 'modal' || e.target.hasAttribute('data-close')) closeModal(); };
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });
get('/api/auth/status').then(r => r.user ? start() : showLogin()).catch(showLogin);
