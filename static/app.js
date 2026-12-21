/* AST-IP NetProbe portal - vanilla JS, no external dependencies (works offline).
 * Copyright (c) 2026 AST-IP Solutions Inc. All rights reserved. Proprietary and confidential. */
'use strict';

// ------------------------------------------------------------------ helpers
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = (v, d = 2) => v === null || v === undefined || v === '' || Number.isNaN(v) ? '–' : (typeof v === 'number' ? (Math.abs(v) >= 1000 ? v.toLocaleString(undefined, { maximumFractionDigits: 0 }) : +v.toFixed(d)) : esc(v));
const fmtTime = ts => new Date(ts * 1000).toLocaleString();
const fmtMbps = v => v === null || v === undefined ? '–' : v >= 1000 ? (v / 1000).toFixed(2) + ' Gbit/s' : (+v).toFixed(2) + ' Mbit/s';
const STATUS_ICON = { pass: '✓', warn: '!', fail: '✕', error: '✕', running: '●' };
const chip = s => `<span class="chip ${esc(s)}">${STATUS_ICON[s] || '•'} ${esc(String(s).toUpperCase())}</span>`;
const mosCell = m => m == null ? '–' : `${m >= 4 ? '✓' : m >= 3.6 ? '!' : '✕'} ${(+m).toFixed(2)}`;
const tile = (k, v, unit = '') => `<div class="tile"><div class="k">${esc(k)}</div><div class="v">${v}${unit ? `<small>${esc(unit)}</small>` : ''}</div></div>`;
const kv = obj => `<table class="kv">${Object.entries(obj || {}).filter(([, v]) => v !== null && v !== undefined && v !== '').map(([k, v]) =>
  `<tr><td>${esc(k)}</td><td class="mono">${esc(typeof v === 'object' ? JSON.stringify(v) : v)}</td></tr>`).join('')}</table>`;

async function api(path, opts = {}) {
  const init = { headers: { 'Content-Type': 'application/json' }, ...opts };
  if (init.body && typeof init.body !== 'string') init.body = JSON.stringify(init.body);
  const r = await fetch(path, init);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

const DSCP = [['0', 'CS0 / BE (0)'], ['8', 'CS1 scavenger (8)'], ['10', 'AF11 (10)'], ['12', 'AF12 (12)'], ['14', 'AF13 (14)'], ['16', 'CS2 (16)'],
  ['18', 'AF21 (18)'], ['20', 'AF22 (20)'], ['24', 'CS3 signaling (24)'], ['26', 'AF31 (26)'], ['28', 'AF32 (28)'], ['32', 'CS4 (32)'],
  ['34', 'AF41 video (34)'], ['36', 'AF42 (36)'], ['40', 'CS5 (40)'], ['46', 'EF voice (46)'], ['48', 'CS6 net-control (48)'], ['56', 'CS7 (56)']];
const DSCP_NAME = Object.fromEntries(DSCP.map(([v, l]) => [v, l.replace(/\s*\(\d+\)$/, '')]));

let INFO = {};
let AGENTS = [];

// ------------------------------------------------------------------ tooltip
const tip = $('#tooltip');
function showTip(e, html) { tip.innerHTML = html; tip.hidden = false; moveTip(e); }
function moveTip(e) {
  const w = tip.offsetWidth, h = tip.offsetHeight;
  let x = e.clientX + 14, y = e.clientY + 14;
  if (x + w > innerWidth - 8) x = e.clientX - w - 14;
  if (y + h > innerHeight - 8) y = e.clientY - h - 14;
  tip.style.left = x + 'px'; tip.style.top = y + 'px';
}
function hideTip() { tip.hidden = true; }

// ------------------------------------------------------------------ forms
function fieldHtml(f) {
  const id = 'f_' + f.name + '_' + Math.random().toString(36).slice(2, 7);
  let input;
  const val = f.value ?? '';
  if (f.type === 'select') {
    input = `<select id="${id}" name="${f.name}">${f.options.map(o => {
      const [v, l] = Array.isArray(o) ? o : [o, o];
      return `<option value="${esc(v)}" ${String(v) === String(val) ? 'selected' : ''}>${esc(l)}</option>`;
    }).join('')}</select>`;
  } else if (f.type === 'textarea') {
    input = `<textarea id="${id}" name="${f.name}" placeholder="${esc(f.placeholder || '')}">${esc(val)}</textarea>`;
  } else if (f.type === 'note') {
    return `<div class="field" data-f="${f.name}">${f.html}</div>`;
  } else if (f.type === 'checkbox') {
    return `<div class="field" data-f="${f.name}"><label class="inline"><input type="checkbox" name="${f.name}" ${val ? 'checked' : ''}> ${esc(f.label)}</label>${f.help ? `<div class="help">${esc(f.help)}</div>` : ''}</div>`;
  } else if (f.type === 'multi') {
    input = `<div class="checks">${f.options.map(([v, l]) => `<label><input type="checkbox" name="${f.name}" value="${esc(v)}" ${(val || []).map(String).includes(String(v)) ? 'checked' : ''}>${esc(l)}</label>`).join('')}</div>`;
  } else {
    input = `<input id="${id}" name="${f.name}" type="${f.type === 'password' ? 'password' : f.type === 'number' ? 'number' : 'text'}" value="${esc(val)}" placeholder="${esc(f.placeholder || '')}" ${f.step ? `step="${f.step}"` : ''} ${f.required ? 'required' : ''} autocomplete="off">`;
  }
  return `<div class="field" data-f="${f.name}"><label for="${id}">${esc(f.label)}</label>${input}${f.help ? `<div class="help">${esc(f.help)}</div>` : ''}</div>`;
}

function buildForm(el, fields, onSubmit, submitLabel = 'Run test') {
  el.innerHTML = `<form class="form">${fields.map(f => Array.isArray(f) ? `<div class="row2">${f.map(fieldHtml).join('')}</div>` : fieldHtml(f)).join('')}
    <div class="actions"><button class="btn primary" type="submit">▶ ${esc(submitLabel)}</button></div></form>`;
  const flat = fields.flat();
  const form = $('form', el);
  const values = () => {
    const v = {};
    for (const f of flat) {
      if (f.type === 'multi') { v[f.name] = $$(`[name="${f.name}"]:checked`, form).map(x => f.strings ? x.value : Number(x.value)); continue; }
      const i = form.elements[f.name];
      if (!i) continue;
      v[f.name] = f.type === 'checkbox' ? i.checked : f.type === 'number' ? Number(i.value) : i.value.trim();
    }
    return v;
  };
  const update = () => { const v = values(); flat.forEach(f => { if (f.show) $(`[data-f="${f.name}"]`, form).hidden = !f.show(v); }); };
  form.addEventListener('change', update);
  form.addEventListener('submit', e => { e.preventDefault(); onSubmit(values(), form); });
  update();
  return { form, values };
}

/* A test form: optional "Run from" agent picker, Run, and "Schedule as monitor". */
function testForm(formEl, endpoint, fields, outEl, render, prep = v => v, label = 'Run test') {
  const agentField = { name: 'agent', label: 'Run from', type: 'select', value: '',
    options: [['', 'This probe (local)'], ...AGENTS.map(a => [String(a.id), 'Agent: ' + a.name])], show: () => AGENTS.length > 0 };
  const f = buildForm(formEl, [agentField, ...fields], v => runJob('/api/' + endpoint, prep(v), outEl, render), label);
  const b = document.createElement('button');
  b.type = 'button'; b.className = 'btn'; b.textContent = '⏱ Schedule as monitor';
  $('.actions', formEl).appendChild(b);
  b.onclick = () => { if (f.form.reportValidity()) scheduleDialog(endpoint, prep(f.values())); };
  return f;
}

function scheduleDialog(endpoint, payload) {
  const tgt = payload.host || payload.hosts || payload.urls || payload.servers || payload.server || payload.domain || '';
  const name = `${endpoint.replace('service/', '').toUpperCase()} ${tgt}`.trim().slice(0, 60);
  $('#modalBody').innerHTML = `<h2 style="margin-top:0">Schedule as monitor</h2><p class="muted">The test runs automatically on this interval${payload.agent ? ' from the selected agent' : ''}; results feed timelines, reports and alert rules.</p><div data-f></div>`;
  $('#modal').hidden = false;
  buildForm($('[data-f]', $('#modalBody')), [
    { name: 'name', label: 'Monitor name', value: name, required: true },
    { name: 'interval_s', label: 'Interval', type: 'select', value: '300', options: [['60', 'Every minute'], ['300', 'Every 5 minutes'], ['600', 'Every 10 minutes'], ['900', 'Every 15 minutes'], ['1800', 'Every 30 minutes'], ['3600', 'Every hour'], ['21600', 'Every 6 hours'], ['86400', 'Daily']] },
  ], async v => {
    const p = { ...payload }; const agent = p.agent; delete p.agent;
    try {
      await api('/api/monitors', { method: 'POST', body: { name: v.name, endpoint, payload: p, interval_s: Number(v.interval_s), agent_id: agent ? Number(agent) : null } });
      $('#modal').hidden = true; location.hash = '#monitors';
    } catch (e) { alert(e.message); }
  }, 'Create monitor');
}

// ------------------------------------------------------------------ job runner
async function runJob(path, payload, out, render) {
  out.innerHTML = `<div class="card"><div style="display:flex;justify-content:space-between;align-items:center;gap:10px">
    <div>${chip('running')} <span class="muted">starting…</span></div>
    <button class="btn sm danger" data-cancel>Stop</button></div>
    <div class="progress"><div style="width:0"></div></div><div data-live></div>
    <div class="log mono" data-log></div></div>`;
  let job;
  try {
    if (payload instanceof FormData) {
      const r = await fetch(path, { method: 'POST', body: payload });
      job = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(job.error || r.statusText);
    } else job = await api(path, { method: 'POST', body: payload });
  }
  catch (e) { out.innerHTML = `<div class="card">${chip('fail')} ${esc(e.message)}</div>`; return; }
  $('[data-cancel]', out).onclick = () => api(`/api/jobs/${job.job}/cancel`, { method: 'POST' });
  for (;;) {
    await new Promise(r => setTimeout(r, 700));
    let j;
    try { j = await api(`/api/jobs/${job.job}`); } catch (e) { continue; }
    if (j.status === 'running') {
      $('.muted', out).textContent = `running ${Math.round(Date.now() / 1000 - j.started)}s`;
      $('.progress > div', out).style.width = (j.progress.pct ?? 50) + '%';
      const log = $('[data-log]', out); log.textContent = j.log.join('\n'); log.scrollTop = 1e9;
      if (render && Object.keys(j.progress).length) { try { render($('[data-live]', out), j, true); } catch (e) { console.error(e); } }
      continue;
    }
    out.innerHTML = `<div class="card"><div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap">
      <div>${chip(j.status)} <b>${esc(j.kind)} / ${esc(j.subtype)}</b> <span class="muted">→ ${esc(j.target)} · ${(j.finished - j.started).toFixed(1)}s · result #${j.result_id}</span></div></div>
      ${j.error ? `<div class="hint">${esc(j.error)}</div>` : ''}<div data-res></div>
      ${j.result_id ? aiBox(j.result_id) : ''}
      <details><summary>Log</summary><div class="log mono">${esc(j.log.join('\n'))}</div></details></div>`;
    if (!j.error) renderResult(j.kind, j.subtype, j.summary, j.data, $('[data-res]', out));
    bindAiBox(out);
    refreshSide();
    return j;
  }
}

// ------------------------------------------------------------------ charts (SVG)
function niceStep(max, n = 4) {
  const raw = max / n, p = Math.pow(10, Math.floor(Math.log10(raw || 1))), r = raw / p;
  return (r > 5 ? 10 : r > 2 ? 5 : r > 1 ? 2 : 1) * p;
}
const svgNS = 'http://www.w3.org/2000/svg';

/* series: [{name, color, points:[{x,y,tip}]}] - one y axis, crosshair tooltip */
function lineChart(el, series, o = {}) {
  const W = Math.max(320, el.clientWidth || 640), H = o.height || 220, m = { l: 54, r: 18, t: 14, b: 30 };
  const all = series.flatMap(s => s.points).filter(p => p.y !== null && p.y !== undefined);
  if (!all.length) { el.innerHTML = '<div class="empty">No data yet</div>'; return; }
  let x0 = Math.min(...all.map(p => p.x)), x1 = Math.max(...all.map(p => p.x));
  if (x0 === x1) { x0 -= 1; x1 += 1; }
  const yMaxRaw = Math.max(...all.map(p => p.y)) || 1, step = niceStep(yMaxRaw), yMax = Math.ceil(yMaxRaw / step) * step;
  const X = x => m.l + (x - x0) / (x1 - x0) * (W - m.l - m.r), Y = y => H - m.b - y / yMax * (H - m.t - m.b);
  let g = '';
  for (let v = 0; v <= yMax + 1e-9; v += step)
    g += `<line class="gridline" x1="${m.l}" x2="${W - m.r}" y1="${Y(v)}" y2="${Y(v)}"/><text class="lbl" x="${m.l - 6}" y="${Y(v) + 4}" text-anchor="end">${(o.yFmt || (n => +n.toFixed(2)))(v)}</text>`;
  const nx = Math.min(6, Math.max(2, Math.floor(W / 120)));
  for (let i = 0; i <= nx; i++) { const xv = x0 + (x1 - x0) * i / nx; g += `<text class="lbl" x="${X(xv)}" y="${H - 10}" text-anchor="middle">${esc((o.xFmt || (n => +n.toFixed(1)))(xv))}</text>`; }
  if (o.yLabel) g += `<text class="lbl" x="${m.l}" y="${m.t - 3}">${esc(o.yLabel)}</text>`;
  let paths = '';
  for (const s of series) {
    const pts = s.points.filter(p => p.y !== null && p.y !== undefined);
    if (!pts.length) continue;
    paths += `<path d="${pts.map((p, i) => (i ? 'L' : 'M') + X(p.x).toFixed(1) + ' ' + Y(p.y).toFixed(1)).join('')}" fill="none" stroke="${s.color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>`;
    if (o.markers || pts.length < 40) paths += pts.map(p => `<circle cx="${X(p.x)}" cy="${Y(p.y)}" r="3" fill="${s.color}" stroke="var(--surface)" stroke-width="1.5"/>`).join('');
  }
  const legend = series.length > 1 ? `<div class="legend">${series.map(s => `<span><i style="background:${s.color}"></i>${esc(s.name)}</span>`).join('')}</div>` : '';
  el.innerHTML = `${legend}<div class="chart"><svg viewBox="0 0 ${W} ${H}" height="${H}"><g class="axis">${g}</g>${paths}
    <line data-x stroke="var(--text-2)" stroke-dasharray="3 3" y1="${m.t}" y2="${H - m.b}" visibility="hidden"/><g data-dots></g>
    <rect data-hit x="${m.l}" y="${m.t}" width="${W - m.l - m.r}" height="${H - m.t - m.b}" fill="transparent"/></svg></div>`;
  const svg = $('svg', el), cross = $('[data-x]', svg), dots = $('[data-dots]', svg);
  $('[data-hit]', svg).addEventListener('mousemove', e => {
    const r = svg.getBoundingClientRect(), mx = (e.clientX - r.left) * W / r.width;
    const xv = x0 + (mx - m.l) / (W - m.l - m.r) * (x1 - x0);
    let rows = '', near = null, dh = '';
    for (const s of series) {
      const pts = s.points.filter(p => p.y !== null && p.y !== undefined);
      if (!pts.length) continue;
      const p = pts.reduce((a, b) => Math.abs(b.x - xv) < Math.abs(a.x - xv) ? b : a);
      if (!near || Math.abs(p.x - xv) < Math.abs(near.x - xv)) near = p;
      dh += `<circle cx="${X(p.x)}" cy="${Y(p.y)}" r="5" fill="${s.color}" stroke="var(--surface)" stroke-width="2"/>`;
      rows += `<div>${series.length > 1 ? `<i style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${s.color}"></i> ${esc(s.name)}: ` : ''}<b>${esc((o.yFmt || (n => +n.toFixed(2)))(p.y))}</b> ${esc(o.unit || '')}${p.tip ? ' · ' + esc(p.tip) : ''}</div>`;
    }
    cross.setAttribute('x1', X(near.x)); cross.setAttribute('x2', X(near.x)); cross.setAttribute('visibility', 'visible');
    dots.innerHTML = dh;
    showTip(e, `<div class="muted">${esc((o.xTip || o.xFmt || (n => n))(near.x))}</div>${rows}`);
  });
  $('[data-hit]', svg).addEventListener('mouseleave', () => { cross.setAttribute('visibility', 'hidden'); dots.innerHTML = ''; hideTip(); });
}

/* horizontal bars: items [{label, value, color, tip}] */
function barChart(el, items, o = {}) {
  items = items.filter(i => i.value !== null && i.value !== undefined);
  if (!items.length) { el.innerHTML = '<div class="empty">No data</div>'; return; }
  const W = Math.max(320, el.clientWidth || 640), rowH = 24, m = { l: o.labelW || 150, r: 70, t: 6, b: 22 };
  const H = m.t + m.b + items.length * rowH, maxRaw = Math.max(...items.map(i => i.value)) || 1;
  const step = niceStep(maxRaw), max = Math.ceil(maxRaw / step) * step;
  const X = v => m.l + v / max * (W - m.l - m.r);
  let g = '';
  for (let v = 0; v <= max + 1e-9; v += step) g += `<line class="gridline" x1="${X(v)}" x2="${X(v)}" y1="${m.t}" y2="${H - m.b}"/><text class="lbl" x="${X(v)}" y="${H - 6}" text-anchor="middle">${+v.toFixed(2)}</text>`;
  const bars = items.map((it, i) => {
    const y = m.t + i * rowH + 4, w = Math.max(2, X(it.value) - m.l);
    return `<g data-i="${i}"><rect x="0" y="${y - 4}" width="${W}" height="${rowH}" fill="transparent"/>
      <text class="lbl" x="${m.l - 8}" y="${y + 11}" text-anchor="end">${esc(it.label)}</text>
      <rect x="${m.l}" y="${y}" width="${w}" height="${rowH - 8}" rx="3" fill="${it.color || 'var(--s1)'}"/>
      <text class="lbl" x="${m.l + w + 6}" y="${y + 11}">${+it.value.toFixed(2)} ${esc(o.unit || '')}</text></g>`;
  }).join('');
  el.innerHTML = `<div class="chart"><svg viewBox="0 0 ${W} ${H}" height="${H}"><g class="axis">${g}</g>${bars}</svg></div>`;
  $$('[data-i]', el).forEach(n => {
    const it = items[n.dataset.i];
    n.addEventListener('mousemove', e => showTip(e, it.tip || `${esc(it.label)}: <b>${it.value}</b> ${esc(o.unit || '')}`));
    n.addEventListener('mouseleave', hideTip);
  });
}

// ------------------------------------------------------------------ network maps
function hopColor(h) {
  if (!h.ip) return 'var(--silent)';
  const l = h.effective_loss_pct ?? h.loss_pct;
  if (l >= 50) return 'var(--critical)';
  if (l > 0) return 'var(--warning)';
  return 'var(--good)';
}
function hopTip(h) {
  return `<b>Hop ${h.ttl}</b> ${h.ip ? esc(h.ip) : '<span class="muted">no reply (* * *)</span>'}<br>
    ${h.host ? esc(h.host) + '<br>' : ''}${h.kind ? `<span class="muted">${esc(h.kind)} address</span><br>` : ''}
    ${h.ip ? `loss <b>${h.loss_pct}%</b> · ${h.recv}/${h.sent} replies<br>best ${fmt(h.best)} / avg <b>${fmt(h.avg)}</b> / worst ${fmt(h.worst)} ms<br>stdev ${fmt(h.stdev)} ms` : ''}
    ${h.loss_note ? `<br><span class="muted">${esc(h.loss_note)}</span>` : ''}
    ${h.ips && h.ips.length > 1 ? `<br>ECMP / multiple responders: ${h.ips.map(esc).join(', ')}` : ''}`;
}

/* Per-trace hop map: snake layout from source to destination */
function hopMap(el, hops, summary) {
  const W = Math.max(600, el.clientWidth || 900), colW = 170, perRow = Math.max(2, Math.floor((W - 40) / colW)), rowH = 120;
  const nodes = [{ ttl: 0, ip: summary.source_ip, host: 'this probe', src: true }, ...hops];
  const pos = nodes.map((n, i) => {
    const r = Math.floor(i / perRow), c = i % perRow, col = r % 2 ? perRow - 1 - c : c;
    return { x: 40 + col * colW + colW / 2 - 40, y: 50 + r * rowH };
  });
  const H = 50 + Math.ceil(nodes.length / perRow) * rowH;
  let edges = '', ns = '';
  for (let i = 1; i < nodes.length; i++) {
    const a = pos[i - 1], b = pos[i], silent = !nodes[i].ip || !nodes[i - 1].ip;
    edges += `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${silent ? 'var(--silent)' : 'var(--text-2)'}" stroke-width="2" ${silent ? 'stroke-dasharray="4 4"' : ''}/>`;
  }
  nodes.forEach((n, i) => {
    const p = pos[i], isDest = summary.reached && i === nodes.length - 1;
    const fill = n.src ? 'var(--s1)' : hopColor(n);
    const label = n.src ? 'SRC' : n.ttl;
    ns += `<g data-n="${i}" style="cursor:default">
      ${isDest ? `<circle cx="${p.x}" cy="${p.y}" r="21" fill="none" stroke="var(--s3)" stroke-width="2"/>` : ''}
      <circle cx="${p.x}" cy="${p.y}" r="16" fill="${fill}" stroke="var(--page)" stroke-width="2"/>
      <text x="${p.x}" y="${p.y + 4}" text-anchor="middle" style="font-weight:700;fill:#0b0b0b">${label}</text>
      <text x="${p.x}" y="${p.y + 36}" text-anchor="middle">${esc(n.ip || '* * *')}</text>
      <text class="dim" x="${p.x}" y="${p.y + 50}" text-anchor="middle">${esc((n.host || '').slice(0, 26))}</text>
      ${!n.src && n.ip ? `<text class="dim" x="${p.x}" y="${p.y + 64}" text-anchor="middle">${fmt(n.avg)} ms · ${n.loss_pct}% loss</text>` : ''}
      ${isDest ? `<text x="${p.x}" y="${p.y - 27}" text-anchor="middle" style="fill:var(--s3)">destination</text>` : ''}</g>`;
  });
  el.innerHTML = `<div class="legend"><span><i style="background:var(--s1)"></i>source</span><span><i style="background:var(--good)"></i>✓ no loss</span>
    <span><i style="background:var(--warning)"></i>! some loss</span><span><i style="background:var(--critical)"></i>✕ ≥50% loss</span>
    <span><i style="background:var(--silent)"></i>no reply</span><span><i style="border:2px solid var(--s3)"></i>destination reached</span></div>
    <div class="map"><svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">${edges}${ns}</svg></div>`;
  $$('[data-n]', el).forEach(g => {
    const n = nodes[g.dataset.n];
    g.addEventListener('mousemove', e => showTip(e, n.src ? `<b>Source</b><br>${esc(n.ip)}` : hopTip(n)));
    g.addEventListener('mouseleave', hideTip);
  });
}

/* Merged topology across many traces: columns = hop distance, nodes deduplicated by IP */
function topologyMap(el, traces) {
  const nodes = new Map(), edges = new Map();
  const src = { id: 'src', col: 0, label: 'this probe', ip: traces[0]?.summary?.source_ip || '', traces: new Set(), src: true, loss: [], samples: [] };
  nodes.set('src', src);
  for (const t of traces) {
    let prev = 'src';
    src.traces.add(t.target);
    for (const h of (t.data.hops || [])) {
      const id = h.ip || `silent:${t.target}:${h.ttl}`;
      let n = nodes.get(id);
      if (!n) { n = { id, ip: h.ip, host: h.host, col: h.ttl, traces: new Set(), samples: [], loss: [], kind: h.kind, silent: !h.ip, dest: false }; nodes.set(id, n); }
      n.col = Math.min(n.col, h.ttl);
      n.traces.add(t.target);
      if (h.avg !== null && h.avg !== undefined) n.samples.push(h.avg);
      n.loss.push(h.effective_loss_pct ?? h.loss_pct);
      if (h.ip && h.ip === t.summary.dest_ip && t.summary.reached) { n.dest = true; n.destName = t.target; }
      const ek = prev + '>' + id;
      edges.set(ek, { a: prev, b: id, n: (edges.get(ek)?.n || 0) + 1 });
      prev = id;
    }
  }
  const cols = {};
  for (const n of nodes.values()) (cols[n.col] = cols[n.col] || []).push(n);
  const maxCol = Math.max(...Object.keys(cols).map(Number)), maxRows = Math.max(...Object.values(cols).map(c => c.length));
  const colW = 150, rowH = 74, H = Math.max(240, maxRows * rowH + 60), W = (maxCol + 1) * colW + 120;
  for (const [c, list] of Object.entries(cols)) {
    list.sort((a, b) => [...a.traces][0].localeCompare([...b.traces][0]));
    const off = (H - list.length * rowH) / 2 + rowH / 2;
    list.forEach((n, i) => { n.x = 70 + Number(c) * colW; n.y = off + i * rowH; });
  }
  let es = '';
  for (const e of edges.values()) {
    const a = nodes.get(e.a), b = nodes.get(e.b), mx = (a.x + b.x) / 2, silent = a.silent || b.silent;
    es += `<path d="M${a.x} ${a.y} C${mx} ${a.y} ${mx} ${b.y} ${b.x} ${b.y}" fill="none" stroke="${silent ? 'var(--silent)' : 'var(--text-2)'}" stroke-opacity=".8" stroke-width="${Math.min(6, 1.5 + e.n * 0.5)}" ${silent ? 'stroke-dasharray="4 4"' : ''}/>`;
  }
  let ns = '';
  const list = [...nodes.values()];
  list.forEach((n, i) => {
    const avgLoss = n.loss.length ? n.loss.reduce((a, b) => a + b, 0) / n.loss.length : 0;
    const fill = n.src ? 'var(--s1)' : n.silent ? 'var(--silent)' : avgLoss >= 50 ? 'var(--critical)' : avgLoss > 0 ? 'var(--warning)' : 'var(--good)';
    n.avgLoss = avgLoss;
    ns += `<g data-n="${i}">${n.dest ? `<circle cx="${n.x}" cy="${n.y}" r="17" fill="none" stroke="var(--s3)" stroke-width="2"/>` : ''}
      <circle cx="${n.x}" cy="${n.y}" r="12" fill="${fill}" stroke="var(--page)" stroke-width="2"/>
      <text x="${n.x}" y="${n.y + 28}" text-anchor="middle">${esc(n.src ? 'this probe' : n.ip || '*')}</text>
      <text class="dim" x="${n.x}" y="${n.y + 41}" text-anchor="middle">${esc(n.dest ? n.destName : (n.host || '').slice(0, 22))}</text></g>`;
  });
  el.innerHTML = `<div class="legend"><span><i style="background:var(--s1)"></i>source</span><span><i style="background:var(--good)"></i>✓ no loss</span><span><i style="background:var(--warning)"></i>! some loss</span>
     <span><i style="background:var(--critical)"></i>✕ ≥50% loss</span><span><i style="background:var(--silent)"></i>no reply</span><span><i style="border:2px solid var(--s3)"></i>destination</span><span>line width = number of paths</span></div>
     <div class="map" style="max-height:640px"><svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">${es}${ns}</svg></div>`;
  $$('[data-n]', el).forEach(g => {
    const n = list[g.dataset.n];
    const avg = n.samples.length ? n.samples.reduce((a, b) => a + b, 0) / n.samples.length : null;
    g.addEventListener('mousemove', e => showTip(e, n.src ? `<b>Source (this probe)</b><br>${n.traces.size} traced destination(s)` :
      `<b>${esc(n.ip || 'no reply')}</b>${n.host ? '<br>' + esc(n.host) : ''}<br><span class="muted">hop distance ${n.col}${n.kind ? ' · ' + esc(n.kind) : ''}</span>
       ${avg !== null ? `<br>avg RTT <b>${fmt(avg)}</b> ms · avg loss ${fmt(n.avgLoss, 1)}%` : ''}<br>on path to: ${[...n.traces].map(esc).join(', ')}`));
    g.addEventListener('mouseleave', hideTip);
  });
}

// ------------------------------------------------------------------ result renderers
function renderResult(kind, sub, s, d, el) {
  s = s || {}; d = d || {};
  const R = { perf: renderPerf, qos: renderQos, trace: renderTrace, pcap: renderPcap }[kind] || (kind === 'service' ? SERVICE_RENDER[sub] : null);
  if (!R) { el.innerHTML = kv(s); return; }
  R(el, { summary: s, data: d, status: 'done' }, false);
}

function renderPerf(el, j, live) {
  const s = j.summary || {}, d = live ? j.progress : (j.data || {});
  const iv = d.intervals || [];
  const bidir = s.direction === 'bidir' || iv.some(p => p.up !== undefined);
  let html = '';
  if (!live) {
    html += `<div class="tiles">${tile(s.protocol === 'UDP' ? 'Received rate' : 'Throughput', fmt(s.mbps), 'Mbit/s')}`;
    if (bidir) html += tile('Upload', fmt(s.upload_mbps), 'Mbit/s') + tile('Download', fmt(s.download_mbps), 'Mbit/s');
    html += tile('Min / max interval', `${fmt(s.min_mbps)} / ${fmt(s.max_mbps)}`, 'Mbit/s');
    if (s.protocol === 'UDP') html += tile('Sent rate', fmt(s.sent_mbps), 'Mbit/s') + tile('Loss', fmt(s.loss_pct, 3), '%') + tile('Jitter', fmt(s.jitter_ms, 3), 'ms') + tile('Out of order', fmt(s.out_of_order));
    else html += tile('Retransmits', fmt(s.retransmits)) + (s.rtt_ms !== undefined ? tile('TCP RTT', fmt(s.rtt_ms, 3), 'ms') : '');
    html += tile('Streams', fmt(s.streams)) + (s.ports ? tile('Ports', `<span style="font-size:15px">${esc(s.ports)}</span>`) : '');
    html += tile('DSCP', `${s.dscp ?? 0}`, DSCP_NAME[String(s.dscp ?? 0)] || '') + '</div>';
    if (s.rate_mode === 'flood') html += `<div class="hint">${esc(s.note || 'Flood mode: the received rate is the capacity the path delivered.')}</div>`;
    if (s.error) html += `<div class="hint">${esc(s.error)}</div>`;
    if (s.dscp_seen) html += `<div class="muted">DSCP observed at receiver: ${Object.entries(s.dscp_seen).map(([k, v]) => `<b>${esc(k)}</b> (${v} pkts)`).join(', ')}</div>`;
  }
  html += `<div class="chart-title">${s.protocol === 'UDP' || (live && !iv.length) ? 'Send rate' : 'Throughput'} per interval (Mbit/s)</div>${bidir ? '<div class="legend"><span><i style="background:var(--s1)"></i>Upload</span><span><i style="background:var(--s2)"></i>Download</span></div>' : ''}<div data-c></div>`;
  const st = (d.streams || []).filter(Boolean);
  if (!live && st.length) {
    if (s.protocol === 'UDP') html += `<h3>Streams</h3><div class="tablewrap"><table><tr><th>#</th><th>Port</th><th class="num">Sent Mbit/s</th><th class="num">Received Mbit/s</th><th class="num">Loss %</th><th class="num">Jitter ms</th><th>Error</th></tr>
      ${st.map(x => `<tr><td>${x.stream}</td><td class="mono">${x.port ?? ''}</td><td class="num">${fmt(x.sent_mbps)}</td><td class="num">${fmt(x.report?.mbps)}</td><td class="num">${fmt(x.report?.loss_pct, 3)}</td><td class="num">${fmt(x.report?.jitter_ms, 3)}</td><td>${esc(x.error || '')}</td></tr>`).join('')}</table></div>`;
    else html += `<h3>Streams</h3><div class="tablewrap"><table><tr><th>#</th><th>Port</th><th>Direction</th><th class="num">Mbit/s</th><th class="num">Bytes rx</th><th class="num">Connect ms</th><th class="num">RTT ms</th><th class="num">cwnd</th><th class="num">Retrans</th><th>Error</th></tr>
      ${st.map(x => `<tr><td>${x.stream}</td><td class="mono">${x.port ?? ''}</td><td>${esc(x.dir || '')}</td><td class="num">${fmt(x.mbps)}</td><td class="num">${fmt(x.received)}</td><td class="num">${fmt(x.connect_ms)}</td><td class="num">${fmt(x.rtt_ms, 3)}</td><td class="num">${fmt(x.snd_cwnd)}</td><td class="num">${fmt(x.total_retrans)}</td><td>${esc(x.error || '')}</td></tr>`).join('')}</table></div>`;
  }
  el.innerHTML = html;
  const series = bidir
    ? [{ name: 'Upload', color: 'var(--s1)', points: iv.map(p => ({ x: p.t, y: p.up ?? 0 })) }, { name: 'Download', color: 'var(--s2)', points: iv.map(p => ({ x: p.t, y: p.down ?? 0 })) }]
    : [{ name: 'Mbit/s', color: 'var(--s1)', points: iv.map(p => ({ x: p.t, y: p.mbps })) }];
  lineChart($('[data-c]', el), series, { unit: 'Mbit/s', xFmt: n => n.toFixed(0) + 's', xTip: n => `t = ${n.toFixed(1)} s`, height: 200 });
}

function renderQos(el, j, live) {
  const rows = (live ? j.progress.rows : j.data.rows) || [], s = j.summary || {};
  const verdict = r => r.received === 0 ? chip('fail') + ' no reply' : r.preserved ? chip('pass') + ' preserved' : chip('warn') + ` re-marked → ${r.fwd_dscp_seen}`;
  const retv = r => r.return_preserved === null || r.return_preserved === undefined ? '–' : r.return_preserved ? '✓ ' + r.ret_dscp_seen : '! ' + r.ret_dscp_seen;
  el.innerHTML = `${!live ? `<div class="tiles">${tile('Classes tested', fmt(s.classes))}${tile('Preserved', fmt(s.preserved))}${tile('Re-marked', fmt(s.remarked))}${tile('Worst loss', fmt(s.worst_loss_pct), '%')}${tile('Lowest MOS', mosCell(s.min_mos))}</div>${s.error ? `<div class="hint">${esc(s.error)}</div>` : ''}` : ''}
    <div class="tablewrap"><table><tr><th>Class</th><th class="num">DSCP sent</th><th class="num">Seen at far end</th><th>Forward path</th><th>Return path</th><th class="num">Loss %</th><th class="num">RTT avg</th><th class="num">min / max</th><th class="num">Jitter</th><th class="num">MOS</th></tr>
    ${rows.map(r => `<tr><td>${esc(r.class)}</td><td class="num">${r.dscp}</td><td class="num">${fmt(r.fwd_dscp_seen)}</td><td>${verdict(r)}</td><td>${retv(r)}</td><td class="num">${fmt(r.loss_pct)}</td><td class="num">${fmt(r.rtt_avg, 3)}</td><td class="num">${fmt(r.rtt_min, 3)} / ${fmt(r.rtt_max, 3)}</td><td class="num">${fmt(r.jitter_ms, 3)}</td><td class="num">${mosCell(r.mos)}</td></tr>`).join('')}</table></div>
    <div class="muted" style="font-size:12px;margin-top:6px">MOS = estimated voice quality (E-model, 1–4.5) from RTT, jitter and loss: ≥4.0 good · 3.6–4.0 fair · &lt;3.6 poor.</div>
    <div class="chart-title">Average RTT per class (ms) — EF/AF41 should not be worse than best effort under load</div><div data-c></div>`;
  barChart($('[data-c]', el), rows.map(r => ({
    label: `${r.class}`, value: r.rtt_avg, color: 'var(--s1)',
    tip: `<b>${esc(r.class)}</b> (DSCP ${r.dscp})<br>avg ${fmt(r.rtt_avg, 3)} ms · jitter ${fmt(r.jitter_ms, 3)} ms<br>loss ${r.loss_pct}% · far end saw DSCP ${fmt(r.fwd_dscp_seen)}`
  })), { unit: 'ms', labelW: 140 });
}

function renderTrace(el, j, live) {
  const s = j.summary || {}, hops = (live ? j.progress.hops : j.data.hops) || [];
  let html = '';
  if (!live) html += `<div class="tiles">${tile('Destination', s.reached ? '✓ reached' : '✕ not reached')}${tile('Hops', fmt(s.hops))}${tile('End-to-end RTT', fmt(s.dest_avg_ms, 3), 'ms')}
    ${tile('Destination loss', fmt(s.dest_loss_pct), '%')}${tile('Silent hops', fmt(s.silent_hops))}${s.largest_jump ? tile('Largest jump', `${s.largest_jump.delta_ms >= 0 ? '+' : ''}${fmt(s.largest_jump.delta_ms)}`, `ms (hop ${s.largest_jump.from}→${s.largest_jump.to})`) : ''}</div>`;
  html += `<div class="chart-title">Hop-by-hop path map</div><div data-map></div>
    <div class="muted" style="font-size:12px">Hop colour uses loss that persists to later hops; loss seen only at one router is usually ICMP rate-limiting on that router.</div>
    <h3>Hops</h3><div class="tablewrap"><table><tr><th class="num">#</th><th>Address</th><th>Hostname</th><th>Type</th><th class="num">Loss %</th><th class="num">Sent</th><th class="num">Last</th><th class="num">Best</th><th class="num">Avg</th><th class="num">Worst</th><th class="num">StDev</th></tr>
    ${hops.map(h => `<tr><td class="num">${h.ttl}</td><td class="mono">${esc(h.ip || '* * *')}${h.ips && h.ips.length > 1 ? ` <span class="muted">(+${h.ips.length - 1})</span>` : ''}</td><td>${esc(h.host || '')}</td><td class="muted">${esc(h.kind || '')}</td>
      <td class="num">${h.loss_pct}${h.loss_note ? ` <span class="muted" title="${esc(h.loss_note)}">(rate-limited)</span>` : ''}</td><td class="num">${h.sent}</td><td class="num">${fmt(h.last, 3)}</td><td class="num">${fmt(h.best, 3)}</td><td class="num">${fmt(h.avg, 3)}</td><td class="num">${fmt(h.worst, 3)}</td><td class="num">${fmt(h.stdev, 3)}</td></tr>`).join('')}</table></div>
    <div class="chart-title">Average latency per hop (ms)</div><div data-c></div>`;
  el.innerHTML = html;
  hopMap($('[data-map]', el), hops, { ...s, source_ip: s.source_ip || 'this probe', reached: live ? false : s.reached });
  barChart($('[data-c]', el), hops.filter(h => h.avg !== null).map(h => ({ label: `${h.ttl}  ${h.ip}`, value: h.avg, color: 'var(--s1)', tip: hopTip(h) })), { unit: 'ms', labelW: 140 });
}

const rowCard = (r, title, body) => `<div class="card" style="background:var(--surface-2)"><div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">${chip(r.status)} ${title}</div>${r.hint ? `<div class="hint">${esc(r.hint)}</div>` : ''}${r.error ? `<div class="hint">${esc(r.error)}</div>` : ''}${body || ''}</div>`;
const optTable = opts => opts && opts.length ? `<table>${opts.map(o => `<tr><td class="muted">${esc(o.code)}</td><td class="muted">${esc(o.name)}</td><td class="mono">${esc(o.value)}</td></tr>`).join('')}</table>` : '';
const FIND_ICON = { info: 'i', warn: '!', fail: '✕' };
const SERVICE_RENDER = {
  dhcp(el, j) {
    el.innerHTML = (j.data.rows || []).map(r => rowCard(r, `<b>${esc(r.server)}</b> → <b>${esc(r.result)}</b> <span class="muted">${r.offered_ip ? 'offered ' + esc(r.offered_ip) + ' by ' + esc(r.server_id) + ' in ' + r.offer_ms + ' ms' : ''}${r.ack_ms ? ' · ACK in ' + r.ack_ms + ' ms' : ''}${r.released ? ' · released' : ''} · client MAC ${esc(r.mac)}${r.relay_address ? ' · relay address ' + esc(r.relay_address) : ''}</span>`,
      `${(r.offers || []).length > 1 ? `<h3>Servers that answered</h3><table>${r.offers.map(o => `<tr><td class="mono">${esc(o.server_id)}</td><td>offered ${esc(o.ip)}</td></tr>`).join('')}</table>` : ''}${r.options ? '<h3>Options received</h3>' + optTable(r.options) : ''}`)).join('');
  },
  syslog(el, j) {
    el.innerHTML = (j.data.rows || []).map(r => rowCard(r, `<b>${esc(r.server)}</b> ${esc(r.transport.toUpperCase())}/${r.port} → <b>${esc(r.result)}</b> <span class="muted">${r.sent} message(s)${r.connect_ms ? ' · connect ' + r.connect_ms + ' ms' : ''}${r.tls ? ' · ' + esc(r.tls) : ''}</span>`,
      `${r.note ? `<div class="muted" style="margin-top:6px">${esc(r.note)}</div>` : ''}<div style="margin-top:6px">Search token: <span class="mono">${esc(r.token)}</span></div>`)).join('');
  },
  snmp(el, j) {
    el.innerHTML = (j.data.rows || []).map(r => rowCard(r, `<b>${esc(r.host)}</b> <span class="muted">${esc(r.version)} udp/${r.port}</span> → <b>${esc(r.result)}</b> <span class="muted">${r.ms ? r.ms + ' ms' : ''}${r.error_status ? ' · error ' + esc(r.error_status) : ''}</span>`,
      `${r.note ? `<div class="muted" style="margin-top:6px">${esc(r.note)}</div>` : ''}${r.engine_id ? kv({ 'Engine ID': r.engine_id, Vendor: r.enterprise, 'Engine ID format': r.engine_id_value, 'Engine boots': r.engine_boots, 'Engine uptime': r.engine_uptime }) : ''}
       ${(r.varbinds || []).length && !r.engine_id ? `<div class="tablewrap" style="max-height:420px"><table><tr><th>Object</th><th>Type</th><th>Value</th></tr>${r.varbinds.map(v => `<tr><td class="mono" title="${esc(v.oid)}">${esc(v.name)}</td><td class="muted">${esc(v.type)}</td><td class="mono">${esc(v.value)}</td></tr>`).join('')}</table></div>` : ''}`)).join('');
  },
  tacacs(el, j) {
    el.innerHTML = (j.data.rows || []).map(r => rowCard(r, `<b>${esc(r.server)}</b>:${r.port} → <b>${esc(r.authen)}</b> <span class="muted">${esc(r.mode)} login as ${esc(r.user)}${r.authen_ms ? ' in ' + r.authen_ms + ' ms' : ''}</span>`,
      r.author ? kv({ 'Authorization (service=shell)': r.author, 'Attributes returned': (r.author_args || []).join(', ') || '(none)', Prompts: (r.prompts || []).join(' / ') }) : '')).join('');
  },
  sip(el, j) {
    const r = (j.data.rows || [])[0] || {}, m = r.rtp;
    const dscpTxt = o => Object.entries(o || {}).map(([d, n]) => `${DSCP_NAME[d] || d}: ${n}`).join(', ') || '–';
    el.innerHTML = `${m ? `<div class="tiles">${tile('MOS', mosCell(m.mos))}${tile('Loss', fmt(m.loss_pct, 2), '%')}${tile('Jitter', fmt(m.jitter_ms, 2), 'ms')}${tile('Round trip', fmt(m.rtt.avg, 2), 'ms')}${tile('Call setup', fmt(r.setup_ms, 1), 'ms')}</div>` : ''}
      ${rowCard(r, `<b>${esc(r.server)}</b> ${esc(r.transport)}/${r.port} ${esc(r.mode)} → <b>${esc(r.result)}</b> <span class="muted">${r.rtt_ms ? r.rtt_ms + ' ms' : ''}${r.tls ? ' · ' + esc(r.tls) : ''}</span>`,
        `${(r.findings || []).map(f => `<div class="${f.level === 'info' ? 'muted' : 'hint'}" style="margin-top:6px">${FIND_ICON[f.level]} ${esc(f.text)}</div>`).join('')}
         ${kv({ 'Server software': r.server_agent, 'This probe (local)': r.local, 'Seen by server as': r.seen_as, 'Far end': r.far_end, 'Signalling DSCP at far end': r.signal_dscp_received !== undefined ? DSCP_NAME[r.signal_dscp_received] || r.signal_dscp_received : null, 'SIP ALG detected': r.sip_alg === undefined ? null : r.sip_alg ? 'YES - SDP was rewritten' : 'no', 'Media sent to': r.media_to, 'Methods allowed': r.allow })}
         ${m ? `<h3>RTP media</h3>${kv({ 'Packets sent / echoed': `${m.sent} / ${m.received}`, 'DSCP at far end (forward)': dscpTxt(m.dscp_forward_seen), 'DSCP arriving back (return)': dscpTxt(m.dscp_return_seen), 'RTT min / avg / max ms': `${fmt(m.rtt.min, 2)} / ${fmt(m.rtt.avg, 2)} / ${fmt(m.rtt.max, 2)}` })}` : ''}`)}`;
  },
  dns(el, j) {
    const s = j.summary, rows = j.data.rows || [];
    el.innerHTML = `<div class="tiles">${tile('Server', esc(s.server))}${tile('Queries', fmt(s.queries))}${tile('Failed', fmt(s.failed))}${tile('Avg latency', fmt(s.avg_ms, 3), 'ms')}${tile('Max latency', fmt(s.max_ms, 3), 'ms')}</div>
     <div class="tablewrap"><table><tr><th>Name</th><th>Type</th><th>RCODE</th><th>Answers</th><th class="num">Avg ms</th><th class="num">Loss %</th><th>AA</th></tr>
     ${rows.map(r => `<tr><td>${esc(r.name)}</td><td>${esc(r.qtype)}</td><td>${chip(r.rcode === 'NOERROR' ? 'pass' : 'fail').replace(/PASS|FAIL/, esc(r.rcode))}</td>
       <td class="mono">${r.answers.map(a => `${esc(a.value)} <span class="muted">(${esc(a.type)}, ttl ${a.ttl})</span>`).join('<br>') || esc(r.error || '')}</td>
       <td class="num">${fmt(r.latency.avg, 3)}</td><td class="num">${r.loss_pct}</td><td>${r.authoritative ? 'yes' : ''}</td></tr>`).join('')}</table></div>`;
  },
  ntp(el, j) {
    const s = j.summary, rows = j.data.rows || [];
    el.innerHTML = `<div class="tiles">${tile('Servers', fmt(s.servers))}${tile('Reachable', fmt(s.reachable))}${tile('Max |offset|', fmt(s.max_abs_offset_ms, 3), 'ms')}${tile('Avg delay', fmt(s.avg_delay_ms, 3), 'ms')}</div>
      <div class="tablewrap"><table><tr><th>Server</th><th>Status</th><th class="num">Stratum</th><th>Ref ID</th><th class="num">Offset ms</th><th class="num">Delay ms</th><th class="num">Root disp ms</th><th>Leap</th><th>Server time (UTC)</th></tr>
      ${rows.map(r => `<tr><td>${esc(r.server)}</td><td>${chip(r.status)}</td><td class="num">${fmt(r.stratum)}</td><td class="mono">${esc(r.refid || r.error || '')}</td><td class="num">${fmt(r.offset_ms, 3)}</td><td class="num">${fmt(r.delay_ms, 3)}</td><td class="num">${fmt(r.root_dispersion_ms, 3)}</td><td>${r.leap === 3 ? 'unsynchronised' : fmt(r.leap)}</td><td class="mono">${esc(r.server_time || '')}</td></tr>`).join('')}</table></div>`;
  },
  icmp(el, j, live) {
    const s = j.summary || {}, rows = (live ? j.progress.rows : j.data.rows) || [];
    el.innerHTML = `${!live ? `<div class="tiles">${tile('Hosts', fmt(s.hosts))}${tile('Reachable', fmt(s.reachable))}${tile('Avg RTT', fmt(s.avg_ms, 3), 'ms')}${tile('Worst loss', fmt(s.max_loss_pct), '%')}</div>` : ''}
      <div class="tablewrap"><table><tr><th>Host</th><th>IP</th><th>Status</th><th class="num">Sent</th><th class="num">Loss %</th><th class="num">Min</th><th class="num">Avg</th><th class="num">Max</th><th class="num">StDev</th><th class="num">Jitter</th><th class="num">MOS</th></tr>
      ${rows.map(r => `<tr><td>${esc(r.host)}</td><td class="mono">${esc(r.ip || '')}</td><td>${chip(r.status)}</td><td class="num">${fmt(r.sent)}</td><td class="num">${fmt(r.loss_pct)}</td>
        <td class="num">${fmt(r.rtt?.min, 3)}</td><td class="num">${fmt(r.rtt?.avg, 3)}</td><td class="num">${fmt(r.rtt?.max, 3)}</td><td class="num">${fmt(r.rtt?.stdev, 3)}</td><td class="num">${fmt(r.jitter_ms, 3)}</td><td class="num">${mosCell(r.mos)}</td></tr>
        ${r.error ? `<tr><td colspan="11" class="muted">${esc(r.error)}</td></tr>` : ''}`).join('')}</table></div>
      <div class="chart-title">RTT per echo (ms)${rows.length > 3 ? ' — first 3 hosts' : ''}</div><div data-c></div>`;
    const colors = ['var(--s1)', 'var(--s2)', 'var(--s3)'];
    lineChart($('[data-c]', el), rows.slice(0, 3).filter(r => r.series).map((r, i) => ({ name: r.host, color: colors[i], points: r.series.map((v, k) => ({ x: k + 1, y: v })) })),
      { unit: 'ms', xFmt: n => '#' + Math.round(n), xTip: n => 'echo #' + Math.round(n), height: 190, yFmt: n => +n.toFixed(3) });
  },
  radius(el, j) {
    const rows = j.data.rows || [];
    el.innerHTML = rows.map(r => `<div class="card" style="background:var(--surface-2)"><div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
       ${chip(r.status)} <b>${esc(r.server)}</b> → <b>${esc(r.result)}</b> <span class="muted">${r.ms ? r.ms + ' ms' : ''} · NAS-IP ${esc(r.nas_ip || '')} ${r.secret_ok === undefined ? '' : r.secret_ok ? '· shared secret ✓ valid' : '· shared secret ✕ mismatch'}</span></div>
       ${r.hint ? `<div class="hint">${esc(r.hint)}</div>` : ''}
       ${(r.attributes || []).length ? `<h3>Reply attributes</h3><table>${r.attributes.map(a => `<tr><td class="muted">${esc(a.name)}</td><td class="mono">${esc(a.value)}</td></tr>`).join('')}</table>` : ''}</div>`).join('');
  },
  print(el, j) {
    const rows = j.data.rows || [];
    el.innerHTML = rows.map(r => {
      const svc = r.services || {};
      return `<div class="card" style="background:var(--surface-2)"><div>${chip(r.status)} <b>${esc(r.host)}</b> <span class="muted">${esc(r.model || '')} ${r.state ? '· state: ' + esc(r.state) : ''}</span></div>
        <div style="margin:8px 0">${r.ports.map(p => `<span class="port ${p.open ? 'open' : 'closed'}" title="${esc(p.error || p.ms + ' ms')}">${p.port} ${({ 9100: 'JetDirect', 515: 'LPD', 631: 'IPP', 443: 'IPPS/HTTPS', 80: 'HTTP', 445: 'SMB', 161: 'SNMP?' })[p.port] || ''} ${p.open ? '✓' : '✕'}</span>`).join('')}</div>
        ${svc.ipp ? `<h3>IPP Get-Printer-Attributes</h3>${kv(svc.ipp)}` : ''}${svc.ipps && !svc.ipp?.['printer-state'] ? `<h3>IPPS</h3>${kv(svc.ipps)}` : ''}
        ${svc.jetdirect_pjl ? `<h3>JetDirect / PJL status</h3>${kv({ id: svc.jetdirect_pjl.id, display: svc.jetdirect_pjl.display, code: svc.jetdirect_pjl.code, error: svc.jetdirect_pjl.error })}` : ''}
        ${svc.lpd ? `<h3>LPD queue "${esc(svc.lpd.queue || '')}"</h3><pre class="log">${esc(svc.lpd.state || svc.lpd.error)}</pre>` : ''}</div>`;
    }).join('') + '<div class="muted">Port 161 is checked over TCP only; SNMP normally uses UDP.</div>';
  },
  ad(el, j, live) {
    const s = j.summary || {}, d = live ? { dcs: j.progress.dcs } : j.data;
    let html = live ? '' : `<div class="tiles">${tile('Domain', esc(s.domain || '–'))}${tile('DCs discovered (SRV)', fmt(s.dcs_discovered))}${tile('DCs tested', fmt(s.dcs_tested))}${tile('Healthy', fmt(s.healthy))}</div>`;
    if (d.srv && Object.keys(d.srv).length) html += `<h3>DNS SRV records</h3><div class="tablewrap"><table><tr><th>Record</th><th>RCODE</th><th>Targets (prio weight port host)</th></tr>
      ${Object.entries(d.srv).map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td>${esc(v.rcode)}</td><td class="mono">${v.records.map(esc).join('<br>') || '<span class="muted">none</span>'}</td></tr>`).join('')}</table></div>`;
    for (const dc of d.dcs || []) {
      const dse = dc.ldap?.rootDSE || {};
      html += `<div class="card" style="background:var(--surface-2)"><div>${chip(dc.status)} <b>${esc(dc.dc)}</b> <span class="muted">${esc(dc.ip || '')}</span></div>
        ${(dc.problems || []).map(p => `<div class="hint">${esc(p)}</div>`).join('')}${dc.error ? `<div class="hint">${esc(dc.error)}</div>` : ''}
        <div style="margin:8px 0">${(dc.ports || []).map(p => `<span class="port ${p.open ? 'open' : 'closed'}" title="${esc(p.error || p.ms + ' ms')}">${p.port} ${esc(p.service)} ${p.open ? '✓' : '✕'}</span>`).join('')}</div>
        <div class="grid2" style="grid-template-columns:1fr 1fr"><div><h3>LDAP rootDSE ${dc.ldap?.ms ? `<span class="muted">(${dc.ldap.ms} ms)</span>` : ''}</h3>${dc.ldap?.error ? `<div class="hint">${esc(dc.ldap.error)}</div>` : kv(dse)}</div>
        <div><h3>Service checks</h3>${kv({
          'Clock skew vs probe (s)': dc.clock_skew_s, 'CLDAP UDP/389': dc.cldap_udp389 ? (dc.cldap_udp389.ok ? `✓ ${dc.cldap_udp389.ms} ms` : `✕ ${dc.cldap_udp389.error}`) : null,
          'LDAPS 636': dc.tls_636 ? (dc.tls_636.error ? '✕ ' + dc.tls_636.error : `✓ ${dc.tls_636.tls} ${dc.tls_636.cipher}`) : null,
          'GC SSL 3269': dc.tls_3269 ? (dc.tls_3269.error ? '✕ ' + dc.tls_3269.error : `✓ ${dc.tls_3269.tls}`) : null,
          'NTP (W32Time)': dc.ntp ? (dc.ntp.error ? '✕ ' + dc.ntp.error : `✓ stratum ${dc.ntp.stratum}, offset ${dc.ntp.offset_ms} ms`) : null,
          'DNS service': dc.dns_service ? (dc.dns_service.error ? '✕ ' + dc.dns_service.error : `${dc.dns_service.rcode} ${dc.dns_service.answers.join(', ')} (${dc.dns_service.ms} ms)`) : null,
        })}</div></div></div>`;
    }
    el.innerHTML = html;
  },
  http(el, j) {
    const s = j.summary, rows = j.data.rows || [];
    const PH = [['dns_ms', 'DNS', 'var(--s1)'], ['connect_ms', 'TCP connect', 'var(--s2)'], ['tls_ms', 'TLS', 'var(--s3)'], ['wait_ms', 'Wait (server)', '#d28e05'], ['receive_ms', 'Receive', '#e24d8b']];
    const maxT = Math.max(1, ...rows.map(r => r.total_ms || 0));
    el.innerHTML = `<div class="tiles">${tile('URLs', fmt(s.urls))}${tile('Healthy', fmt(s.ok))}${tile('Avg response', fmt(s.avg_total_ms, 1), 'ms')}${tile('Avg TTFB', fmt(s.avg_ttfb_ms, 1), 'ms')}${tile('Min cert validity', s.min_cert_days == null ? '–' : fmt(s.min_cert_days, 0), 'days')}</div>
      <div class="chart-title">Response time breakdown (ms)</div>
      <div class="legend">${PH.map(([, n, c]) => `<span><i style="background:${c};border-radius:2px"></i>${n}</span>`).join('')}</div>
      ${rows.map((r, i) => `<div style="margin:10px 0"><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">${chip(r.status)} <span class="mono">${esc(r.url)}</span>
        <span class="muted">${r.status_code ? 'HTTP ' + r.status_code + ' ' + esc(r.reason || '') : ''} ${r.total_ms != null ? '· ' + fmt(r.total_ms, 1) + ' ms' : ''}</span></div>
        ${r.total_ms != null ? `<svg width="100%" height="20" viewBox="0 0 1000 20" preserveAspectRatio="none" data-wf="${i}" style="display:block;margin-top:5px">${(() => { let x = 0; return PH.map(([k, n, c]) => { const w = (r[k] || 0) / maxT * 1000; const g = `<rect data-ph="${k}" x="${x}" y="2" width="${Math.max(w - 2, w > 0 ? 1 : 0)}" height="16" rx="2" fill="${c}"/>`; x += w; return g; }).join(''); })()}</svg>` : ''}
        ${(r.problems || []).map(p => `<div class="hint">${esc(p)}</div>`).join('')}</div>`).join('')}
      <h3>Details</h3><div class="tablewrap"><table><tr><th>URL</th><th>IP</th><th class="num">DNS</th><th class="num">Connect</th><th class="num">TLS</th><th class="num">TTFB</th><th class="num">Total</th><th class="num">Bytes</th><th>TLS / certificate</th><th>Server</th></tr>
      ${rows.map(r => `<tr><td class="mono">${esc(r.url)}</td><td class="mono">${esc(r.ip || '')}</td><td class="num">${fmt(r.dns_ms, 1)}</td><td class="num">${fmt(r.connect_ms, 1)}</td><td class="num">${fmt(r.tls_ms, 1)}</td><td class="num">${fmt(r.ttfb_ms, 1)}</td><td class="num">${fmt(r.total_ms, 1)}</td><td class="num">${fmt(r.bytes)}</td>
        <td>${r.tls_version ? `${esc(r.tls_version)} · ${esc(r.cert_subject || '')} <span class="muted">(${r.cert_issuer ? esc(r.cert_issuer) + ', ' : ''}${fmt(r.cert_days_left, 0)} days left)</span>` : '–'}</td><td>${esc(r.server || '')}</td></tr>`).join('')}</table></div>`;
    $$('[data-wf]', el).forEach(svg => $$('rect', svg).forEach(rc => {
      const r = rows[svg.dataset.wf], ph = PH.find(p => p[0] === rc.dataset.ph);
      rc.addEventListener('mousemove', e => showTip(e, `<b>${ph[1]}</b>: ${fmt(r[ph[0]], 2)} ms<br><span class="muted">${PH.map(([k, n]) => `${n} ${fmt(r[k], 1)}`).join(' · ')}</span>`));
      rc.addEventListener('mouseleave', hideTip);
    }));
  },
  mtu(el, j) {
    const s = j.summary, rows = j.data.rows || [];
    el.innerHTML = `<div class="tiles">${tile('Destinations', fmt(s.hosts))}${tile('Smallest path MTU', fmt(s.min_path_mtu), 'bytes')}${tile('Black holes suspected', fmt(s.black_holes))}</div>
      <div class="tablewrap"><table><tr><th>Destination</th><th>Status</th><th class="num">Interface MTU</th><th class="num">Path MTU</th><th class="num">TCP MSS</th><th>Reported by</th><th>Probes</th></tr>
      ${rows.map(r => `<tr><td>${esc(r.host)} <span class="muted mono">${esc(r.ip || '')}</span></td><td>${chip(r.status)}</td><td class="num">${fmt(r.interface_mtu)}</td><td class="num">${fmt(r.path_mtu)}</td><td class="num">${r.path_mtu ? r.path_mtu - 40 : '–'}</td>
        <td class="mono">${esc(r.frag_needed_from || '')}</td><td class="muted mono">${(r.steps || []).map(x => `${x.size}:${x.result}`).join(' ')}</td></tr>
        ${r.hint || r.error ? `<tr><td colspan="7"><div class="hint">${esc(r.hint || r.error)}</div></td></tr>` : ''}`).join('')}</table></div>`;
  },
  ports(el, j) {
    const s = j.summary, rows = j.data.rows || [];
    el.innerHTML = `<div class="tiles">${tile('Hosts', fmt(s.hosts))}${tile('Ports / host', fmt(s.ports))}${tile('Open total', fmt(s.open))}</div>` +
      rows.map(r => `<h3>${esc(r.host)} <span class="muted">${r.open.length} open</span></h3><div>${r.ports.map(p => `<span class="port ${p.open ? 'open' : 'closed'}" title="${esc(p.error || p.ms + ' ms')}">${p.port} ${p.open ? '✓ ' + p.ms + 'ms' : '✕'}</span>`).join('')}</div>`).join('');
  },
};

// ------------------------------------------------------------------ views
const VIEWS = {};

VIEWS.dashboard = async el => {
  el.innerHTML = `<h1>Dashboard</h1><p class="sub">Monitor health, active alerts and recent activity</p><div id="dashBody"><div class="empty">Loading…</div></div>`;
  const [info, res, mons, act] = await Promise.all([api('/api/info'), api('/api/results?limit=300&since=' + (Date.now() / 1000 - 86400)),
    api('/api/monitors'), api('/api/alerts?state=active')]);
  INFO = info;
  const n = res.length, pass = res.filter(r => r.status === 'pass').length;
  const perfs = res.filter(r => r.kind === 'perf' && r.summary.mbps);
  const icmp = res.filter(r => r.subtype === 'icmp' && r.summary.avg_ms != null);
  const healthy = mons.filter(m => m.enabled && m.last_status === 'pass').length;
  $('#dashBody').innerHTML = `<div class="tiles">${tile('Monitors', mons.length)}${tile('Healthy monitors', mons.length ? `${healthy}/${mons.filter(m => m.enabled).length}` : '–')}
    ${tile('Active alerts', act.length)}${tile('Tests (24 h)', n)}${tile('Pass rate (24 h)', n ? Math.round(pass / n * 100) : '–', '%')}
    ${tile('Avg throughput', perfs.length ? fmt(perfs.reduce((a, r) => a + r.summary.mbps, 0) / perfs.length) : '–', 'Mbit/s')}
    ${tile('Avg ICMP RTT', icmp.length ? fmt(icmp.reduce((a, r) => a + r.summary.avg_ms, 0) / icmp.length, 3) : '–', 'ms')}</div>
    <div class="card"><h3 style="margin-top:0">Monitor health <a class="muted" style="font-weight:400;font-size:12px" href="#monitors">all monitors →</a></h3>
      ${mons.length ? `<div class="mon-grid">${mons.slice(0, 12).map(m => monitorCard(m)).join('')}</div>` : '<div class="empty">No monitors yet. Open any test and press <b>⏱ Schedule as monitor</b> to run it continuously.</div>'}</div>
    <div class="card"><h3 style="margin-top:0">Active alerts <a class="muted" style="font-weight:400;font-size:12px" href="#alerts">alerts &amp; rules →</a></h3>${alertsTable(act.slice(0, 10))}</div>
    <div class="grid2"><div class="card"><h3 style="margin-top:0">This probe</h3>${kv({ Hostname: info.hostname, Version: info.version, 'Running as root': info.root ? 'yes (raw sockets available)' : 'no – ICMP/trace use system tools', 'Agent mode': info.agent_mode ? 'enabled (central portal may run tests here)' : 'off', 'System DNS': info.dns,
      Tools: Object.entries(info.tools).map(([k, v]) => `${k} ${v ? '✓' : '✕'}`).join('  ') })}
      <h3>Interfaces</h3><table>${info.interfaces.map(i => `<tr><td>${esc(i.name)}</td><td class="mono">${i.addrs.map(esc).join('<br>') || '<span class="muted">no IPv4</span>'}</td><td class="muted">${esc(i.state || '')} ${i.mtu ? 'mtu ' + i.mtu : ''}</td></tr>`).join('')}</table>
      <h3>Test listeners (server role)</h3>${info.servers.length ? info.servers.map(s => `<div>${chip(s.running ? 'pass' : 'fail').replace(/PASS|FAIL/, s.running ? 'LISTENING' : 'STOPPED')} ${esc(s.bind)}:${s.port} ${esc(s.proto)}</div>`).join('') : '<div class="muted">None. Start one under Bandwidth → Server.</div>'}</div>
    <div class="card"><h3 style="margin-top:0">Recent results</h3>${resultsTable(res.slice(0, 15))}</div></div>`;
  bindResultsTable($('#dashBody'));
  bindMonitorCards($('#dashBody'));
  bindAlerts($('#dashBody'), () => VIEWS.dashboard(el));
};

function keyMetric(r) {
  const s = r.summary || {};
  if (s.error) return esc(s.error).slice(0, 80);
  switch (r.kind === 'service' ? r.subtype : r.kind) {
    case 'perf': return `${fmtMbps(s.mbps)}${s.protocol === 'UDP' ? ` · loss ${fmt(s.loss_pct)}% · jitter ${fmt(s.jitter_ms, 3)} ms` : ` · ${fmt(s.retransmits)} retr`}`;
    case 'qos': return `${s.preserved}/${s.classes} classes preserved${s.remarked ? ' · re-marked ' + s.remarked_classes.join(', ') : ''}${s.min_mos != null ? ' · MOS ' + s.min_mos : ''}`;
    case 'pcap': return `${fmt(s.packets)} pkts · ${s.hosts} hosts · ${s.problems_critical} critical, ${s.problems_warning} warnings`;
    case 'trace': return `${s.hops} hops · ${s.reached ? fmt(s.dest_avg_ms, 3) + ' ms' : 'not reached'}`;
    case 'dns': return `${s.queries - s.failed}/${s.queries} ok · ${fmt(s.avg_ms, 3)} ms`;
    case 'ntp': return `${s.reachable}/${s.servers} reachable · max offset ${fmt(s.max_abs_offset_ms, 3)} ms`;
    case 'icmp': return `${s.reachable}/${s.hosts} up · avg ${fmt(s.avg_ms, 3)} ms · loss ≤ ${fmt(s.max_loss_pct)}%`;
    case 'radius': return Object.entries(s.results || {}).map(([k, v]) => `${esc(k)}: ${esc(v)}`).join(', ');
    case 'print': return `${s.reachable}/${s.printers} printers reachable`;
    case 'ad': return `${s.healthy}/${s.dcs_tested} DCs healthy`;
    case 'ports': return `${s.open}/${s.ports * s.hosts} open`;
    case 'http': return `${s.ok}/${s.urls} ok · ${fmt(s.avg_total_ms, 1)} ms${s.min_cert_days != null ? ' · cert ' + fmt(s.min_cert_days, 0) + ' d' : ''}`;
    case 'mtu': return `path MTU ${fmt(s.min_path_mtu)}${s.black_holes ? ' · black hole!' : ''}`;
  }
  return '';
}
function resultsTable(rows, actions = false) {
  if (!rows.length) return '<div class="empty">No results yet – run a test.</div>';
  const ag = rows.some(r => r.agent), mon = rows.some(r => r.monitor_id);
  return `<div class="tablewrap"><table><tr><th>Time</th><th>Test</th><th>Target</th>${ag ? '<th>From</th>' : ''}<th>Status</th><th>Result</th>${actions ? '<th class="noprint"></th>' : ''}</tr>
    ${rows.map(r => `<tr class="click" data-rid="${r.id}"><td class="muted" style="white-space:nowrap">${fmtTime(r.ts)}</td><td>${esc(r.kind)}/${esc(r.subtype)}${mon && r.monitor_id ? ' <span class="muted" title="scheduled monitor">⏱</span>' : ''}</td><td class="mono">${esc((r.target || '').slice(0, 40))}</td>${ag ? `<td>${esc(r.agent || 'local')}</td>` : ''}<td>${chip(r.status)}</td><td>${keyMetric(r)}</td>
      ${actions ? `<td class="noprint"><button class="btn sm ghost danger" data-del="${r.id}" title="Delete">✕</button></td>` : ''}</tr>`).join('')}</table></div>`;
}
function bindResultsTable(el, onDelete) {
  $$('[data-rid]', el).forEach(tr => tr.addEventListener('click', async e => {
    if (e.target.closest('[data-del]')) return;
    const r = await api('/api/results/' + tr.dataset.rid);
    $('#modalBody').innerHTML = `<h2 style="margin-top:0">${esc(r.kind)} / ${esc(r.subtype)} ${chip(r.status)}</h2><p class="muted">${esc(r.target)} · ${r.agent ? 'from agent ' + esc(r.agent) + ' · ' : ''}${fmtTime(r.ts)} · ${fmt(r.duration, 1)} s · #${r.id}</p><div data-res></div>${aiBox(r.id)}
      <details><summary>Parameters &amp; raw data</summary><pre class="log">${esc(JSON.stringify({ params: r.data.params, summary: r.summary }, null, 1))}</pre><div class="log mono">${esc((r.data.log || []).join('\n'))}</div></details>`;
    $('#modal').hidden = false;
    renderResult(r.kind, r.subtype, r.summary, r.data, $('[data-res]', $('#modalBody')));
    bindAiBox($('#modalBody'));
  }));
  $$('[data-del]', el).forEach(b => b.addEventListener('click', async () => {
    await api('/api/results/' + b.dataset.del, { method: 'DELETE' });
    onDelete && onDelete();
  }));
}
$('#modalClose').onclick = () => { $('#modal').hidden = true; };
$('#modal').addEventListener('click', e => { if (e.target.id === 'modal') $('#modal').hidden = true; });
addEventListener('keydown', e => { if (e.key === 'Escape') $('#modal').hidden = true; });

// ---- Throughput
let serverPoll = null;
VIEWS.perf = el => {
  el.innerHTML = `<h1>Bandwidth test</h1><p class="sub">iPerf-style TCP/UDP bandwidth testing: target rates, or flood mode to saturate a link; many parallel streams across a range of ports; upload, download or both at once. Run one NetProbe as <b>server</b> (listener) and another as <b>client</b>, or use the iperf3 engine against any iperf3 server.</p>
    <div class="seg" id="roleSeg"><button data-role="client" class="active">Client</button><button data-role="server">Server</button></div><div id="roleBody"></div>`;
  const setRole = role => {
    $$('#roleSeg button').forEach(b => b.classList.toggle('active', b.dataset.role === role));
    clearInterval(serverPoll);
    role === 'client' ? perfClient($('#roleBody')) : perfServer($('#roleBody'));
  };
  $$('#roleSeg button').forEach(b => b.onclick = () => setRole(b.dataset.role));
  setRole('client');
};
function perfClient(el) {
  el.innerHTML = `<div class="grid2"><div class="card" data-form></div><div data-out><div class="card empty">Configure a test and press Run.</div></div></div>`;
  const dp = String(INFO.default_port || 5210);
  const fields = [
    { name: 'engine', label: 'Engine', type: 'select', value: 'native', options: [['native', 'NetProbe (remote NetProbe server)'], ['iperf3', 'iperf3 (any iperf3 -s server)']] },
    { name: 'host', label: 'Server address', placeholder: '10.0.0.10 or host.example.com', required: true },
    [{ name: 'ports', label: 'Port(s)', value: dp, help: 'One port, or a range such as 5210-5217: streams are spread across the ports (start the server with the same range).' },
     { name: 'protocol', label: 'Protocol', type: 'select', options: [['tcp', 'TCP'], ['udp', 'UDP']] }],
    [{ name: 'direction', label: 'Direction', type: 'select', options: [['upload', 'Upload (client → server)'], ['download', 'Download (server → client)'], ['bidir', 'Both directions at once']], show: v => !(v.engine === 'native' && v.protocol === 'udp') },
     { name: 'duration', label: 'Duration (s, max 3600)', type: 'number', value: 10 }],
    [{ name: 'rate_mode', label: 'UDP rate', type: 'select', value: 'target', options: [['target', 'Target bandwidth'], ['flood', 'Maximum (flood the link)']], show: v => v.protocol === 'udp' },
     { name: 'bandwidth_mbps', label: 'Target bandwidth, all streams (Mbit/s)', type: 'number', value: 100, step: 'any', show: v => v.protocol === 'udp' && v.rate_mode !== 'flood' }],
    { name: 'flood_note', label: '', type: 'note', show: v => v.protocol === 'udp' && v.rate_mode === 'flood',
      html: '<div class="hint"><b>Flood mode</b> sends as fast as this probe and its NIC allow, to saturate the path and find its real capacity. It only ever sends to a NetProbe listener, which must answer first. Run it in a maintenance window: it will congest the links it crosses.</div>' },
    [{ name: 'streams', label: 'Parallel streams (max 128)', type: 'number', value: 1 },
     { name: 'length', label: 'UDP datagram size (bytes)', type: 'number', value: 1400, show: v => v.protocol === 'udp' }],
    { name: 'window', label: 'Socket buffer (bytes, 0 = auto)', type: 'number', value: 0, show: v => v.protocol === 'tcp' && v.engine === 'native' },
    { name: 'dscp', label: 'DSCP marking (QoS tag on test traffic)', type: 'select', value: '0', options: DSCP },
  ];
  testForm($('[data-form]', el), 'perf', fields, $('[data-out]', el), renderPerf, v => {
    const first = parseInt(String(v.ports).split(/[-,\s]/)[0], 10) || Number(dp);
    v.port = v.engine === 'iperf3' && first === Number(dp) ? 5201 : first;
    if (v.engine === 'iperf3') delete v.ports;
    if (v.engine === 'native' && v.protocol === 'udp') v.direction = 'upload';
    if (v.protocol === 'tcp') delete v.rate_mode;
    delete v.flood_note;
    v.dscp = Number(v.dscp);
    return v;
  });
  $('[name=engine]', el).addEventListener('change', e => { $('[name=ports]', el).value = e.target.value === 'iperf3' ? '5201' : dp; });
}
function perfServer(el) {
  el.innerHTML = `<div class="grid2"><div class="card"><div data-form></div>
      <div class="muted" style="margin-top:14px">Headless far-end probe (no portal):<pre class="log">sudo netprobe --server-only --listen 5210-5217</pre>Allow TCP+UDP on the port(s) through host firewalls, e.g. <code>sudo ufw allow 5210:5217/tcp</code> and <code>sudo ufw allow 5210:5217/udp</code>.</div></div>
    <div><div class="card"><h3 style="margin-top:0">Active listeners</h3><div data-list class="muted">Loading…</div></div><div class="card"><h3 style="margin-top:0">Sessions received</h3><div data-sess></div></div></div></div>`;
  buildForm($('[data-form]', el), [
    [{ name: 'port', label: 'Listen port(s)', value: String(INFO.default_port || 5210), help: 'One port, or a range such as 5210-5217 for multi-port bandwidth tests (max 64).' }, { name: 'proto', label: 'Protocols', type: 'select', options: [['both', 'TCP + UDP'], ['tcp', 'TCP'], ['udp', 'UDP']] }],
    { name: 'bind', label: 'Bind address', value: '0.0.0.0', help: '0.0.0.0 = all interfaces' },
  ], async v => { try { const r = await api('/api/server/start', { method: 'POST', body: v }); if (r.errors && r.errors.length) alert('Some ports were not started:\n' + r.errors.join('\n')); } catch (e) { alert(e.message); } poll(); }, 'Start listener');
  const poll = async () => {
    const list = await api('/api/server/status').catch(() => []);
    const L = $('[data-list]', el), S = $('[data-sess]', el);
    if (!L) return clearInterval(serverPoll);
    L.innerHTML = list.length ? `<table><tr><th>Address</th><th>Proto</th><th>Since</th><th></th></tr>${list.map(s => `<tr><td class="mono">${esc(s.bind)}:${s.port}</td><td>${esc(s.proto)}</td><td class="muted">${fmtTime(s.started)}</td><td><button class="btn sm danger" data-stop="${s.port}">Stop</button></td></tr>`).join('')}</table>` : '<div class="muted">No listener running.</div>';
    $$('[data-stop]', L).forEach(b => b.onclick = async () => { await api('/api/server/stop', { method: 'POST', body: { port: Number(b.dataset.stop) } }); poll(); });
    const sess = list.flatMap(s => s.sessions.map(x => ({ ...x, lport: s.port }))).sort((a, b) => b.start - a.start).slice(0, 40);
    S.innerHTML = sess.length ? `<div class="tablewrap"><table><tr><th>Time</th><th>Peer</th><th>Proto</th><th>Mode</th><th>State</th><th class="num">Mbit/s</th><th class="num">Loss %</th><th class="num">Jitter ms</th><th>DSCP seen</th></tr>
      ${sess.map(x => `<tr><td class="muted">${new Date(x.start * 1000).toLocaleTimeString()}</td><td class="mono">${esc(x.peer)}</td><td>${esc(x.proto)}</td><td>${esc(x.mode || '')}</td><td>${esc(x.state)}</td>
        <td class="num">${fmt(x.mbps)}</td><td class="num">${fmt(x.loss_pct)}</td><td class="num">${fmt(x.jitter_ms, 3)}</td><td class="mono">${x.dscp_seen ? esc(Object.keys(x.dscp_seen).join(',')) : x.dscp !== undefined ? 'client asked ' + x.dscp : ''}</td></tr>`).join('')}</table></div>` : '<div class="muted">No client sessions yet.</div>';
  };
  poll();
  serverPoll = setInterval(poll, 2000);
}

// ---- Services
const SERVICE_FORMS = {
  dns: { label: 'DNS', fields: () => [
    { name: 'server', label: 'DNS server (blank = system resolver)', placeholder: INFO.dns || '' },
    { name: 'names', label: 'Names to resolve (space/comma separated)', type: 'textarea', value: 'example.com' },
    [{ name: 'qtype', label: 'Record type', type: 'select', options: ['A', 'AAAA', 'MX', 'NS', 'SRV', 'TXT', 'PTR', 'CNAME', 'SOA'] }, { name: 'count', label: 'Queries per name', type: 'number', value: 3 }],
    [{ name: 'port', label: 'Port', type: 'number', value: 53 }, { name: 'tcp', label: 'Use TCP', type: 'checkbox' }],
  ] },
  ntp: { label: 'NTP', fields: () => [
    { name: 'servers', label: 'NTP servers', type: 'textarea', value: 'pool.ntp.org' },
    [{ name: 'count', label: 'Samples per server', type: 'number', value: 4 }, { name: 'max_offset_ms', label: 'Warn if |offset| > ms', type: 'number', value: 500 }],
  ] },
  icmp: { label: 'ICMP / Ping', fields: () => [
    { name: 'hosts', label: 'Hosts (space/comma separated)', type: 'textarea', value: '' , placeholder: '10.0.0.1 8.8.8.8 gateway.local' },
    [{ name: 'count', label: 'Echo requests', type: 'number', value: 10 }, { name: 'interval', label: 'Interval (s)', type: 'number', value: 0.5, step: 'any' }],
    [{ name: 'size', label: 'Payload size (bytes)', type: 'number', value: 56 }, { name: 'timeout', label: 'Timeout (s)', type: 'number', value: 1.5, step: 'any' }],
    { name: 'dscp', label: 'DSCP marking', type: 'select', value: '0', options: DSCP },
  ] },
  radius: { label: 'RADIUS / ISE', fields: () => [
    { name: 'servers', label: 'RADIUS servers (ISE PSNs)', placeholder: '10.0.0.21 10.0.0.22', required: true },
    [{ name: 'port', label: 'Auth port', type: 'number', value: 1812 }, { name: 'mode', label: 'Test type', type: 'select', options: [['pap', 'PAP Access-Request'], ['mab', 'MAB (MAC auth bypass)'], ['status', 'Status-Server (RFC 5997)']] }],
    { name: 'secret', label: 'Shared secret', type: 'password', required: true, help: 'This probe\'s IP must be defined as a Network Device in ISE with this secret.' },
    [{ name: 'username', label: 'Username', show: v => v.mode === 'pap' }, { name: 'password', label: 'Password', type: 'password', show: v => v.mode === 'pap' }],
    { name: 'mac', label: 'Endpoint MAC', placeholder: '00:11:22:33:44:55', show: v => v.mode === 'mab' },
    [{ name: 'service_type', label: 'Service-Type', type: 'select', options: [['framed', 'Framed (network access)'], ['login', 'Login'], ['admin', 'Administrative (device admin)']], show: v => v.mode === 'pap' },
     { name: 'expect', label: 'Expected result', type: 'select', options: ['Access-Accept', 'Access-Reject'], show: v => v.mode !== 'status' }],
    [{ name: 'nas_ip', label: 'NAS-IP-Address (blank = auto)' }, { name: 'nas_identifier', label: 'NAS-Identifier', value: 'netprobe' }],
  ] },
  print: { label: 'Printing', fields: () => [
    { name: 'hosts', label: 'Printers / print servers', type: 'textarea', placeholder: '10.0.5.40 printer01.corp.local' },
    [{ name: 'ipp_path', label: 'IPP path', value: '/ipp/print' }, { name: 'lpd_queue_name', label: 'LPD / CUPS queue name', value: 'lp' }],
  ] },
  ad: { label: 'AD / Domain controllers', fields: () => [
    { name: 'domain', label: 'AD domain (DNS name)', placeholder: 'corp.example.com', help: 'DCs are discovered with _ldap._tcp.dc._msdcs SRV records.' },
    { name: 'dcs', label: 'Specific DCs (optional, overrides discovery)', placeholder: 'dc01.corp.example.com 10.0.0.5' },
    { name: 'dns_server', label: 'DNS server to query (blank = system resolver)', placeholder: INFO.dns || '' },
  ] },
  http: { label: 'HTTP / HTTPS', fields: () => [
    { name: 'urls', label: 'URLs (space/comma separated)', type: 'textarea', value: '', placeholder: 'https://intranet.corp.local/ https://login.microsoftonline.com/' },
    [{ name: 'method', label: 'Method', type: 'select', options: ['GET', 'HEAD'] }, { name: 'expect_status', label: 'Expected status', value: '200-399' }],
    [{ name: 'timeout', label: 'Timeout (s)', type: 'number', value: 10, step: 'any' }, { name: 'warn_ms', label: 'Warn if slower than (ms)', type: 'number', value: 2000 }],
    { name: 'match', label: 'Content must contain (optional)', placeholder: 'Sign in' },
    { name: 'verify_tls', label: 'Verify TLS certificate (hostname + chain)', type: 'checkbox', value: true },
  ] },
  mtu: { label: 'Path MTU', fields: () => [
    { name: 'hosts', label: 'Destinations', type: 'textarea', placeholder: '10.0.0.10 vpn-peer.example.com', help: 'Finds the largest packet that crosses the path without fragmentation (DF set). Detects tunnels/VPN overhead and PMTUD black holes. Needs root.' },
    [{ name: 'max_mtu', label: 'Upper bound (bytes)', type: 'number', value: 9000 }, { name: 'timeout', label: 'Probe timeout (s)', type: 'number', value: 1, step: 'any' }],
  ] },
  dhcp: { label: 'DHCP', fields: () => [
    { name: 'mode', label: 'Test type', type: 'select', options: [['relay', 'Ask DHCP server(s) directly (as a relay agent)'], ['broadcast', 'Broadcast on a local interface (tests ip helper)']] },
    { name: 'servers', label: 'DHCP servers', placeholder: '10.0.0.5 10.0.0.6', show: v => v.mode !== 'broadcast', help: 'The probe acts as a relay agent for its own subnet: the server needs a scope for it. Works across routed networks.' },
    { name: 'interface', label: 'Interface', placeholder: 'eth0', show: v => v.mode === 'broadcast', help: 'Sends a DISCOVER like a new client on this VLAN. Every server that answers is listed, so rogue DHCP servers show up.' },
    [{ name: 'full', label: 'Complete the lease (REQUEST/ACK, then RELEASE)', type: 'checkbox' }, { name: 'expect_options', label: 'Options that must be present', placeholder: '3,6,150,43' }],
    [{ name: 'mac', label: 'Client MAC (blank = random test MAC)', placeholder: '02:4e:50:00:00:01' }, { name: 'timeout', label: 'Timeout (s)', type: 'number', value: 4, step: 'any' }],
    { name: 'dhcp_note', type: 'note', html: '<div class="help">Needs root (ports 67/68). A DISCOVER reserves an address briefly; with "complete the lease" the address is released straight after.</div>' },
  ] },
  syslog: { label: 'Syslog', fields: () => [
    { name: 'servers', label: 'Syslog collectors', placeholder: '10.0.0.30 siem.corp.local', required: true },
    [{ name: 'transport', label: 'Transport', type: 'select', options: [['udp', 'UDP 514'], ['tcp', 'TCP 514'], ['tls', 'TLS 6514']] }, { name: 'port', label: 'Port (blank = default)', type: 'number', value: '' }],
    [{ name: 'facility', label: 'Facility', type: 'select', value: 'local0', options: ['kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7'] },
     { name: 'severity', label: 'Severity', type: 'select', value: 'info', options: ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'] }],
    [{ name: 'fmt', label: 'Format', type: 'select', options: [['rfc5424', 'RFC 5424'], ['rfc3164', 'RFC 3164 (BSD)']] }, { name: 'count', label: 'Messages', type: 'number', value: 1 }],
    { name: 'message', label: 'Message text', value: 'AST-IP NetProbe syslog test', help: 'A unique token is added so you can find the message in the collector.' },
    [{ name: 'dscp', label: 'DSCP marking', type: 'select', value: '0', options: DSCP }, { name: 'verify_tls', label: 'Verify TLS certificate', type: 'checkbox', show: v => v.transport === 'tls' }],
  ] },
  snmp: { label: 'SNMP', fields: () => [
    { name: 'hosts', label: 'Devices', type: 'textarea', placeholder: '10.0.0.1 core-sw01.corp.local', required: true },
    [{ name: 'mode', label: 'Test type', type: 'select', options: [['get', 'GET system information'], ['walk', 'WALK a subtree'], ['v3discovery', 'SNMPv3 discovery (no credentials)'], ['inform', 'Send an INFORM (confirmed) to a receiver'], ['trap', 'Send a trap to a receiver']] },
     { name: 'version', label: 'Version', type: 'select', value: '2c', options: [['2c', 'v2c'], ['1', 'v1']], show: v => v.mode !== 'v3discovery' }],
    { name: 'community', label: 'Community', type: 'password', show: v => v.mode !== 'v3discovery' },
    { name: 'oids', label: 'OIDs (numeric; blank = system group)', placeholder: '1.3.6.1.2.1.1.5.0', show: v => v.mode === 'get' || v.mode === 'walk' },
    [{ name: 'timeout', label: 'Timeout (s)', type: 'number', value: 2, step: 'any' }, { name: 'retries', label: 'Retries', type: 'number', value: 1 }],
    { name: 'dscp', label: 'DSCP marking', type: 'select', value: '0', options: DSCP },
  ] },
  tacacs: { label: 'TACACS+', fields: () => [
    { name: 'servers', label: 'TACACS+ servers (ISE PSNs)', placeholder: '10.0.0.21 10.0.0.22', required: true },
    { name: 'secret', label: 'Shared key', type: 'password', required: true, help: 'This probe\'s IP must be a network device with TACACS+ enabled and this key.' },
    [{ name: 'username', label: 'Username', required: true }, { name: 'password', label: 'Password', type: 'password' }],
    [{ name: 'mode', label: 'Login type', type: 'select', options: [['ascii', 'ASCII (like a switch login)'], ['pap', 'PAP']] }, { name: 'port', label: 'Port', type: 'number', value: 49 }],
    { name: 'author', label: 'Also test shell authorization (privilege level)', type: 'checkbox', value: true },
  ] },
  sip: { label: 'SIP / Voice', fields: () => [
    { name: 'server', label: 'SIP server / PBX / SBC', placeholder: '10.0.0.40', required: true },
    [{ name: 'mode', label: 'Test type', type: 'select', options: [['options', 'OPTIONS ping'], ['register', 'REGISTER'], ['call', 'Call + RTP media test']] },
     { name: 'transport', label: 'Transport', type: 'select', options: [['udp', 'UDP 5060'], ['tcp', 'TCP 5060'], ['tls', 'TLS 5061']] }],
    [{ name: 'user', label: 'SIP user', value: 'netprobe' }, { name: 'domain', label: 'Domain (blank = server)' }],
    [{ name: 'duration', label: 'Call length (s, max 60)', type: 'number', value: 10, show: v => v.mode === 'call' }, { name: 'port', label: 'Port (blank = default)', type: 'number', value: '' }],
    [{ name: 'dscp_signal', label: 'Signalling DSCP', type: 'select', value: '24', options: DSCP }, { name: 'dscp_media', label: 'Media DSCP', type: 'select', value: '46', options: DSCP, show: v => v.mode === 'call' }],
    { name: 'sip_note', type: 'note', html: '<div class="help">The call test sends G.711 RTP and measures what comes back, so the far end must echo media: use the <a href="#simulator">Service simulator</a> (SIP + RTP echo). Against any SIP server it also detects NAT, and against the simulator it detects SIP ALGs and DSCP re-marking.</div>' },
  ] },
  ports: { label: 'TCP ports', fields: () => [
    { name: 'hosts', label: 'Hosts', type: 'textarea', placeholder: '10.0.0.10 10.0.0.11' },
    { name: 'ports', label: 'Ports (list and ranges)', value: '22,53,80,88,135,389,443,445,636,3389', help: 'e.g. 20-25,80,443,8000-8100 (max 2048 ports)' },
    { name: 'timeout', label: 'Connect timeout (s)', type: 'number', value: 2, step: 'any' },
  ] },
};
VIEWS.services = el => {
  el.innerHTML = `<h1>Service tests</h1><p class="sub">Check core infrastructure services from this probe's point of view. No server to test against yet? Start the <a href="#simulator">Service simulator</a> on a far-end probe and test against that probe's address.</p>
    <div class="tabs" id="svcTabs">${Object.entries(SERVICE_FORMS).map(([k, v]) => `<button data-svc="${k}">${esc(v.label)}</button>`).join('')}</div>
    <div class="grid2"><div class="card" id="svcForm"></div><div id="svcOut"><div class="card empty">Pick a service and run the test.</div></div></div>`;
  const pick = k => {
    $$('#svcTabs button').forEach(b => b.classList.toggle('active', b.dataset.svc === k));
    $('#svcOut').innerHTML = '<div class="card empty">Configure and run the test.</div>';
    testForm($('#svcForm'), 'service/' + k, SERVICE_FORMS[k].fields(), $('#svcOut'),
      ['icmp', 'ad'].includes(k) ? SERVICE_RENDER[k] : null,
      v => {
        for (const k of ['dscp', 'dscp_signal', 'dscp_media']) if (v[k] !== undefined) v[k] = Number(v[k]);
        for (const k of ['port']) if (v[k] === 0 || v[k] === '') delete v[k];
        delete v.dhcp_note; delete v.sip_note;
        return v;
      });
  };
  $$('#svcTabs button').forEach(b => b.onclick = () => pick(b.dataset.svc));
  pick('dns');
};

// ---- Service simulator
const SIM_SERVICES = [['dns', 'DNS (udp+tcp 53)'], ['ntp', 'NTP (udp 123)'], ['radius', 'RADIUS / ISE (udp 1812, 1813)'],
  ['print', 'Printing (9100, 515, 631)'], ['ad', 'AD / DC (88, 135, 139, 389, 445, 464, 636, 3268, 3269, 5985, 9389 + DNS, NTP)'], ['http', 'HTTP / HTTPS (80, 443)'],
  ['dhcp', 'DHCP (udp 67)'], ['syslog', 'Syslog collector (udp+tcp 514, tls 6514)'], ['snmp', 'SNMP agent + trap receiver (udp 161, 162)'],
  ['tacacs', 'TACACS+ (tcp 49)'], ['sip', 'SIP + RTP echo (5060 udp+tcp, 5061 tls, RTP udp 40000-40019)']];
let simPoll = null;
VIEWS.simulator = el => {
  el.innerHTML = `<h1>Service simulator</h1><p class="sub">Make a NetProbe probe answer like a DNS, NTP, RADIUS, TACACS+, DHCP, syslog, SNMP, SIP/voice, print, domain controller or web server. Run it on the far-end probe, then point the <a href="#services">Service tests</a> at that probe's address to prove routing, ACLs, firewall rules, NAT and QoS end to end, before the real servers exist.</p>
    <div class="grid2"><div class="card"><div data-form></div>
      <div class="muted" style="margin-top:12px">Headless far end (no portal):<pre class="log">sudo NETPROBE_SIM_SECRET=&lt;secret&gt; netprobe --server-only \\
  --simulate all --sim-domain corp.example.com</pre>
      <b>Only run the simulator on test networks or isolated segments.</b> It answers every DNS name with this probe's address and accepts RADIUS logins, so clients that reach it by mistake would be misdirected. Ports below 1024 need root.</div></div>
    <div data-status><div class="card empty">Loading…</div></div></div>`;
  const agentOpts = [['', 'This probe (local)'], ...AGENTS.map(a => [String(a.id), 'Agent: ' + a.name])];
  const has = (v, ...names) => names.some(n => (v.services || []).includes(n));
  let target = '';
  const q = () => target ? '?agent=' + encodeURIComponent(target) : '';
  const f = buildForm($('[data-form]', el), [
    { name: 'agent', label: 'Run the simulator on', type: 'select', value: '', options: agentOpts, show: () => AGENTS.length > 0 },
    { name: 'services', label: 'Services to simulate', type: 'multi', strings: true, value: ['dns', 'ntp', 'http'], options: SIM_SERVICES },
    { name: 'extra_tcp', label: 'Extra TCP ports to accept (optional)', placeholder: '22,3389,8000-8010', help: 'Connections are accepted and closed: useful to prove firewall rules for any application port.' },
    [{ name: 'domain', label: 'Domain (DNS / AD)', value: 'netprobe.test', help: 'The simulated DC is sim-dc1.<domain>; SRV records point to it.' },
     { name: 'answer_ip', label: 'DNS answer address', placeholder: 'auto = this probe', help: 'Every A query is answered with this address.' }],
    { name: 'radius_secret', label: 'Shared secret (RADIUS and TACACS+)', type: 'password', show: v => has(v, 'radius', 'tacacs'), help: 'Use the same secret in the RADIUS / TACACS+ test. Held in memory only, never saved.' },
    [{ name: 'radius_user', label: 'Accept only user (blank = any)', show: v => has(v, 'radius', 'tacacs', 'sip'), help: 'Applies to RADIUS, TACACS+ logins and SIP registrations / calls.' },
     { name: 'radius_password', label: 'Password for that user', type: 'password', show: v => has(v, 'radius', 'tacacs') }],
    { name: 'vlan', label: 'VLAN to return on Access-Accept (optional)', placeholder: '120', show: v => has(v, 'radius') },
    { name: 'snmp_community', label: 'SNMP community', type: 'password', show: v => has(v, 'snmp'), help: 'The agent answers only this community (like a real device). Held in memory only.' },
    [{ name: 'dhcp_mode', label: 'DHCP answers', type: 'select', value: 'relay', options: [['relay', 'Relayed requests only (safe default)'], ['local', 'Also local broadcasts on one interface']], show: v => has(v, 'dhcp') },
     { name: 'dhcp_interface', label: 'Interface for local answers', placeholder: 'eth1', show: v => has(v, 'dhcp') && v.dhcp_mode === 'local' }],
    [{ name: 'dhcp_pool', label: 'Address pool', placeholder: 'auto: .200-.249 of the relay subnet', show: v => has(v, 'dhcp'), help: 'start-end, e.g. 10.20.0.100-10.20.0.150. Needed for local answers.' },
     { name: 'dhcp_router', label: 'Router (option 3)', placeholder: 'auto: the relay address', show: v => has(v, 'dhcp') }],
    [{ name: 'dhcp_option150', label: 'TFTP servers, option 150 (phones)', placeholder: '10.0.0.5', show: v => has(v, 'dhcp') },
     { name: 'dhcp_option43', label: 'Option 43 (WLC addresses or 0x hex)', placeholder: '10.0.0.20 10.0.0.21', show: v => has(v, 'dhcp') }],
    { name: 'bind', label: 'Bind address', value: '0.0.0.0', help: '0.0.0.0 = all interfaces. Pick one interface to answer only on a test segment.' },
  ], async v => {
    target = v.agent;
    try { await api('/api/simulator/start' + q(), { method: 'POST', body: v }); } catch (e) { alert(e.message); }
    poll();
  }, 'Start simulator');
  const stopBtn = document.createElement('button');
  stopBtn.type = 'button'; stopBtn.className = 'btn danger'; stopBtn.textContent = '■ Stop';
  $('.actions', f.form).appendChild(stopBtn);
  stopBtn.onclick = async () => { try { await api('/api/simulator/stop' + q(), { method: 'POST', body: {} }); } catch (e) { alert(e.message); } poll(); };
  f.form.addEventListener('change', e => { if (e.target.name === 'agent') { target = e.target.value; poll(); } });
  const poll = async () => {
    const out = $('[data-status]', el);
    if (!out || !el.classList.contains('active')) return;
    let s;
    try { s = await api('/api/simulator' + q()); } catch (e) { out.innerHTML = `<div class="card">${chip('fail')} ${esc(e.message)}</div>`; return; }
    if (!s.running) { out.innerHTML = '<div class="card empty">The simulator is stopped. Choose services and press Start.</div>'; return; }
    const L = s.listeners || [];
    const up = L.filter(x => x.ok).length;
    const hits = L.reduce((a, x) => a + x.hits, 0);
    out.innerHTML = `<div class="card"><div class="tiles">${tile('Listening', `${up}<small>of ${L.length}</small>`)}${tile('Requests answered', hits)}${Object.entries(s.counters || {}).map(([k, n]) => tile(k, n)).join('')}${tile('Domain', `<span style="font-size:14px">${esc(s.domain)}</span>`)}</div>
      <div class="muted" style="margin-bottom:8px">Running since ${fmtTime(s.started)} on ${esc(s.bind)}. DNS answers: ${esc(s.answer_ip)}. ${s.services.includes('radius') ? `RADIUS user: ${esc(s.radius.user)}${s.radius.vlan ? ', VLAN ' + esc(s.radius.vlan) : ''}.` : ''}</div>
      <div class="tablewrap"><table><tr><th>Service</th><th>Port</th><th>State</th><th class="num">Hits</th><th>Last client</th><th>Last seen</th></tr>
      ${L.map(x => `<tr><td>${esc(x.service)}</td><td class="mono">${esc(x.proto)}/${x.port}${x.tls ? ' (TLS)' : ''}${x.label ? ` <span class="muted">${esc(x.label)}</span>` : ''}</td><td>${x.ok ? chip('pass').replace('PASS', 'LISTENING') : chip('fail').replace('FAIL', 'DOWN') + ` <span class="muted">${esc(x.error || '')}</span>`}</td>
        <td class="num">${x.hits}</td><td class="mono">${esc(x.last_peer || '–')}</td><td class="muted">${x.last_ts ? ago(x.last_ts) : '–'}</td></tr>`).join('')}</table></div></div>
      ${s.dhcp ? `<div class="card"><h3 style="margin-top:0">DHCP leases <span class="muted" style="font-weight:400">(${esc(s.dhcp.mode)})</span></h3>${s.dhcp.leases.length ? `<table><tr><th>Client MAC</th><th>Address</th><th class="num">Expires in</th></tr>${s.dhcp.leases.map(l => `<tr><td class="mono">${esc(l.mac)}</td><td class="mono">${esc(l.ip)}</td><td class="num">${l.expires_in} s</td></tr>`).join('')}</table>` : '<div class="muted">No leases.</div>'}</div>` : ''}
      <div class="card"><h3 style="margin-top:0">Requests received</h3>${(s.events || []).length ? `<div class="tablewrap" style="max-height:420px"><table><tr><th>Time</th><th>Port</th><th>Client</th><th>DSCP</th><th>What happened</th></tr>
      ${s.events.map(e => `<tr><td class="muted">${new Date(e.ts * 1000).toLocaleTimeString()}</td><td class="mono">${esc(e.listener || '')}</td><td class="mono">${esc(e.peer || '')}</td><td class="mono">${e.dscp == null ? '' : esc(DSCP_NAME[e.dscp] || e.dscp)}</td><td>${esc(e.detail)}</td></tr>`).join('')}</table></div>` : '<div class="muted">No requests yet.</div>'}
      <div class="help" style="margin-top:6px">DSCP is shown for UDP services: the marking each request arrived with.</div></div>`;
  };
  clearInterval(simPoll);
  simPoll = setInterval(poll, 2500);
  poll();
};

// ---- PCAP analyzer
const SEV = { critical: ['var(--critical)', '✕', 'CRITICAL'], serious: ['var(--serious)', '!', 'SERIOUS'], warning: ['var(--warning)', '!', 'WARNING'], info: ['var(--text-2)', 'i', 'INFO'] };
const sevChip = v => `<span class="chip" style="border-color:${SEV[v][0]};color:${SEV[v][0]}">${SEV[v][1]} ${SEV[v][2]}</span>`;
const fmtBytes = b => b == null ? '–' : b >= 1e9 ? (b / 1e9).toFixed(2) + ' GB' : b >= 1e6 ? (b / 1e6).toFixed(2) + ' MB' : b >= 1e3 ? (b / 1e3).toFixed(1) + ' kB' : b + ' B';
VIEWS.pcap = el => {
  el.innerHTML = `<h1>PCAP analyzer</h1><p class="sub">Upload a capture (pcap, pcapng or gzip) or capture live on a probe. NetProbe breaks the traffic down, maps the hosts by hop distance and lists likely problems with evidence. Capture files are deleted after analysis; only the findings are kept.</p>
    <div class="seg" id="pcSeg"><button data-m="upload" class="active">Upload a capture</button><button data-m="capture">Capture live</button></div>
    <div class="card" data-form style="max-width:760px"></div><div data-out></div>`;
  const out = $('[data-out]', el);
  const setMode = m => {
    $$('#pcSeg button', el).forEach(b => b.classList.toggle('active', b.dataset.m === m));
    const F = $('[data-form]', el);
    if (m === 'upload') {
      F.innerHTML = `<form class="form"><div class="field"><label>Capture file</label><input type="file" name="file" accept=".pcap,.pcapng,.cap,.gz,.pcap.gz,.pcapng.gz" required>
        <div class="help">Up to 512 MB. Wireshark, tcpdump, switch/firewall captures (Ethernet, VLAN, Linux cooked or raw IP).</div></div>
        <div class="actions"><button class="btn primary" type="submit">▶ Analyse</button></div></form>`;
      $('form', F).onsubmit = e => { e.preventDefault(); const fd = new FormData(); fd.append('file', $('[name=file]', F).files[0]); runJob('/api/pcap', fd, out); };
    } else {
      testForm(F, 'capture', [
        [{ name: 'interface', label: 'Interface', value: 'any', help: 'e.g. eth0, ens192, any' }, { name: 'seconds', label: 'Duration (s, max 600)', type: 'number', value: 30 }],
        { name: 'bpf', label: 'Capture filter (tcpdump syntax, optional)', value: `not port ${location.port || 80}`, help: 'e.g. host 10.0.0.5 and not port 22. The default leaves out this portal\'s own traffic.' },
        { name: 'max_packets', label: 'Stop after packets', type: 'number', value: 200000 },
      ], out, null, v => v, 'Capture and analyse');
    }
  };
  $$('#pcSeg button', el).forEach(b => b.onclick = () => setMode(b.dataset.m));
  setMode('upload');
};
function renderPcap(el, j, live) {
  if (live) { el.innerHTML = `<div class="muted">${fmt(j.progress.packets || 0)} packets read…</div>`; return; }
  const s = j.summary || {}, d = j.data || {}, o = d.overview || {};
  const P = d.problems || [];
  el.innerHTML = `<div class="tiles">${tile('Packets', fmt(s.packets))}${tile('Data', fmtBytes(s.bytes))}${tile('Duration', fmt(s.duration_s, 1), 's')}${tile('Average rate', fmt(s.avg_mbps, 3), 'Mbit/s')}${tile('Hosts', s.hosts)}${tile('Conversations', s.conversations)}${tile('TCP retransmissions', fmt(s.tcp_retrans_pct, 2), '%')}${tile('DNS errors', s.dns_fail)}</div>
    <div class="muted" style="margin-bottom:10px">${esc(s.file || '')} · ${esc(s.link || '')}${o.start ? ' · ' + fmtTime(o.start) + ' → ' + new Date(o.end * 1000).toLocaleTimeString() : ''} · broadcast ${fmt(o.broadcast_pkts)} · multicast ${fmt(o.multicast_pkts)} · fragments ${fmt(o.fragments)}</div>
    <h3>Findings (${P.length})</h3>${P.length ? P.map(p => `<details class="finding" ${p.severity === 'critical' || p.severity === 'serious' ? 'open' : ''}><summary>${sevChip(p.severity)} <b>${esc(p.title)}</b> <span class="muted">${esc(p.detail)}</span></summary>
      <div class="finding-body"><div><b>What to do:</b> ${esc(p.advice)}</div>${p.evidence.length ? `<div class="log mono">${p.evidence.map(esc).join('\n')}</div>` : ''}${p.hosts.length ? `<div class="muted">Hosts: ${p.hosts.map(esc).join(', ')}</div>` : ''}</div></details>`).join('') : '<div class="card empty">✓ No problems detected in this capture.</div>'}
    <h3>Network map</h3><div data-map></div>
    <div class="grid2"><div><h3>Applications (by bytes)</h3><div data-apps></div></div><div><h3>DSCP / QoS markings</h3><div data-dscp></div></div></div>
    <h3>Traffic over time</h3><div data-tl></div>
    <div class="grid2"><div><h3>Top talkers</h3><div class="tablewrap"><table><tr><th>Host</th><th>Type</th><th class="num">Hops</th><th class="num">Sent</th><th class="num">Received</th><th>Apps</th><th class="num">Issues</th></tr>
      ${(d.talkers || []).slice(0, 20).map(h => `<tr><td class="mono">${esc(h.ip)}</td><td>${esc(h.class)}</td><td class="num">${h.hops ?? '–'}</td><td class="num">${fmtBytes(h.sent)}</td><td class="num">${fmtBytes(h.rcvd)}</td><td>${esc(h.top_apps.join(', '))}</td><td class="num">${h.issues ? '! ' + h.issues : ''}</td></tr>`).join('')}</table></div></div>
    <div><h3>DNS</h3>${kv({ Queries: d.dns?.queries, Responses: d.dns?.responses, Unanswered: d.dns?.unanswered, 'Answer codes': Object.entries(d.dns?.rcodes || {}).map(([k, v]) => k + ' ' + v).join(', '), 'Latency avg / p95 / max (ms)': d.dns?.latency_ms?.avg != null ? `${fmt(d.dns.latency_ms.avg)} / ${fmt(d.dns.latency_ms.p95)} / ${fmt(d.dns.latency_ms.max)}` : '', 'Top names': (d.dns?.top_names || []).slice(0, 6).map(x => x[0]).join(', ') })}
      <h3>TLS and web</h3>${kv({ 'TLS versions': Object.entries(d.tls?.versions || {}).map(([k, v]) => k + ' ×' + v).join(', '), 'Server names (SNI)': (d.tls?.sni || []).slice(0, 8).map(x => x[0]).join(', '), 'HTTP hosts': (d.http_hosts || []).slice(0, 8).map(x => x[0]).join(', '), ICMP: Object.entries(d.icmp || {}).map(([k, v]) => k + ' ×' + v).join(', ') })}</div></div>
    <h3>Conversations</h3><div class="tablewrap" style="max-height:420px"><table><tr><th>A</th><th>B</th><th>App</th><th class="num">Packets</th><th class="num">Bytes</th><th class="num">Mbit/s</th><th>DSCP</th><th class="num">Retrans</th><th class="num">RST</th><th class="num">Zero win</th></tr>
      ${(d.conversations || []).map(c => `<tr><td class="mono">${esc(c.a)}${c.a_port ? ':' + c.a_port : ''}</td><td class="mono">${esc(c.b)}${c.b_port ? ':' + c.b_port : ''}</td><td>${esc(c.app)}</td><td class="num">${fmt(c.packets)}</td><td class="num">${fmtBytes(c.bytes)}</td><td class="num">${fmt(c.mbps, 3)}</td><td class="mono">${esc(DSCP_NAME[String(c.dscp)] || c.dscp)}</td><td class="num">${c.retrans || ''}</td><td class="num">${c.rst || ''}</td><td class="num">${c.zero_win || ''}</td></tr>`).join('')}</table></div>`;
  pcapMap($('[data-map]', el), d.map || { nodes: [], edges: [] });
  const apps = (d.apps || []).slice(0, 12);
  barChart($('[data-apps]', el), apps.map(a => ({ label: a.name, value: a.bytes / 1e6, tip: `<b>${esc(a.name)}</b><br>${fmtBytes(a.bytes)} · ${fmt(a.packets)} packets` })), { unit: 'MB', labelW: 120 });
  barChart($('[data-dscp]', el), (d.dscp || []).map(x => ({ label: (DSCP_NAME[String(x.dscp)] || 'DSCP ' + x.dscp), value: x.packets, color: 'var(--s3)', tip: `<b>DSCP ${x.dscp}</b> ${esc(DSCP_NAME[String(x.dscp)] || '')}<br>${fmt(x.packets)} packets · ${fmtBytes(x.bytes)}` })), { unit: 'pkts', labelW: 120 });
  lineChart($('[data-tl]', el), [{ name: 'Mbit/s', color: 'var(--s1)', points: (d.timeline || []).map(p => ({ x: p.t, y: p.mbps })) }], { unit: 'Mbit/s', xFmt: n => n.toFixed(0) + 's', xTip: n => `t = ${n.toFixed(0)} s`, height: 180 });
}
function pcapMap(el, m) {
  if (!m.nodes.length) { el.innerHTML = '<div class="card empty">No IP hosts to map.</div>'; return; }
  const hopVals = [...new Set(m.nodes.filter(n => n.type === 'host' && n.hops > 0).map(n => n.hops))].sort((a, b) => a - b);
  const colOf = n => n.type === 'router' ? 1 : n.hops === 0 ? 0 : n.hops == null ? hopVals.length + 2 : 2 + hopVals.indexOf(n.hops);
  const cols = {};
  m.nodes.forEach(n => { n.col = colOf(n); (cols[n.col] = cols[n.col] || []).push(n); });
  const colW = 170, rowH = 64, maxRows = Math.max(...Object.values(cols).map(c => c.length));
  const H = Math.max(220, maxRows * rowH + 70), maxCol = Math.max(...Object.keys(cols).map(Number));
  const W = (maxCol + 1) * colW + 100;
  const pos = {};
  for (const [c, list] of Object.entries(cols)) {
    list.sort((a, b) => b.bytes - a.bytes);
    const off = (H - 30 - list.length * rowH) / 2 + rowH / 2 + 30;
    list.forEach((n, i) => { n.x = 70 + Number(c) * colW; n.y = off + i * rowH; pos[n.id] = n; });
  }
  const colTitle = c => c === 0 ? 'local segment' : c === 1 ? 'gateway' : c === hopVals.length + 2 ? 'hops unknown' : `${hopVals[c - 2]} hop${hopVals[c - 2] === 1 ? '' : 's'} away`;
  const heads = Object.keys(cols).map(c => `<text class="dim" x="${70 + c * colW}" y="16" text-anchor="middle">${esc(colTitle(Number(c)))}</text>`).join('');
  const maxB = Math.max(1, ...m.edges.map(e => e.bytes));
  const es = m.edges.map((e, i) => {
    const a = pos[e.a], b = pos[e.b];
    if (!a || !b) return '';
    const mx = (a.x + b.x) / 2, w = 1.5 + 5 * Math.sqrt(e.bytes / maxB);
    return `<g data-e="${i}"><path d="M${a.x} ${a.y} C${mx} ${a.y} ${mx} ${b.y} ${b.x} ${b.y}" fill="none" stroke="transparent" stroke-width="12"/><path d="M${a.x} ${a.y} C${mx} ${a.y} ${mx} ${b.y} ${b.x} ${b.y}" fill="none" stroke="${e.issues ? 'var(--serious)' : 'var(--text-2)'}" stroke-opacity=".75" stroke-width="${w.toFixed(1)}" ${e.issues ? 'stroke-dasharray="6 3"' : ''}/></g>`;
  }).join('');
  const fillOf = n => n.type === 'router' ? 'var(--s3)' : n.class === 'public' ? 'var(--s2)' : 'var(--s1)';
  const ns = m.nodes.map((n, i) => `<g data-n="${i}">${n.issues && n.issues.length ? `<circle cx="${n.x}" cy="${n.y}" r="17" fill="none" stroke="var(--serious)" stroke-width="2"/><text x="${n.x + 15}" y="${n.y - 10}" fill="var(--serious)" font-weight="700">!</text>` : ''}
    ${n.type === 'router' ? `<rect x="${n.x - 12}" y="${n.y - 12}" width="24" height="24" rx="5" fill="${fillOf(n)}" stroke="var(--page)" stroke-width="2"/>` : `<circle cx="${n.x}" cy="${n.y}" r="12" fill="${fillOf(n)}" stroke="var(--page)" stroke-width="2"/>`}
    <text x="${n.x}" y="${n.y + 28}" text-anchor="middle">${esc(n.type === 'router' ? (n.ip || 'router') : n.id)}</text>
    <text class="dim" x="${n.x}" y="${n.y + 41}" text-anchor="middle">${esc(n.type === 'router' ? n.mac : (n.apps || []).slice(0, 2).join(', '))}</text></g>`).join('');
  el.innerHTML = `<div class="legend"><span><i style="background:var(--s1)"></i>private host</span><span><i style="background:var(--s2)"></i>public host</span><span><i style="background:var(--s3);border-radius:3px"></i>router (inferred from MAC)</span><span><i style="border:2px solid var(--serious)"></i>! host with findings</span><span>line width = traffic · dashed = retransmissions/resets</span></div>
    <div class="map" style="max-height:640px"><svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">${heads}${es}${ns}</svg></div>
    <div class="help">Hop distance is estimated from each sender's IP TTL (initial 64/128/255 minus the TTL seen at the capture point).</div>`;
  $$('[data-n]', el).forEach(g => {
    const n = m.nodes[g.dataset.n];
    g.addEventListener('mousemove', e => showTip(e, n.type === 'router'
      ? `<b>Router / gateway</b><br>MAC ${esc(n.mac)}${n.ip ? '<br>IP ' + esc(n.ip) : ''}<br>fronts ${n.fronts} remote address(es)`
      : `<b>${esc(n.id)}</b> <span class="muted">${esc(n.class)}</span><br>${n.hops == null ? 'hop distance unknown (only received traffic)' : n.hops + ' hop(s) from the capture point'}<br>${fmtBytes(n.bytes)} · ${esc((n.apps || []).join(', '))}${n.macs && n.macs.length ? '<br>MAC ' + esc(n.macs.join(', ')) : ''}${n.issues.length ? '<br><b>! ' + n.issues.map(esc).join('<br>! ') + '</b>' : ''}`));
    g.addEventListener('mouseleave', hideTip);
  });
  $$('[data-e]', el).forEach(g => {
    const e = m.edges[g.dataset.e];
    g.addEventListener('mousemove', ev => showTip(ev, `<b>${esc(e.a.replace('router:', 'router '))} ↔ ${esc(e.b.replace('router:', 'router '))}</b><br>${fmtBytes(e.bytes)} · ${fmt(e.packets)} packets<br>${esc(e.apps.join(', '))}${e.issues ? `<br><b>! ${e.issues} conversation(s) with retransmissions/resets</b>` : ''}`));
    g.addEventListener('mouseleave', hideTip);
  });
}

// ------------------------------------------------------------------ AI
function md(t) {  // small, safe markdown: escape first, then headings, bullets, bold, code
  const lines = esc(t || '').split('\n');
  let html = '', inList = false;
  for (const raw of lines) {
    let l = raw.replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>');
    const li = l.match(/^\s*(?:[-*]|\d+\.)\s+(.*)$/);
    if (li) { if (!inList) { html += '<ul>'; inList = true; } html += `<li>${li[1]}</li>`; continue; }
    if (inList) { html += '</ul>'; inList = false; }
    const h = l.match(/^#{1,4}\s+(.*)$/);
    html += h ? `<div class="md-h">${h[1]}</div>` : l.trim() ? `<p>${l}</p>` : '';
  }
  return html + (inList ? '</ul>' : '');
}
const aiBox = rid => INFO.ai_enabled ? `<div class="ai-box" data-ai="${rid}"><div class="ai-row"><button class="btn sm" data-ai-go>✦ Ask AI about this result</button><input data-ai-q placeholder="Optional question, e.g. why is the loss only on EF?"></div><div data-ai-out></div></div>` : '';
function bindAiBox(root) {
  const box = $('[data-ai]', root);
  if (!box) return;
  $('[data-ai-go]', box).onclick = async () => {
    const out = $('[data-ai-out]', box);
    out.innerHTML = `<div class="muted">${chip('running')} Claude is analysing the result…</div>`;
    try {
      const r = await api('/api/ai/analyze', { method: 'POST', body: { result_id: Number(box.dataset.ai), question: $('[data-ai-q]', box).value } });
      out.innerHTML = `<div class="ai-reply">${md(r.reply)}</div><div class="help">AI-generated analysis (${esc(r.model || '')}) - verify before acting.</div>`;
    } catch (e) { out.innerHTML = `<div class="hint">${esc(e.message)}</div>`; }
  };
}
VIEWS.assistant = el => {
  if (!INFO.ai_enabled) {
    el.innerHTML = `<h1>AI assistant</h1><div class="card empty">The AI assistant is turned off. An administrator can enable it in <a href="#integrations">AI &amp; integrations</a>.</div>`;
    return;
  }
  el.innerHTML = `<h1>AI assistant</h1><p class="sub">Ask about your network in plain language. The assistant reads NetProbe results, alerts and monitors${INFO.ai_tests ? ' and can run tests' : ''}, and explains what it finds. Answers are AI-generated: verify before acting.</p>
    <div class="card chat"><div class="chat-log" data-log><div class="muted">Try: “Why did the branch RADIUS monitor fail last night?”, “Summarise today's failing tests”, “Is voice traffic keeping its EF marking to 10.20.0.6?”</div></div>
    <form class="chat-in" data-f><textarea name="q" rows="2" placeholder="Ask the assistant…" required></textarea><button class="btn primary" type="submit">Send</button></form></div>`;
  const hist = [], log = $('[data-log]', el), form = $('[data-f]', el);
  const add = (who, html) => { const d = document.createElement('div'); d.className = 'msg ' + who; d.innerHTML = html; log.appendChild(d); log.scrollTop = 1e9; return d; };
  form.onsubmit = async e => {
    e.preventDefault();
    const q = form.q.value.trim();
    if (!q) return;
    if (hist.length === 0) log.innerHTML = '';
    form.q.value = '';
    add('user', esc(q));
    hist.push({ role: 'user', content: q });
    const box = add('bot', `<div class="muted">${chip('running')} thinking…</div>`);
    form.querySelector('button').disabled = true;
    try {
      const { id } = await api('/api/ai/chat', { method: 'POST', body: { messages: hist } });
      for (;;) {
        await new Promise(r => setTimeout(r, 1000));
        const st = await api('/api/ai/chat/' + id);
        const steps = st.steps.map(x => `<div class="step">${x.status === 'running' ? '●' : x.status === 'error' ? '✕' : '✓'} <span class="mono">${esc(x.tool)}</span> <span class="muted">${esc(JSON.stringify(x.input)).slice(0, 160)}</span></div>`).join('');
        if (st.status === 'running') { box.innerHTML = steps + `<div class="muted">${chip('running')} working…</div>`; continue; }
        if (st.status === 'error') { box.innerHTML = steps + `<div class="hint">${esc(st.error)}</div>`; hist.pop(); break; }
        box.innerHTML = (steps ? `<details class="steps"><summary>${st.steps.length} tool call(s)</summary>${steps}</details>` : '') + `<div class="ai-reply">${md(st.reply)}</div>`;
        hist.push({ role: 'assistant', content: st.reply });
        break;
      }
    } catch (err) { box.innerHTML = `<div class="hint">${esc(err.message)}</div>`; hist.pop(); }
    form.querySelector('button').disabled = false;
    log.scrollTop = 1e9;
  };
  form.q.addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); form.requestSubmit(); } });
};
VIEWS.integrations = async el => {
  const s = await api('/api/settings');
  el.innerHTML = `<h1>AI &amp; integrations</h1><p class="sub">Connect AI agents to this probe, and turn on Claude-powered analysis inside the portal.</p>
    <div class="grid2"><div class="card"><h3 style="margin-top:0">AI agent connection (MCP)</h3>
      <p class="muted">AI agents and assistants that support the Model Context Protocol (for example Claude Code, Claude Desktop, or your own agent) can connect to this probe, read results, alerts and monitors and, if allowed below, run tests.</p>
      <div>${s.mcp_enabled ? chip('pass').replace('PASS', 'ENABLED') : '<span class="chip">○ NOT ENABLED</span>'}</div>
      <div class="actions" style="margin-top:10px"><button class="btn primary" data-gen>${s.mcp_enabled ? 'Generate a new token' : 'Enable and generate token'}</button>${s.mcp_enabled ? '<button class="btn danger" data-rev>Revoke access</button>' : ''}</div>
      <div data-tok></div>
      <div class="help" style="margin-top:8px">Endpoint: <span class="mono">${esc(location.origin)}/mcp</span> (Streamable HTTP, bearer token). Serve the portal over HTTPS (--cert/--key) when agents connect over the network.</div></div>
    <div class="card"><h3 style="margin-top:0">Built-in AI analysis (Claude)</h3>
      <div data-form></div>
      <div class="hint" style="margin-top:10px"><b>Privacy:</b> when you press Ask AI or use the assistant, the result data involved (host names, IP addresses, test details) is sent to Anthropic's API using your API key. Secrets such as RADIUS shared secrets are masked first. Nothing is sent while this is off.</div>
      ${s.ai_sdk ? '' : '<div class="hint">The Anthropic Python SDK is not installed on this probe: run <code>sudo ./install.sh --with-ai</code> or <code>pip install anthropic</code>.</div>'}</div></div>
    <div class="card"><h3 style="margin-top:0">AI activity log</h3><div data-log class="muted">Loading…</div></div>`;
  buildForm($('[data-form]', el), [
    { name: 'ai_enabled', label: 'Enable AI analysis and the AI assistant', type: 'checkbox', value: !!s.ai_enabled },
    { name: 'anthropic_api_key', label: `Claude API key ${s.ai_key_set ? '(set via ' + s.ai_key_source + ' - leave blank to keep)' : ''}`, type: 'password', placeholder: s.ai_key_set ? '••••••••••••' : 'sk-ant-…', help: 'From the Claude Console (platform.claude.com). Stored on this probe only; never shown again. Or set ANTHROPIC_API_KEY for the service.' },
    { name: 'ai_model', label: 'Model', value: s.ai_model, help: 'Default claude-opus-5-5.' },
    { name: 'ai_allow_tests', label: 'Allow AI (assistant and connected agents) to run tests', type: 'checkbox', value: !!s.ai_allow_tests, help: 'Tests are capped (30 s bandwidth, 60 s capture); flood-mode tests are always refused for AI.' },
  ], async v => {
    if (!v.anthropic_api_key) delete v.anthropic_api_key;
    try { await api('/api/settings', { method: 'POST', body: v }); await refreshSide(); VIEWS.integrations(el); } catch (e) { alert(e.message); }
  }, 'Save');
  $('[data-gen]', el).onclick = async () => {
    const r = await api('/api/mcp/token', { method: 'POST' });
    $('[data-tok]', el).innerHTML = `<div class="hint" style="margin-top:10px"><b>Copy this token now - it is shown only once.</b> Any earlier token stops working.<pre class="log">${esc(r.token)}</pre>
      Claude Code:<pre class="log">claude mcp add --transport http netprobe ${esc(r.url)} \\
  --header "Authorization: Bearer ${esc(r.token)}"</pre>Other MCP clients: server URL <span class="mono">${esc(r.url)}</span>, header <span class="mono">Authorization: Bearer &lt;token&gt;</span>.</div>`;
    const b = $('[data-gen]', el); b.textContent = 'Generate a new token';
  };
  const rev = $('[data-rev]', el);
  if (rev) rev.onclick = async () => { if (confirm('Revoke MCP access? Connected AI agents will be refused.')) { await api('/api/mcp/token', { method: 'DELETE' }); VIEWS.integrations(el); } };
  const lg = await api('/api/ai/log').catch(() => []);
  $('[data-log]', el).innerHTML = lg.length ? `<div class="tablewrap"><table><tr><th>Time</th><th>Caller</th><th>Tool</th><th>Arguments</th><th>Result</th><th class="num">ms</th></tr>${lg.map(x => `<tr><td class="muted">${fmtTime(x.ts)}</td><td>${esc(x.actor)}</td><td class="mono">${esc(x.tool)}</td><td class="mono">${esc(JSON.stringify(x.args)).slice(0, 140)}</td><td>${x.ok ? '✓ ok' : '✕ error'}</td><td class="num">${x.ms}</td></tr>`).join('')}</table></div>` : 'No AI tool calls since the portal started.';
};

// ---- QoS
VIEWS.qos = el => {
  el.innerHTML = `<h1>QoS / DSCP tagging test</h1><p class="sub">Sends probes marked with each DSCP class to a NetProbe server. The far end reports the DSCP it <i>actually received</i>, so you can see whether
    the network trusts, re-marks or bleaches your markings, in both directions, along with per-class loss, latency and jitter.</p>
    <div class="grid2"><div class="card" data-form></div><div data-out><div class="card empty">Needs a NetProbe listener on the far end (Bandwidth → Server, or <code>--server-only</code>).</div></div></div>`;
  const classes = DSCP.filter(([v]) => [0, 8, 10, 18, 24, 26, 34, 40, 46, 48].includes(Number(v)));
  testForm($('[data-form]', el), 'qos', [
    { name: 'host', label: 'NetProbe server address', required: true },
    [{ name: 'port', label: 'UDP port', type: 'number', value: INFO.default_port || 5210 }, { name: 'count', label: 'Probes per class', type: 'number', value: 50 }],
    { name: 'interval_ms', label: 'Probe interval (ms)', type: 'number', value: 20 },
    { name: 'classes', label: 'DSCP classes', type: 'multi', value: [0, 10, 18, 26, 34, 46, 48], options: classes },
  ], $('[data-out]', el), renderQos);
};

// ---- Traceroute
VIEWS.trace = el => {
  el.innerHTML = `<h1>Traceroute &amp; path analysis</h1><p class="sub">MTR-style hop-by-hop analysis with a visual map. Several rounds give per-hop loss and latency spread.</p>
    <div class="card" data-form></div><div data-out></div>`;
  testForm($('[data-form]', el), 'trace', [
    [{ name: 'host', label: 'Destination', required: true, placeholder: '8.8.8.8 or host.example.com' }, { name: 'mode', label: 'Probe type', type: 'select', options: [['icmp', 'ICMP echo'], ['udp', 'UDP'], ['tcp', 'TCP SYN (system traceroute)']] }],
    [{ name: 'rounds', label: 'Rounds (MTR-style)', type: 'number', value: 3 }, { name: 'probes', label: 'Probes per hop per round', type: 'number', value: 3 }],
    [{ name: 'max_hops', label: 'Max hops', type: 'number', value: 30 }, { name: 'timeout', label: 'Probe timeout (s)', type: 'number', value: 2, step: 'any' }],
    [{ name: 'port', label: 'Destination port', type: 'number', value: 33434, show: v => v.mode !== 'icmp', help: 'TCP: e.g. 443 to trace through firewalls' }, { name: 'dscp', label: 'DSCP marking', type: 'select', value: '0', options: DSCP }],
    { name: 'engine', label: 'Engine', type: 'select', options: [['auto', 'Auto (native raw sockets when root)'], ['native', 'Native'], ['system', 'System traceroute']] },
  ], $('[data-out]', el), renderTrace, v => { v.dscp = Number(v.dscp); return v; });
  $('[name=mode]', el).addEventListener('change', e => { $('[name=port]', el).value = e.target.value === 'tcp' ? 443 : 33434; });
};

// ---- Topology
VIEWS.topology = async el => {
  el.innerHTML = `<h1>Network map</h1><p class="sub">All traced paths merged into one topology: shared routers collapse into single nodes, so you see where paths diverge.</p>
    <div class="card"><div class="row2" style="max-width:560px"><div class="form"><label>Time range</label><select id="topoRange"><option value="86400">Last 24 hours</option><option value="604800" selected>Last 7 days</option><option value="2592000">Last 30 days</option><option value="0">All</option></select></div>
    <div class="form"><label>Latest trace per destination only</label><select id="topoLatest"><option value="1">Yes</option><option value="0">No, all traces</option></select></div></div></div>
    <div class="card" id="topoMap"></div>`;
  const draw = async () => {
    const r = Number($('#topoRange').value);
    let tr = await api('/api/results?kind=trace&full=1&limit=300' + (r ? '&since=' + (Date.now() / 1000 - r) : ''));
    tr = tr.filter(t => t.data && t.data.hops && t.data.hops.length);
    if ($('#topoLatest').value === '1') { const seen = new Set(); tr = tr.filter(t => !seen.has(t.target) && seen.add(t.target)); }
    if (!tr.length) { $('#topoMap').innerHTML = '<div class="empty">No traceroute results in this range. Run some traces first.</div>'; return; }
    $('#topoMap').innerHTML = `<div class="muted">${tr.length} path(s): ${tr.map(t => esc(t.target)).join(', ')}</div><div data-m></div>`;
    topologyMap($('[data-m]', $('#topoMap')), tr);
  };
  $('#topoRange').onchange = draw; $('#topoLatest').onchange = draw;
  draw();
};

// ---- Reports
VIEWS.reports = async el => {
  el.innerHTML = `<h1>Reports</h1><p class="sub">Network statistics across all stored test results.</p>
    <div class="card noprint"><div style="display:flex;gap:12px;flex-wrap:wrap;align-items:end" class="form">
      <div><label>Time range</label><select id="repRange"><option value="86400">Last 24 hours</option><option value="604800" selected>Last 7 days</option><option value="2592000">Last 30 days</option><option value="0">All time</option></select></div>
      <div><label>Test type</label><select id="repKind"><option value="">All</option><option value="perf">Bandwidth</option><option value="qos">QoS</option><option value="trace">Traceroute</option><option value="service">Service tests</option><option value="pcap">PCAP</option></select></div>
      <div class="actions" style="margin:0"><a class="btn" id="expCsv">⤓ CSV</a><a class="btn" id="expJson">⤓ JSON</a><a class="btn" id="expHtml" target="_blank">HTML report</a><button class="btn" onclick="print()">Print / PDF</button>
      <button class="btn danger" id="repClear">Delete all</button></div></div></div>
    <div id="repBody"></div>`;
  const load = async () => {
    const r = Number($('#repRange').value), kind = $('#repKind').value;
    const q = (r ? 'since=' + (Date.now() / 1000 - r) : '') + (kind ? '&kind=' + kind : '');
    $('#expCsv').href = '/api/export.csv?' + q; $('#expJson').href = '/api/export.json?' + q; $('#expHtml').href = '/report.html?' + q;
    const rows = await api('/api/results?limit=2000&' + q);
    const n = rows.length, cnt = st => rows.filter(x => x.status === st).length;
    const perfs = rows.filter(x => x.kind === 'perf' && x.summary.mbps != null).reverse();
    const icmp = rows.filter(x => x.subtype === 'icmp' && x.summary.avg_ms != null).reverse();
    const dns = rows.filter(x => x.subtype === 'dns' && x.summary.avg_ms != null).reverse();
    const traces = rows.filter(x => x.kind === 'trace' && x.summary.dest_avg_ms != null).reverse();
    const udp = perfs.filter(x => x.summary.protocol === 'UDP' && x.summary.loss_pct != null);
    const avg = (a, f) => a.length ? a.reduce((s, x) => s + f(x), 0) / a.length : null;
    const groups = {};
    rows.forEach(x => { const k = x.kind + '/' + x.subtype, g = groups[k] = groups[k] || { n: 0, pass: 0, warn: 0, fail: 0, dur: 0 }; g.n++; g[x.status] = (g[x.status] || 0) + 1; g.dur += x.duration || 0; });
    const byTarget = {};
    perfs.forEach(x => { (byTarget[x.target] = byTarget[x.target] || []).push(x.summary.mbps); });
    $('#repBody').innerHTML = `<div class="tiles">${tile('Tests', n)}${tile('Pass rate', n ? Math.round(cnt('pass') / n * 100) : '–', '%')}${tile('✓ Pass', cnt('pass'))}${tile('! Warn', cnt('warn'))}${tile('✕ Fail', cnt('fail'))}
      ${tile('Avg throughput', fmt(avg(perfs, x => x.summary.mbps)), 'Mbit/s')}${tile('Peak throughput', perfs.length ? fmt(Math.max(...perfs.map(x => x.summary.mbps))) : '–', 'Mbit/s')}
      ${tile('Avg UDP loss', fmt(avg(udp, x => x.summary.loss_pct), 3), '%')}${tile('Avg ICMP RTT', fmt(avg(icmp, x => x.summary.avg_ms), 3), 'ms')}${tile('Avg DNS time', fmt(avg(dns, x => x.summary.avg_ms), 3), 'ms')}</div>
      <div class="grid2" style="grid-template-columns:1fr 1fr">
        <div class="card"><h3 style="margin-top:0">Throughput over time (Mbit/s)</h3><div id="chTp"></div></div>
        <div class="card"><h3 style="margin-top:0">ICMP latency over time (ms)</h3><div id="chIcmp"></div></div>
        <div class="card"><h3 style="margin-top:0">Traceroute end-to-end RTT (ms)</h3><div id="chTr"></div></div>
        <div class="card"><h3 style="margin-top:0">Average throughput by server (Mbit/s)</h3><div id="chTgt"></div></div></div>
      <div class="card"><h3 style="margin-top:0">Results by test type</h3><table><tr><th>Test</th><th class="num">Runs</th><th class="num">✓ Pass</th><th class="num">! Warn</th><th class="num">✕ Fail</th><th class="num">Pass rate</th><th class="num">Avg duration s</th></tr>
        ${Object.entries(groups).sort().map(([k, g]) => `<tr><td>${esc(k)}</td><td class="num">${g.n}</td><td class="num">${g.pass}</td><td class="num">${g.warn}</td><td class="num">${g.fail}</td><td class="num">${Math.round(g.pass / g.n * 100)}%</td><td class="num">${fmt(g.dur / g.n, 1)}</td></tr>`).join('') || '<tr><td colspan=7 class="muted">No data</td></tr>'}</table></div>
      <div class="card"><h3 style="margin-top:0">All results <span class="muted">(${n}) – click a row for full detail</span></h3>${resultsTable(rows, true)}</div>`;
    const spanS = rows.length ? rows[0].ts - rows[rows.length - 1].ts : 0;
    const tf = t => { const d = new Date(t * 1000);
      if (spanS < 3600) return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      if (spanS < 86400) return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
      return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) + ' ' + d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); };
    const series = (arr, f, label) => arr.map(x => ({ x: x.ts, y: f(x), tip: `${x.target}${label ? ' · ' + label(x) : ''}` }));
    lineChart($('#chTp'), [{ name: 'Mbit/s', color: 'var(--s1)', points: series(perfs, x => x.summary.mbps, x => x.subtype) }], { unit: 'Mbit/s', xFmt: tf, xTip: n => new Date(n * 1000).toLocaleString(), markers: true });
    lineChart($('#chIcmp'), [{ name: 'avg RTT', color: 'var(--s1)', points: series(icmp, x => x.summary.avg_ms, x => 'loss ≤ ' + x.summary.max_loss_pct + '%') }], { unit: 'ms', xFmt: tf, xTip: n => new Date(n * 1000).toLocaleString(), yFmt: n => +n.toFixed(3), markers: true });
    lineChart($('#chTr'), [{ name: 'RTT', color: 'var(--s1)', points: series(traces, x => x.summary.dest_avg_ms, x => x.summary.hops + ' hops') }], { unit: 'ms', xFmt: tf, xTip: n => new Date(n * 1000).toLocaleString(), yFmt: n => +n.toFixed(3), markers: true });
    barChart($('#chTgt'), Object.entries(byTarget).map(([t, v]) => ({ label: t, value: v.reduce((a, b) => a + b, 0) / v.length, tip: `<b>${esc(t)}</b><br>avg ${fmt(v.reduce((a, b) => a + b, 0) / v.length)} Mbit/s over ${v.length} run(s)<br>min ${fmt(Math.min(...v))} · max ${fmt(Math.max(...v))}` })), { unit: 'Mbit/s', labelW: 130 });
    bindResultsTable($('#repBody'), load);
  };
  $('#repRange').onchange = load; $('#repKind').onchange = load;
  $('#repClear').onclick = async () => { if (confirm('Delete ALL stored results?')) { await api('/api/results', { method: 'DELETE' }); load(); } };
  load();
};

// ------------------------------------------------------------------ monitors
const STATUS_COLOR = { pass: 'var(--good)', warn: 'var(--warning)', fail: 'var(--critical)' };
const METRICS = {
  perf: [['mbps', 'Throughput', 'Mbit/s'], ['loss_pct', 'UDP loss', '%'], ['jitter_ms', 'Jitter', 'ms'], ['retransmits', 'TCP retransmits', '']],
  qos: [['min_mos', 'Lowest voice MOS', ''], ['worst_loss_pct', 'Worst class loss', '%'], ['remarked', 'Re-marked classes', '']],
  trace: [['dest_avg_ms', 'End-to-end RTT', 'ms'], ['hops', 'Hop count', ''], ['dest_loss_pct', 'Destination loss', '%']],
  'service/icmp': [['avg_ms', 'Average RTT', 'ms'], ['max_loss_pct', 'Packet loss', '%'], ['min_mos', 'Voice MOS', '']],
  'service/dns': [['avg_ms', 'Resolution time', 'ms'], ['failed', 'Failed queries', '']],
  'service/ntp': [['max_abs_offset_ms', 'Clock offset', 'ms'], ['avg_delay_ms', 'Delay', 'ms']],
  'service/http': [['avg_total_ms', 'Response time', 'ms'], ['avg_ttfb_ms', 'Time to first byte', 'ms'], ['min_cert_days', 'Certificate days left', 'days']],
  'service/radius': [['avg_ms', 'Authentication time', 'ms']],
  'service/ad': [['healthy', 'Healthy DCs', '']],
  'service/mtu': [['min_path_mtu', 'Path MTU', 'bytes']],
  'service/ports': [['open', 'Open ports', '']],
  'service/print': [['reachable', 'Printers reachable', '']],
  'service/dhcp': [['offer_ms', 'Offer time', 'ms'], ['answered', 'Servers answering', '']],
  'service/snmp': [['avg_ms', 'Response time', 'ms'], ['answered', 'Devices answering', '']],
  'service/tacacs': [['avg_ms', 'Authentication time', 'ms']],
  'service/sip': [['rtt_ms', 'SIP response time', 'ms'], ['mos', 'Voice MOS', ''], ['loss_pct', 'Media loss', '%'], ['jitter_ms', 'Media jitter', 'ms']],
};
const metricsFor = (kind, sub) => METRICS[kind === 'service' ? 'service/' + sub : kind] || [];
const ago = t => { if (!t) return 'never'; const d = Date.now() / 1000 - t; return d < 60 ? Math.round(d) + 's ago' : d < 3600 ? Math.round(d / 60) + ' min ago' : d < 86400 ? (d / 3600).toFixed(1) + ' h ago' : (d / 86400).toFixed(1) + ' d ago'; };
const every = s => s >= 86400 ? 'daily' : s >= 3600 ? `every ${s / 3600} h` : `every ${s / 60} min`;

function statusStrip(results) {
  return `<div class="strip">${results.map(r => `<i data-sr="${r.id}" style="background:${STATUS_COLOR[r.status] || 'var(--silent)'}" title="${esc(new Date(r.ts * 1000).toLocaleString() + ' · ' + r.status.toUpperCase())}"></i>`).join('')}</div>`;
}
function monitorCard(m, strip = '') {
  const st = m.running ? 'running' : m.last_status && ['pass', 'warn', 'fail'].includes(m.last_status) ? m.last_status : null;
  return `<div class="mon" data-mon="${m.id}" style="${m.enabled ? '' : 'opacity:.55'}">
    <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">${st ? chip(st) : `<span class="chip info">${m.enabled ? '… PENDING' : 'PAUSED'}</span>`}
      <span class="noprint" style="display:flex;gap:4px"><button class="btn sm" data-mrun="${m.id}" title="Run now">▶</button><button class="btn sm" data-mtog="${m.id}" data-en="${m.enabled}" title="${m.enabled ? 'Pause' : 'Resume'}">${m.enabled ? '❚❚' : '↻'}</button></span></div>
    <div class="t">${esc(m.name)}</div>
    <div class="m">${esc(m.kind)}/${esc(m.subtype)} → <span class="mono">${esc((m.target || '').slice(0, 40))}</span></div>
    <div class="m">${every(m.interval_s)} · ${m.agent ? 'from agent ' + esc(m.agent) : 'local probe'} · last ${ago(m.last_run)}</div>
    ${m.last_summary ? `<div class="v">${keyMetric({ kind: m.kind, subtype: m.subtype, summary: m.last_summary })}</div>` : ''}${strip}</div>`;
}
function bindMonitorCards(el, reload) {
  $$('[data-mon]', el).forEach(c => c.addEventListener('click', e => { if (!e.target.closest('button')) location.hash = '#monitors/' + c.dataset.mon; }));
  $$('[data-mrun]', el).forEach(b => b.onclick = async () => { await api(`/api/monitors/${b.dataset.mrun}/run`, { method: 'POST' }); b.textContent = '…'; setTimeout(() => reload && reload(), 1500); });
  $$('[data-mtog]', el).forEach(b => b.onclick = async () => { await api(`/api/monitors/${b.dataset.mtog}`, { method: 'PATCH', body: { enabled: b.dataset.en !== '1' } }); reload && reload(); });
}

VIEWS.monitors = async (el, arg) => {
  if (arg) return monitorDetail(el, Number(arg));
  el.innerHTML = `<h1>Monitors</h1><p class="sub">Scheduled tests that run continuously from this probe or from remote agents. Create one from any test page with <b>⏱ Schedule as monitor</b>.</p><div id="monList"><div class="empty">Loading…</div></div>`;
  const load = async () => {
    const mons = await api('/api/monitors');
    if (!mons.length) { $('#monList').innerHTML = '<div class="card empty">No monitors yet.<br><br>Open <a href="#trace">Traceroute</a>, <a href="#services">Service tests</a>, <a href="#qos">QoS</a> or <a href="#perf">Bandwidth</a>, configure a test and press <b>⏱ Schedule as monitor</b>.</div>'; return; }
    const hist = await Promise.all(mons.map(m => api(`/api/results?monitor_id=${m.id}&limit=40`).catch(() => [])));
    $('#monList').innerHTML = `<div class="legend"><span><i style="background:var(--good);border-radius:2px"></i>✓ pass</span><span><i style="background:var(--warning);border-radius:2px"></i>! warn</span><span><i style="background:var(--critical);border-radius:2px"></i>✕ fail</span><span>strip = last 40 runs, oldest → newest</span></div>
      <div class="mon-grid">${mons.map((m, i) => monitorCard(m, statusStrip(hist[i].slice().reverse()))).join('')}</div>`;
    bindMonitorCards($('#monList'), load);
  };
  await load();
};

function pathSegments(rows) {
  const segs = [];
  for (const r of rows) {
    if (!r.summary.reached || !r.data?.hops) continue;
    const hops = r.data.hops.map(h => h.ip || '*'), sig = hops.join('>');
    const last = segs[segs.length - 1];
    if (last && last.sig === sig) { last.to = r.ts; last.n++; } else segs.push({ sig, hops, from: r.ts, to: r.ts, n: 1 });
  }
  return segs;
}

async function monitorDetail(el, id) {
  const m = (await api('/api/monitors')).find(x => x.id === id);
  if (!m) { el.innerHTML = '<div class="card empty">Monitor not found. <a href="#monitors">Back</a></div>'; return; }
  el.innerHTML = `<a href="#monitors" class="muted noprint">← All monitors</a><h1>${esc(m.name)}</h1>
    <p class="sub">${esc(m.kind)}/${esc(m.subtype)} → <span class="mono">${esc(m.target)}</span> · ${every(m.interval_s)} · ${m.agent ? 'from agent ' + esc(m.agent) : 'local probe'} · ${m.enabled ? 'active' : 'paused'}</p>
    <div class="card noprint"><div style="display:flex;gap:10px;flex-wrap:wrap;align-items:end" class="form">
      <div><label>Time range</label><select id="mRange"><option value="21600">Last 6 hours</option><option value="86400" selected>Last 24 hours</option><option value="604800">Last 7 days</option><option value="2592000">Last 30 days</option></select></div>
      <div><label>Interval</label><select id="mInt">${[[60, '1 min'], [300, '5 min'], [600, '10 min'], [900, '15 min'], [1800, '30 min'], [3600, '1 h'], [21600, '6 h'], [86400, '24 h']].map(([v, l]) => `<option value="${v}" ${v === m.interval_s ? 'selected' : ''}>${l}</option>`).join('')}</select></div>
      <div class="actions" style="margin:0"><button class="btn primary" id="mRun">▶ Run now</button><button class="btn" id="mTog">${m.enabled ? '❚❚ Pause' : '↻ Resume'}</button>
      <a class="btn" href="#alerts" id="mRule">+ Alert rule</a><button class="btn danger" id="mDel">Delete</button></div></div></div>
    <div id="mBody"><div class="empty">Loading…</div></div>`;
  $('#mRun').onclick = async () => { await api(`/api/monitors/${id}/run`, { method: 'POST' }); $('#mRun').textContent = 'Running…'; setTimeout(load, 4000); };
  $('#mTog').onclick = async () => { await api(`/api/monitors/${id}`, { method: 'PATCH', body: { enabled: !m.enabled } }); monitorDetail(el, id); };
  $('#mInt').onchange = async e => { await api(`/api/monitors/${id}`, { method: 'PATCH', body: { interval_s: Number(e.target.value) } }); };
  $('#mDel').onclick = async () => { if (confirm('Delete this monitor? Its stored results are kept.')) { await api(`/api/monitors/${id}`, { method: 'DELETE' }); location.hash = '#monitors'; } };
  $('#mRule').onclick = () => { sessionStorage.setItem('np_rule_monitor', String(id)); };
  const load = async () => {
    const since = Date.now() / 1000 - Number($('#mRange').value);
    const rows = (await api(`/api/results?monitor_id=${id}&limit=3000&since=${since}${m.kind === 'trace' ? '&full=1' : ''}`)).reverse();
    const al = (await api('/api/alerts?limit=200')).filter(a => a.monitor_id === id);
    const n = rows.length, cnt = st => rows.filter(r => r.status === st).length;
    const mets = metricsFor(m.kind, m.subtype).filter(([k]) => rows.some(r => typeof r.summary[k] === 'number'));
    const last = rows[rows.length - 1];
    let h = `<div class="tiles">${tile('Runs', n)}${tile('Availability', n ? fmt(100 * (n - cnt('fail')) / n, 1) : '–', '%')}${tile('✓ Pass', cnt('pass'))}${tile('! Warn', cnt('warn'))}${tile('✕ Fail', cnt('fail'))}
      ${mets.slice(0, 2).map(([k, l, u]) => tile('Latest ' + l.toLowerCase(), last && last.summary[k] != null ? fmt(last.summary[k], 3) : '–', u)).join('')}${tile('Active alerts', al.filter(a => a.state === 'active').length)}</div>
      <div class="card"><h3 style="margin-top:0">Status timeline</h3>${n ? statusStrip(rows) : '<div class="muted">No runs in this range yet.</div>'}</div>
      <div class="grid2" style="grid-template-columns:1fr 1fr">${mets.map(([k, l, u]) => `<div class="card"><h3 style="margin-top:0">${esc(l)}${u ? ` (${esc(u)})` : ''}</h3><div data-mc="${k}"></div></div>`).join('')}</div>`;
    if (m.kind === 'trace') {
      const segs = pathSegments(rows);
      h += `<div class="card"><h3 style="margin-top:0">Path history <span class="muted" style="font-weight:400">(${segs.length} distinct path${segs.length === 1 ? '' : 's'} – new hops highlighted)</span></h3>
        ${segs.length ? `<div class="tablewrap"><table><tr><th>From</th><th>To</th><th class="num">Runs</th><th>Path</th></tr>${segs.slice().reverse().map((sg, i, arr) => {
          const prev = arr[i + 1];
          return `<tr><td class="muted">${fmtTime(sg.from)}</td><td class="muted">${fmtTime(sg.to)}</td><td class="num">${sg.n}</td><td class="mono">${sg.hops.map((ip, k) => `<span class="${prev && ip !== '*' && !prev.hops.includes(ip) ? 'chg' : ''}">${esc(ip)}</span>`).join(' → ')}</td></tr>`;
        }).join('')}</table></div>` : '<div class="muted">No complete paths yet.</div>'}</div>
        <div class="card"><h3 style="margin-top:0">Latest path</h3><div id="mMap"></div></div>`;
    }
    h += `<div class="card"><h3 style="margin-top:0">Alerts for this monitor</h3>${alertsTable(al.slice(0, 20), true)}</div>
      <div class="card"><h3 style="margin-top:0">Runs</h3>${resultsTable(rows.slice().reverse().slice(0, 100))}</div>`;
    $('#mBody').innerHTML = h;
    const tf = t => { const d = new Date(t * 1000); return Number($('#mRange').value) > 86400 ? d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }) + ' ' + d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); };
    for (const [k, l, u] of mets) {
      lineChart($(`[data-mc="${k}"]`, $('#mBody')), [{ name: l, color: 'var(--s1)', points: rows.filter(r => typeof r.summary[k] === 'number').map(r => ({ x: r.ts, y: r.summary[k], tip: r.status.toUpperCase() })) }],
        { unit: u, xFmt: tf, xTip: t => new Date(t * 1000).toLocaleString(), yFmt: v => +v.toFixed(3), height: 190 });
    }
    if (m.kind === 'trace' && last && last.data?.hops) hopMap($('#mMap'), last.data.hops, last.summary);
    bindResultsTable($('#mBody'));
    bindAlerts($('#mBody'), load);
    $$('[data-sr]', $('#mBody')).forEach(i => i.addEventListener('click', () => { const tr = $(`[data-rid="${i.dataset.sr}"]`, $('#mBody')); tr ? tr.click() : null; }));
  };
  $('#mRange').onchange = load;
  load();
}

// ------------------------------------------------------------------ alerts
function alertsTable(rows, history = false) {
  if (!rows.length) return `<div class="empty">${history ? 'No alerts.' : '✓ No active alerts.'}</div>`;
  return `<div class="tablewrap"><table><tr><th>Severity</th><th>State</th><th>Since</th><th>Last seen</th><th class="num">Count</th><th>Alert</th><th class="noprint"></th></tr>
    ${rows.map(a => `<tr><td><span class="sev ${esc(a.severity)}">${a.severity === 'critical' ? '✕' : a.severity === 'warning' ? '!' : 'i'} ${esc(a.severity.toUpperCase())}</span></td>
      <td>${a.state === 'active' ? '<b>active</b>' : `<span class="muted">cleared ${ago(a.cleared_ts)}</span>`}</td><td class="muted">${fmtTime(a.first_ts)}</td><td class="muted">${ago(a.last_ts)}</td><td class="num">${a.count}</td>
      <td>${esc(a.message)}${a.monitor_id ? ` <a href="#monitors/${a.monitor_id}">monitor →</a>` : ''}</td>
      <td class="noprint">${a.state === 'active' ? `<button class="btn sm" data-aclr="${a.id}">Clear</button>` : ''}</td></tr>`).join('')}</table></div>`;
}
function bindAlerts(el, reload) {
  $$('[data-aclr]', el).forEach(b => b.onclick = async () => { await api(`/api/alerts/${b.dataset.aclr}/clear`, { method: 'POST' }); refreshSide(); reload && reload(); });
}
const SCOPES = [['', 'Any monitored test'], ['perf', 'Bandwidth'], ['qos', 'QoS / voice'], ['trace', 'Traceroute'], ...Object.keys(METRICS).filter(k => k.startsWith('service/')).map(k => [k, 'Service: ' + k.split('/')[1].toUpperCase()])];
const COND_TEXT = r => r.condition === 'status_fail' ? 'test fails' : r.condition === 'status_not_pass' ? 'test warns or fails' : r.condition === 'path_change' ? 'route changes' : `${r.metric} ${r.op} ${r.threshold}`;

VIEWS.alerts = el => {
  el.innerHTML = `<h1>Alerts</h1><p class="sub">Rules are evaluated on every scheduled monitor run. Alerts open once, count repeats, and resolve automatically when the condition clears.</p>
    <div class="tabs" id="alTabs"><button data-t="active">Active</button><button data-t="history">History</button><button data-t="rules">Rules</button><button data-t="notify">Notifications</button></div><div id="alBody"></div>`;
  const tabs = {
    async active(b) { b.innerHTML = `<div class="card">${alertsTable(await api('/api/alerts?state=active'))}</div>`; bindAlerts(b, () => tabs.active(b)); },
    async history(b) { b.innerHTML = `<div class="card">${alertsTable(await api('/api/alerts?limit=500'), true)}</div>`; bindAlerts(b, () => tabs.history(b)); },
    async rules(b) {
      const [rules, mons] = await Promise.all([api('/api/rules'), api('/api/monitors')]);
      const monName = id => (mons.find(m => m.id === id) || {}).name || '#' + id;
      const allMetrics = {};
      Object.entries(METRICS).forEach(([sc, ms]) => ms.forEach(([k, l]) => { (allMetrics[k] = allMetrics[k] || { l, sc: [] }).sc.push(sc); }));
      b.innerHTML = `<div class="grid2"><div class="card"><h3 style="margin-top:0">New rule</h3><div id="ruleForm"></div></div>
        <div class="card"><h3 style="margin-top:0">Rules</h3><div class="tablewrap"><table><tr><th>On</th><th>Name</th><th>Applies to</th><th>Condition</th><th>Severity</th><th></th></tr>
        ${rules.map(r => `<tr><td><input type="checkbox" data-ren="${r.id}" ${r.enabled ? 'checked' : ''} style="width:auto"></td><td>${esc(r.name)}${r.webhook ? ' <span class="muted" title="custom webhook">↗</span>' : ''}</td>
          <td>${r.monitor_id ? 'monitor: ' + esc(monName(r.monitor_id)) : esc((SCOPES.find(x => x[0] === (r.kind === 'service' ? 'service/' + r.subtype : r.kind || '')) || [, r.kind])[1])}</td>
          <td class="mono">${esc(COND_TEXT(r))}</td><td><span class="sev ${esc(r.severity)}">${esc(r.severity)}</span></td><td><button class="btn sm ghost danger" data-rdel="${r.id}">✕</button></td></tr>`).join('')}</table></div></div></div>`;
      const preMon = sessionStorage.getItem('np_rule_monitor') || ''; sessionStorage.removeItem('np_rule_monitor');
      buildForm($('#ruleForm', b), [
        { name: 'name', label: 'Rule name', required: true, placeholder: 'Core path latency high' },
        { name: 'scope', label: 'Applies to', type: 'select', options: SCOPES },
        { name: 'monitor_id', label: 'Only this monitor (optional)', type: 'select', value: preMon, options: [['', 'All matching monitors'], ...mons.map(m => [String(m.id), m.name])] },
        { name: 'condition', label: 'Condition', type: 'select', value: 'metric', options: [['metric', 'Metric crosses a threshold'], ['status_fail', 'Test fails'], ['status_not_pass', 'Test warns or fails'], ['path_change', 'Route changes (traceroute)']] },
        [{ name: 'metric', label: 'Metric', type: 'select', options: Object.entries(allMetrics).map(([k, v]) => [k, `${v.l} (${k})`]), show: v => v.condition === 'metric' },
         { name: 'op', label: 'Operator', type: 'select', options: ['>', '>=', '<', '<=', '==', '!='], show: v => v.condition === 'metric' }],
        [{ name: 'threshold', label: 'Threshold', type: 'number', value: 100, step: 'any', show: v => v.condition === 'metric' },
         { name: 'severity', label: 'Severity', type: 'select', value: 'warning', options: ['critical', 'warning', 'info'] }],
        { name: 'webhook', label: 'Webhook override (optional)', placeholder: 'https://hooks.slack.com/…', help: 'Leave blank to use the global notification settings.' },
      ], async v => {
        const [kind, subtype] = v.scope.includes('/') ? v.scope.split('/') : [v.scope, ''];
        try { await api('/api/rules', { method: 'POST', body: { ...v, kind, subtype, monitor_id: v.monitor_id ? Number(v.monitor_id) : null } }); tabs.rules(b); } catch (e) { alert(e.message); }
      }, 'Add rule');
      $$('[data-ren]', b).forEach(c => c.onchange = () => api(`/api/rules/${c.dataset.ren}`, { method: 'PATCH', body: { enabled: c.checked } }));
      $$('[data-rdel]', b).forEach(x => x.onclick = async () => { if (confirm('Delete rule?')) { await api(`/api/rules/${x.dataset.rdel}`, { method: 'DELETE' }); tabs.rules(b); } });
    },
    async notify(b) {
      const st = await api('/api/settings');
      b.innerHTML = `<div class="grid2"><div class="card" id="nForm"></div><div class="card"><h3 style="margin-top:0">How notifications are sent</h3><div class="muted">
        <p><b>Webhook</b>: JSON POST with a <code>text</code> field (works with Slack and Microsoft Teams incoming webhooks) plus a structured <code>alert</code> object for SOAR / ITSM tools.</p>
        <p><b>Syslog</b>: RFC 3164 over UDP, facility local0; critical → severity 2, warning → 4, resolved → 6. Point it at your SIEM.</p>
        <p><b>Retention</b>: results and cleared alerts older than this are purged hourly.</p></div></div></div>`;
      buildForm($('#nForm', b), [
        { name: 'webhook_url', label: 'Webhook URL', value: st.webhook_url || '', placeholder: 'https://hooks.slack.com/services/…' },
        [{ name: 'syslog_host', label: 'Syslog server', value: st.syslog_host || '', placeholder: '10.0.0.50' }, { name: 'syslog_port', label: 'Syslog port (UDP)', type: 'number', value: st.syslog_port || 514 }],
        { name: 'retention_days', label: 'Keep results for (days)', type: 'number', value: st.retention_days || 90 },
      ], async v => { try { await api('/api/settings', { method: 'POST', body: v }); alert('Saved'); } catch (e) { alert(e.message); } }, 'Save');
      const t = document.createElement('button'); t.type = 'button'; t.className = 'btn'; t.textContent = 'Send test notification';
      t.onclick = async () => { await api('/api/settings/test-notify', { method: 'POST' }); t.textContent = 'Sent ✓'; };
      $('.actions', $('#nForm', b)).appendChild(t);
    },
  };
  const pick = t => { $$('#alTabs button').forEach(x => x.classList.toggle('active', x.dataset.t === t)); tabs[t]($('#alBody')); };
  $$('#alTabs button').forEach(x => x.onclick = () => pick(x.dataset.t));
  pick(sessionStorage.getItem('np_rule_monitor') ? 'rules' : 'active');
};

// ------------------------------------------------------------------ agents
VIEWS.agents = async el => {
  el.innerHTML = `<h1>Agents</h1><p class="sub">Run any test or monitor <i>from</i> remote NetProbe probes (branch offices, data centres, cloud VPCs) and compare the network from every vantage point in one portal.</p>
    <div class="grid2"><div><div class="card"><h3 style="margin-top:0">Add agent</h3><div id="agForm"></div></div>
      <div class="card"><h3 style="margin-top:0">Set up a remote agent</h3><div class="muted">On the remote Kali host:</div>
        <pre class="log">sudo ./install.sh
sudo netprobe --listen 5210 --agent-token &lt;TOKEN&gt; \\
     --auth admin:&lt;password&gt; --cert cert.pem --key key.pem</pre>
        <div class="muted">Allow this portal to reach the agent's portal port (default 8080). Use HTTPS on untrusted networks. The token lets this portal run tests on the agent; keep it secret.</div></div></div>
    <div class="card"><h3 style="margin-top:0">Registered agents</h3><div id="agList"></div></div></div>`;
  const tok = () => { const a = new Uint8Array(24); crypto.getRandomValues(a); return [...a].map(b => b.toString(16).padStart(2, '0')).join(''); };
  buildForm($('#agForm'), [
    { name: 'name', label: 'Agent name', required: true, placeholder: 'branch-chicago' },
    { name: 'url', label: 'Agent URL', required: true, placeholder: 'https://10.20.0.5:8080' },
    { name: 'token', label: 'Agent token', type: 'text', value: tok(), required: true, help: 'Start the agent with this exact --agent-token value (min. 16 characters).' },
    { name: 'verify_tls', label: 'Verify agent TLS certificate', type: 'checkbox', value: true },
  ], async v => { try { await api('/api/agents', { method: 'POST', body: v }); AGENTS = await api('/api/agents'); rendered.perf = rendered.services = rendered.qos = rendered.trace = false; VIEWS.agents(el); } catch (e) { alert(e.message); } }, 'Add agent');
  const list = await api('/api/agents');
  $('#agList').innerHTML = list.length ? `<div class="tablewrap"><table><tr><th>Name</th><th>URL</th><th>Status</th><th>Host</th><th class="num">API RTT</th><th></th></tr>
    ${list.map(a => `<tr data-ag="${a.id}"><td><b>${esc(a.name)}</b></td><td class="mono">${esc(a.url)}</td><td data-st>${a.last_seen ? `<span class="muted">seen ${ago(a.last_seen)}</span>` : '<span class="muted">never checked</span>'}</td>
      <td data-host>${a.last_info ? esc(a.last_info.hostname) + ' · v' + esc(a.last_info.version) + (a.last_info.root ? ' · root' : '') : ''}</td><td class="num" data-lat>${a.last_info ? fmt(a.last_info.latency_ms, 1) + ' ms' : ''}</td>
      <td style="white-space:nowrap"><button class="btn sm" data-chk="${a.id}">Check</button> <button class="btn sm ghost danger" data-del="${a.id}">✕</button></td></tr>`).join('')}</table></div>` : '<div class="empty">No agents registered.</div>';
  $$('[data-chk]').forEach(b => b.onclick = async () => {
    const tr = b.closest('tr'); $('[data-st]', tr).innerHTML = '<span class="muted">checking…</span>';
    const r = await api(`/api/agents/${b.dataset.chk}/check`, { method: 'POST' });
    $('[data-st]', tr).innerHTML = r.ok ? chip('pass').replace('PASS', 'ONLINE') : `${chip('fail').replace('FAIL', 'OFFLINE')} <span class="muted">${esc(r.error)}</span>`;
    if (r.ok) { $('[data-host]', tr).textContent = `${r.info.hostname} · v${r.info.version}${r.info.root ? ' · root' : ''}`; $('[data-lat]', tr).textContent = fmt(r.info.latency_ms, 1) + ' ms'; }
  });
  $$('[data-del]', $('#agList')).forEach(b => b.onclick = async () => { if (confirm('Remove agent? Monitors using it are paused.')) { await api(`/api/agents/${b.dataset.del}`, { method: 'DELETE' }); AGENTS = await api('/api/agents'); rendered.perf = rendered.services = rendered.qos = rendered.trace = false; VIEWS.agents(el); } });
  $$('[data-chk]').forEach(b => b.click());
};

// ------------------------------------------------------------------ software update
VIEWS.update = async el => {
  el.innerHTML = `<h1>Software update</h1><p class="sub">Find newer NetProbe versions and upgrade this probe and its agents. Results, settings and certificates are kept; the previous version is backed up and can be restored.</p>
    <div class="grid2"><div><div class="card" id="upMain"><div class="muted">loading…</div></div><div class="card" id="upProg" hidden></div></div>
    <div><div class="card" id="upFleet"></div><div class="card" id="upOffline"></div><div class="card" id="upBackups"></div></div></div>`;
  let s;
  try { s = await api('/api/update'); } catch (e) { $('#upMain').innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
  const draw = s => {
    const c = s.last_check;
    const state = c ? c.error ? `${chip('fail').replace('FAIL', 'CHECK FAILED')} <span class="muted">${esc(c.error)}</span>`
      : c.available ? `${chip('warn').replace('WARN', 'UPDATE AVAILABLE')}` : `${chip('pass').replace('PASS', 'UP TO DATE')}` : '<span class="muted">not checked yet</span>';
    const blocked = s.mode === 'files' && !s.writable ? `<div class="muted" style="margin-top:8px">✕ NetProbe cannot write to <span class="mono">${esc(s.app_dir)}</span>: run it as root to install updates.</div>` : '';
    $('#upMain').innerHTML = `<div class="upd-ver"><div><div class="muted">Installed</div><div class="v">v${esc(s.current)}</div></div>
        <div><div class="muted">Latest</div><div class="v">${c && c.latest ? 'v' + esc(c.latest) : '–'}</div></div><div>${state}</div></div>
      ${c && c.latest ? `<div class="muted" style="margin-top:8px">${esc(c.name || '')} · ${esc(c.source || '')}${c.published ? ' · published ' + esc(new Date(c.published).toLocaleString()) : ''}${c.url ? ` · <a href="${esc(c.url)}" target="_blank" rel="noopener">details</a>` : ''} · checked ${ago(c.checked)}</div>` : ''}
      ${c && c.available && c.notes ? `<h3>What's new</h3><div class="upd-notes log">${esc(c.notes)}</div>` : ''}
      ${blocked}
      <div class="actions" style="margin-top:14px"><button class="btn" id="upCheck">Check for updates</button>
        ${c && c.available ? `<button class="btn primary" id="upGo" ${s.mode === 'files' && !s.writable ? 'disabled' : ''}>Update to v${esc(c.latest)}</button>` : ''}</div>
      <label style="display:flex;gap:8px;align-items:center;margin-top:14px"><input type="checkbox" id="upAuto" style="width:auto" ${s.auto_check ? 'checked' : ''}> Check automatically once a day</label>
      <div class="muted" style="margin-top:6px">Checks contact only GitHub (${esc(s.repo)}) and send nothing about this probe, its tests or results. Install mode: ${s.mode === 'git' ? 'git checkout (updates with <span class="mono">git pull</span>)' : 'files in <span class="mono">' + esc(s.app_dir) + '</span>'}.</div>`;
    $('#upCheck').onclick = async () => { $('#upCheck').disabled = true; $('#upCheck').textContent = 'Checking…'; try { draw(await api('/api/update?refresh=1')); refreshSide(); } catch (e) { alert(e.message); $('#upCheck').disabled = false; } };
    $('#upAuto').onchange = e => api('/api/settings', { method: 'POST', body: { update_auto_check: e.target.checked } });
    const go = $('#upGo');
    if (go) go.onclick = async () => {
      if (!confirm(`Update NetProbe to v${c.latest}?\n\nThe portal restarts and is unavailable for a few seconds. Running tests must finish first.`)) return;
      try { follow(await api('/api/update/start', { method: 'POST', body: { version: c.latest } })); } catch (e) { alert(e.message); }
    };
    if (s.state && ['running', 'restarting'].includes(s.state.status)) follow(s.state);
    else if (s.state && s.state.status === 'failed') showProg(s.state);
    // backups
    $('#upBackups').innerHTML = `<h3 style="margin-top:0">Previous versions</h3>${s.backups.length ? `<div class="tablewrap"><table><tr><th>Version</th><th>Backed up</th><th class="num">Size</th><th></th></tr>
      ${s.backups.map(b => `<tr><td>v${esc(b.version)}</td><td>${esc(fmtTime(b.created))}</td><td class="num">${fmt(b.size / 1048576, 1)} MB</td>
        <td>${s.mode === 'files' ? `<button class="btn sm" data-restore="${esc(b.name)}">Restore</button>` : ''}</td></tr>`).join('')}</table></div>`
      : '<div class="empty">No backups yet. One is made automatically before every update.</div>'}`;
    $$('[data-restore]').forEach(b => b.onclick = async () => {
      if (!confirm(`Go back to this backup? NetProbe restarts with the version it contains.`)) return;
      try { follow(await api('/api/update/rollback', { method: 'POST', body: { name: b.dataset.restore } })); } catch (e) { alert(e.message); }
    });
    // offline
    $('#upOffline').innerHTML = `<h3 style="margin-top:0">Offline upgrade</h3><div class="muted">For probes without internet access: upload a NetProbe release archive (the <b>Source code (tar.gz)</b> or <b>zip</b> of a GitHub release).</div>
      ${s.upload_allowed ? `<div class="actions" style="margin-top:10px"><input type="file" id="upFile" accept=".tar.gz,.tgz,.zip"><button class="btn" id="upSend">Upload and install</button></div>`
      : '<div class="muted" style="margin-top:8px">! Uploads install code, so they are accepted only when the portal has a login (<span class="mono">--auth</span>) or from this probe itself.</div>'}`;
    const send = $('#upSend');
    if (send) send.onclick = async () => {
      const f = $('#upFile').files[0];
      if (!f) return alert('Choose an archive first');
      const fd = new FormData(); fd.append('file', f);
      send.disabled = true; send.textContent = 'Uploading…';
      const r = await fetch('/api/update/upload', { method: 'POST', body: fd }); const j = await r.json().catch(() => ({}));
      send.disabled = false; send.textContent = 'Upload and install';
      if (!r.ok) return alert(j.error || r.statusText);
      follow(j);
    };
  };
  const showProg = st => {
    const p = $('#upProg'); p.hidden = false;
    const head = { running: chip('running').replace('RUNNING', 'UPDATING'), restarting: chip('running').replace('RUNNING', 'RESTARTING'), failed: chip('fail').replace('FAIL', 'FAILED'), done: chip('pass').replace('PASS', 'DONE') }[st.status] || '';
    p.innerHTML = `<h3 style="margin-top:0">Update ${head}</h3><pre class="log">${esc((st.log || []).join('\n'))}</pre>${st.error ? `<div class="muted">The running version is unchanged.</div>` : ''}`;
  };
  let following = false;
  const follow = async st => {
    showProg(st);
    if (following) return; following = true;
    const old = INFO.version;
    for (let i = 0; i < 300; i++) {
      await new Promise(r => setTimeout(r, 1000));
      if (st.status === 'restarting') {
        try {
          const inf = await fetch('/api/info').then(r => r.ok ? r.json() : null);
          if (inf && (inf.version !== old || i > 20)) { showProg({ ...st, status: 'done', log: [...st.log, `NetProbe is back: v${inf.version}`] }); setTimeout(() => location.reload(), 1500); return; }
        } catch (e) { /* restarting */ }
        continue;
      }
      try { st = (await api('/api/update')).state; } catch (e) { continue; }
      showProg(st);
      if (st.status === 'failed') { following = false; return; }
    }
  };
  draw(s);
  // agent fleet
  const ags = await api('/api/agents').catch(() => []);
  $('#upFleet').innerHTML = `<h3 style="margin-top:0">Agents</h3>${ags.length ? `<div class="muted">This portal downloads each release once and sends it to the agent, so agents need no internet access.</div><div class="tablewrap"><table><tr><th>Agent</th><th>Version</th><th>Status</th><th></th></tr>
    ${ags.map(a => `<tr data-ag="${a.id}"><td><b>${esc(a.name)}</b></td><td data-v>${a.last_info ? 'v' + esc(a.last_info.version) : '–'}</td><td data-st><span class="muted">checking…</span></td><td data-b></td></tr>`).join('')}</table></div>`
    : '<div class="empty">No agents registered.</div>'}`;
  const latest = () => s.last_check && !s.last_check.error ? s.last_check.latest : null;
  const newer = (a, b) => { const p = x => String(x).split('.').map(Number); const [x, y] = [p(a), p(b)]; for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };
  for (const a of ags) {
    const tr = $(`tr[data-ag="${a.id}"]`);
    const refresh = async () => {
      try {
        const r = await api(`/api/update?agent=${a.id}`);
        $('[data-v]', tr).textContent = 'v' + r.current;
        const st = r.state || {};
        if (['running', 'restarting'].includes(st.status)) { $('[data-st]', tr).innerHTML = chip('running').replace('RUNNING', st.status.toUpperCase()); $('[data-b]', tr).innerHTML = ''; return true; }
        const L = latest();
        if (st.status === 'failed') $('[data-st]', tr).innerHTML = `${chip('fail').replace('FAIL', 'FAILED')} <span class="muted">${esc(st.error)}</span>`;
        else $('[data-st]', tr).innerHTML = L ? (newer(L, r.current) ? chip('warn').replace('WARN', 'OUTDATED') : chip('pass').replace('PASS', 'UP TO DATE')) : '<span class="muted">check this portal first</span>';
        $('[data-b]', tr).innerHTML = L && newer(L, r.current) ? `<button class="btn sm">Update to v${esc(L)}</button>` : '';
        const b = $('button', $('[data-b]', tr));
        if (b) b.onclick = async () => {
          if (!confirm(`Update agent ${a.name} to v${L}? It restarts and is unavailable for a few seconds.`)) return;
          b.disabled = true; b.textContent = 'Sending…';
          try { await api('/api/update/start', { method: 'POST', body: { agent: a.id } }); } catch (e) { alert(e.message); b.disabled = false; b.textContent = `Update to v${L}`; return; }
          for (let i = 0; i < 120; i++) { await new Promise(r => setTimeout(r, 2000)); if (!$(`tr[data-ag="${a.id}"]`)) return; if (await refresh() === false) return; }
        };
        return false;
      } catch (e) { $('[data-st]', tr).innerHTML = st_off(e); $('[data-b]', tr).innerHTML = ''; return true; }
    };
    const st_off = e => /HTTP 404/.test(e.message) ? (api(`/api/agents/${a.id}/check`, { method: 'POST' }).then(r => { if (r.ok) $('[data-v]', tr).textContent = 'v' + r.info.version; }).catch(() => {}),
      '<span class="muted">! this version cannot be updated remotely: update it once on the agent itself</span>') : `${chip('fail').replace('FAIL', 'OFFLINE')} <span class="muted">${esc(e.message)}</span>`;
    refresh();
  }
};

// ------------------------------------------------------------------ about & legal
VIEWS.about = el => {
  el.innerHTML = `<div class="card" style="max-width:860px"><div style="background:#010f1a;border-radius:8px;padding:18px;text-align:center"><img src="/static/logo.png" alt="AST-IP Solutions" style="max-width:420px;width:100%"></div>
    <h1 style="margin-top:18px">${esc(INFO.product || 'AST-IP NetProbe')} <span class="muted" style="font-size:14px;font-weight:400">version ${esc(INFO.version || '')}</span></h1>
    <p><b>${esc(INFO.copyright || '')}</b></p>
    <h2>Legal notice</h2><div class="legal-text">${esc(INFO.disclaimer || '')}</div>
    <h2>Third-party components</h2><div class="muted">Python standard library (PSF License) · Flask, Werkzeug, Jinja2, Click, ItsDangerous, MarkupSafe, Blinker (BSD-3-Clause) · optional system tools: iperf3 (BSD), traceroute (GPL), iputils (GPL/BSD) invoked as separate programs.</div></div>`;
};

// ------------------------------------------------------------------ router
async function refreshSide() {
  try {
    const i = await api('/api/info');
    INFO = i;
    $('#ver').textContent = 'v' + i.version;
    const b = $('#alertBadge'); b.hidden = !i.active_alerts; b.textContent = i.active_alerts;
    const u = $('#updBadge'); u.hidden = !i.update_available; u.title = i.update_available ? 'v' + i.update_available + ' is available' : '';
    $('#sideFoot').innerHTML = `<div><b>${esc(i.hostname)}</b></div><div>${i.root ? 'root ✓' : 'not root'} · ${i.servers.filter(s => s.running).length} listener(s)</div><div>${i.active_jobs.length} test(s) running</div><div style="margin-top:6px">${esc(i.copyright)}</div>`;
  } catch (e) { $('#sideFoot').textContent = 'portal offline'; }
}
const rendered = {};
const ALWAYS = ['dashboard', 'reports', 'topology', 'monitors', 'alerts', 'agents', 'about', 'simulator', 'integrations', 'assistant', 'update'];
function route() {
  const [v, arg] = (location.hash || '#dashboard').slice(1).split('/');
  const name = VIEWS[v] ? v : 'dashboard';
  $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.view === name));
  $$('.view').forEach(s => s.classList.toggle('active', s.id === 'view-' + name));
  hideTip();
  if (!rendered[name] || ALWAYS.includes(name)) { rendered[name] = true; VIEWS[name]($('#view-' + name), arg); }
}
function acknowledge() {
  if (localStorage.getItem('np_ack_v2')) return;
  $('#ackText').textContent = INFO.disclaimer || '';
  $('#ack').hidden = false;
  $('#ackOk').onclick = () => { localStorage.setItem('np_ack_v2', String(Date.now())); $('#ack').hidden = true; };
}
addEventListener('hashchange', route);
(async () => {
  await refreshSide();
  AGENTS = await api('/api/agents').catch(() => []);
  route();
  acknowledge();
})();
setInterval(refreshSide, 10000);
setInterval(() => { if ((location.hash || '').replace('#', '') === 'monitors' && $('#modal').hidden) VIEWS.monitors($('#view-monitors')); }, 30000);
