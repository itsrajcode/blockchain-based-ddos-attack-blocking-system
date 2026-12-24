'use strict';

const API    = window.location.origin;
const WS_URL = `${window.location.protocol === 'https:' ? 'wss' : 'ws'}://${window.location.host}/ws`;

// ── State ─────────────────────────────────────────────────────────────────────
let ws = null, chart = null, reconnTimer = null;
let knownEventIds = new Set();
let blockedCountdown = {};   // { ip: intervalId }

// ── DOM ───────────────────────────────────────────────────────────────────────
const $  = id => document.getElementById(id);
const el = {
  clock:        $('liveClock'),
  wsStatus:     $('wsStatus'),
  sysStatus:    $('systemStatus'),
  kpiTotal:     $('kpiTotal'),
  kpiNormal:    $('kpiNormal'),
  kpiAttack:    $('kpiAttack'),
  kpiDetected:  $('kpiDetected'),
  kpiBlocked:   $('kpiBlocked'),
  kpiChain:     $('kpiChain'),
  mPrecision:   $('mPrecision'),
  mRecall:      $('mRecall'),
  mFP:          $('mFP'),
  eventsBody:   $('eventsBody'),
  eventsCount:  $('eventsCount'),
  blockedList:  $('blockedList'),
  blockedCount: $('blockedCount'),
  chainBody:    $('chainBody'),
  chainStatus:  $('chainStatus'),
  toasts:       $('toastContainer'),
};

// ── Clock ─────────────────────────────────────────────────────────────────────
setInterval(() => {
  el.clock.textContent = new Date().toLocaleTimeString('en-GB', { hour12: false });
}, 1000);

// ── Chart ─────────────────────────────────────────────────────────────────────
function initChart() {
  const ctx = $('trafficChart').getContext('2d');
  const labels = Array.from({length:60}, (_,i)=> `${60-i}s`).reverse();
  chart = new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [
        { label:'Normal', data: new Array(60).fill(0),
          borderColor:'#00d4ff', backgroundColor:'rgba(0,212,255,0.05)',
          borderWidth:2, pointRadius:0, tension:0.4, fill:true },
        { label:'Attack', data: new Array(60).fill(0),
          borderColor:'#ff2d55', backgroundColor:'rgba(255,45,85,0.08)',
          borderWidth:2, pointRadius:0, tension:0.4, fill:true },
      ]
    },
    options: {
      responsive:true, maintainAspectRatio:false, animation:{ duration:200 },
      plugins:{ legend:{ display:false } },
      scales: {
        x:{ grid:{color:'rgba(255,255,255,0.03)'}, ticks:{color:'#3d5478', maxTicksLimit:8, font:{size:10}} },
        y:{ grid:{color:'rgba(255,255,255,0.03)'}, ticks:{color:'#3d5478', font:{size:10}}, beginAtZero:true },
      }
    }
  });
}

function pushChart(ppsHist, atkHist) {
  if (!chart) return;
  const n = Math.min(ppsHist.length, 60);
  const pad = arr => { const a=new Array(60).fill(0); arr.slice(-60).forEach((v,i)=>a[60-n+i]=v); return a; };
  const normalHist = ppsHist.map((v,i) => Math.max(0, v - (atkHist[i]||0)));
  chart.data.datasets[0].data = pad(normalHist);
  chart.data.datasets[1].data = pad(atkHist);
  chart.update('none');
}

// ── Number animation ──────────────────────────────────────────────────────────
function animNum(elId, target) {
  const e = $(elId);
  if (!e) return;
  const cur = parseInt(e.textContent.replace(/,/g,''),10)||0;
  if (cur===target) return;
  const steps=Math.min(Math.abs(target-cur),15), step=(target-cur)/steps;
  let i=0;
  const tick=()=>{ i++; e.textContent=Math.round(cur+step*i).toLocaleString(); if(i<steps)requestAnimationFrame(tick); else e.textContent=target.toLocaleString(); };
  requestAnimationFrame(tick);
}

// ── Stats update ──────────────────────────────────────────────────────────────
function applyStats(d) {
  animNum('kpiTotal',    d.total_packets    || 0);
  animNum('kpiNormal',   d.normal_packets   || 0);
  animNum('kpiAttack',   d.attack_packets   || 0);
  animNum('kpiDetected', d.attacks_detected || 0);
  animNum('kpiBlocked',  d.blocked_ip_count || 0);
  animNum('kpiChain',    d.chain_entries    || 0);

  if (d.precision !== undefined) el.mPrecision.textContent = (d.precision*100).toFixed(1)+'%';
  if (d.recall    !== undefined) el.mRecall.textContent    = (d.recall*100).toFixed(1)+'%';
  if (d.false_positives !== undefined) el.mFP.textContent = d.false_positives;

  const s = d.system_status || 'PROTECTED';
  el.sysStatus.className = `badge badge--${s==='PROTECTED'?'protected':s==='ALERT'?'alert':'attack'}`;
  el.sysStatus.textContent = s;

  if (d.blocked_ips) renderBlockedIPs(d.blocked_ips);
  if (d.pps_history) pushChart(d.pps_history, d.attack_rate_history||[]);
}

// ── Attack event row ──────────────────────────────────────────────────────────
function addEventRow(ev) {
  const key = `${ev.timestamp}-${ev.src_ip}`;
  if (knownEventIds.has(key)) return;
  knownEventIds.add(key);

  const empty = el.eventsBody.querySelector('.empty');
  if (empty) empty.parentElement.remove();

  const ts  = ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString('en-GB',{hour12:false}) : '—';
  const sev = ev.severity || 'LOW';
  const tr  = document.createElement('tr');
  tr.innerHTML = `
    <td>${esc(ts)}</td>
    <td class="cyan">${esc(ev.src_ip||'—')}</td>
    <td>${esc(ev.attack_type||'—')}</td>
    <td><span class="sev sev--${sev}">${sev}</span></td>
    <td>${((ev.confidence||0)*100).toFixed(1)}%</td>
    <td>${Math.round(ev.pps||0).toLocaleString()}</td>
    <td class="red">🚫 BLOCKED</td>
  `;
  el.eventsBody.prepend(tr);
  while (el.eventsBody.children.length > 100) el.eventsBody.lastChild?.remove();
  el.eventsCount.textContent = `${el.eventsBody.children.length} events`;
}

// ── Blocked IPs ───────────────────────────────────────────────────────────────
function renderBlockedIPs(list) {
  el.blockedCount.textContent = list.length;
  if (!list.length) {
    el.blockedList.innerHTML = '<div class="empty">No IPs currently blocked</div>';
    return;
  }
  el.blockedList.innerHTML = '';
  list.forEach(b => {
    const div = document.createElement('div');
    div.className = 'blocked-item';
    div.innerHTML = `
      <div>
        <div class="blocked-ip">${esc(b.ip)}</div>
        <div class="blocked-countdown" id="cd-${esc(b.ip)}">
          ${b.attack_type||'—'} · ${b.offense_count} offense(s) · ${b.seconds_left}s remaining
        </div>
      </div>
      <div class="blocked-actions">
        <button class="btn--unblock" onclick="markFP('${esc(b.ip)}')">FP</button>
        <button class="btn--unblock" onclick="unblockIP('${esc(b.ip)}')">Unblock</button>
      </div>
    `;
    el.blockedList.appendChild(div);
  });
}

async function unblockIP(ip) {
  await fetch(`${API}/api/blocked/${encodeURIComponent(ip)}`, { method:'DELETE' });
  toast('info','IP Unblocked', `${ip} removed from blocklist.`);
}

async function markFP(ip) {
  await fetch(`${API}/api/blocked/${encodeURIComponent(ip)}/false-positive`, { method:'POST' });
  toast('info','Marked False Positive', `${ip} unblocked and counted as FP.`);
}

// ── Hash chain table ──────────────────────────────────────────────────────────
async function loadChain() {
  try {
    const entries = await apiFetch('/api/chain?limit=20');
    if (!Array.isArray(entries)) return;
    if (!entries.length) return;
    el.chainBody.innerHTML = '';
    entries.slice().reverse().forEach(e => {
      const ev  = e.event || {};
      const ts  = e.timestamp ? new Date(e.timestamp).toLocaleTimeString('en-GB',{hour12:false}) : '—';
      const tr  = document.createElement('tr');
      tr.innerHTML = `
        <td class="purple">#${e.index}</td>
        <td>${ts}</td>
        <td class="cyan">${esc(ev.src_ip||'—')}</td>
        <td>${esc(ev.attack_type||'—')}</td>
        <td class="mono" style="font-size:10px">${esc((e.hash||'').substring(0,24))}…</td>
        <td class="mono" style="font-size:10px">${esc((e.prev_hash||'').substring(0,8))}…</td>
      `;
      el.chainBody.appendChild(tr);
    });
  } catch(e) {}
}

$('btnVerifyChain').addEventListener('click', async () => {
  try {
    const r = await apiFetch('/api/chain/verify');
    if (r.valid) {
      el.chainStatus.textContent = `✅ VALID — ${r.total} entries`;
      el.chainStatus.style.color = '#00e676';
      toast('success','Chain Valid',`${r.total} entries verified.`);
    } else {
      el.chainStatus.textContent = `❌ INVALID at block #${r.first_bad_index}`;
      el.chainStatus.style.color = '#ff2d55';
      toast('danger','Chain Invalid','Tamper detected!');
    }
  } catch { toast('danger','Error','Cannot reach server.'); }
});

// ── Settings ──────────────────────────────────────────────────────────────────
async function loadSettings() {
  try {
    const s = await apiFetch('/api/settings');
    $('settingBlockDur').value  = s.block_duration  || 300;
    $('settingThreshold').value = s.threshold       || 0.5;
  } catch {}
}

$('btnSaveSettings').addEventListener('click', async () => {
  await fetch(`${API}/api/settings`, {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({
      block_duration: parseInt($('settingBlockDur').value, 10),
      threshold: parseFloat($('settingThreshold').value),
    })
  });
  toast('success','Settings Saved','Detection parameters updated.');
});

// ── WebSocket ─────────────────────────────────────────────────────────────────
function connect() {
  if (ws) { try { ws.close(); } catch {} }
  try { ws = new WebSocket(WS_URL); } catch { scheduleReconnect(); return; }

  ws.onopen = () => {
    el.wsStatus.textContent = 'WS ✓';
    el.wsStatus.className = 'badge badge--online';
  };

  ws.onmessage = ({ data }) => {
    try {
      const msg = JSON.parse(data);
      if (msg.type === 'stats')        applyStats(msg.data);
      if (msg.type === 'attack_alert') {
        addEventRow(msg.data);
        toast('danger','🚨 Attack Detected',
          `${msg.data.src_ip} — ${msg.data.attack_type} (${msg.data.severity})`);
        loadChain();
      }
    } catch {}
  };

  ws.onclose = ws.onerror = () => {
    el.wsStatus.textContent = 'WS ✗';
    el.wsStatus.className   = 'badge badge--offline';
    scheduleReconnect();
  };
}

function scheduleReconnect() {
  clearTimeout(reconnTimer);
  reconnTimer = setTimeout(connect, 3000);
}

// ── Toast ─────────────────────────────────────────────────────────────────────
function toast(type, title, body, ms=4000) {
  const d = document.createElement('div');
  d.className = `toast toast--${type}`;
  d.innerHTML = `<div class="toast-title">${esc(title)}</div><div class="toast-body">${esc(body)}</div>`;
  el.toasts.appendChild(d);
  setTimeout(() => d.remove(), ms);
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

async function apiFetch(path) {
  const r = await fetch(`${API}${path}`);
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
}

// ── Load historical events on startup ────────────────────────────────────────
async function loadHistory() {
  try {
    const events = await apiFetch('/api/attacks?limit=50');
    if (Array.isArray(events)) events.slice().reverse().forEach(addEventRow);
  } catch {}
}

// ── Init ──────────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  initChart();
  connect();
  loadSettings();
  loadHistory();
  loadChain();
  setInterval(loadChain, 10000);
});
