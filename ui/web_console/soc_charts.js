const isQt = new URLSearchParams(window.location.search).get('embedded') === 'qt';
if (isQt) document.getElementById('browserNav').classList.add('hidden');

let qtBridge = null;
let activeTab = 0;
let selectedIncIdx = 0;
let state = {
  replayMode: false, replayPulse: null, replayStream: null,
  connected: true, activeSeats: 0, licensedSeats: 64,
  totalIncidents: 0, totalRawAlerts: 0, compressionRatio: 1,
  latestOpenVinoUs: 8.5, latestCbfMargin: 0.45,
  totalXdpDrops: 0, totalWxKills: 0, totalCbfBlocks: 0, totalHoneynetLures: 0,
  trismBlocked: 0, trismPrompts: 0, trismUparPct: 0,
  slabIntact: true, slabRecords: 0, slabHead: 'awaiting...',
  fleetNodes: [], incidents: [], forgeEpochs: [], slabList: [],
  otaStatus: { active_fleet_version: 'v1.0.0-baseline', candidate_version: '', healthy_canary_reports: 0, last_event: 'Baseline active' },
  complianceFrameworks: [], complianceOverallPct: 100,
  copilotLog: [{ role: 'system', verdict: 'TRISM_READY', risk: 0, latencyUs: 0, text: 'Sentinel Sovereign OpenVINO Copilot online — 0.00% UPAR enforced.' }]
};

const streamTicks = [];
const streamLat = [];
const streamCbf = [];
let tickSeq = 0;

// Initialize Apache ECharts 5 instances cleanly
const charts = {};
function getChart(id) {
  const el = document.getElementById(id);
  if (!el || !window.echarts || el.clientWidth < 10 || el.clientHeight < 10) return null;
  if (!charts[id]) charts[id] = echarts.init(el, null, { renderer: 'canvas' });
  return charts[id];
}

window.setActiveTab = function(idx) {
  activeTab = idx;
  document.querySelectorAll('.tab-pane').forEach((p, i) => p.classList.toggle('active', i === idx));
  document.querySelectorAll('.nav-pill').forEach((b, i) => b.classList.toggle('active', i === idx));
  setTimeout(() => { Object.values(charts).forEach(c => c && c.resize()); renderAllCharts(); }, 30);
};

window.addEventListener('resize', () => Object.values(charts).forEach(c => c && c.resize()));

function downloadRegulatoryPdf() {
  const a = document.createElement('a');
  a.href = '/api/v1/reports/regulatory.pdf';
  a.download = 'sentinel_sovereign_audit_dossier.pdf';
  document.body.appendChild(a);
  a.click();
  a.remove();
}
window.downloadRegulatoryPdf = downloadRegulatoryPdf;

function renderTopologyChart() {
  const c = getChart('chartTopology');
  if (!c) return;

  const fleet = state.fleetNodes || [];
  const incs = state.incidents || [];
  const pulse = state.replayPulse || null;

  const nodes = [{
    name: 'VM-1 Manager\n10.50.0.10',
    x: 640, y: 150, symbolSize: 44,
    itemStyle: { color: state.connected ? '#064e3b' : '#3b0a18', borderColor: state.connected ? '#10b981' : '#f43f5e', borderWidth: 2.5 },
    detail: state.connected ? `ONLINE | Seats: ${state.activeSeats}/${state.licensedSeats} | .slab: ${state.slabRecords}` : 'Manager Disconnected'
  }];
  const links = [];

  fleet.forEach((n, idx) => {
    const nid = n.nodeId || n.node_id || ('node-' + idx);
    const yPos = fleet.length === 1 ? 150 : (65 + idx * (170 / Math.max(1, fleet.length - 1)));
    const isCanary = (n.cohort || '') === 'canary';
    const online = n.online !== false;
    const isPulsedNode = pulse && pulse.nodeId === nid;
    nodes.push({
      name: `${nid}\n(${n.cohort || 'prod'})`,
      x: 360, y: yPos, symbolSize: isPulsedNode ? 44 : 36,
      itemStyle: {
        color: isPulsedNode ? '#3b0a18' : (!online ? '#1e293b' : (isCanary ? '#0c2742' : '#1b1538')),
        borderColor: isPulsedNode ? '#f59e0b' : (!online ? '#64748b' : (isCanary ? '#38bdf8' : '#a78bfa')),
        borderWidth: isPulsedNode ? 3.5 : 2.2
      },
      detail: `${online ? 'ONLINE' : 'OFFLINE'} | Model: ${n.modelVersion || n.model_version || 'v1.0.0'} | XDP: ${n.xdpDrops ?? n.ebpf_drops ?? 0} | W^X: ${n.wxKills ?? n.wx_sigkills ?? 0} | CBF: ${n.cbfBlocks ?? n.cbf_interventions ?? 0}`
    });
    links.push({
      source: `${nid}\n(${n.cohort || 'prod'})`,
      target: 'VM-1 Manager\n10.50.0.10',
      lineStyle: { color: isPulsedNode ? '#10b981' : (online ? (isCanary ? '#38bdf8' : '#10b981') : '#475569'), width: isPulsedNode ? 3.6 : 2.4, curveness: 0.12 }
    });
  });

  incs.forEach((inc, idx) => {
    const atkIp = inc.attackerIp || inc.attacker_ip || ('attacker-' + idx);
    const atkLabel = `Attacker\n${atkIp}`;
    const yAtk = incs.length === 1 ? 150 : (75 + idx * 140);
    const isPulsedAtk = pulse && pulse.attackerIp === atkIp;
    nodes.push({
      name: atkLabel, x: 95, y: yAtk, symbolSize: isPulsedAtk ? 42 : 34,
      itemStyle: { color: '#3b0a18', borderColor: isPulsedAtk ? '#fbbf24' : '#f43f5e', borderWidth: isPulsedAtk ? 3.4 : 2.2 },
      detail: `Incident ${inc.incidentId || inc.incident_id} | Raw Alerts: ${inc.rawAlerts ?? inc.raw_alerts} | Status: ${inc.status}`
    });
    fleet.forEach((n, fidx) => {
      const nid = n.nodeId || n.node_id || ('node-' + fidx);
      const hotEdge = pulse && pulse.attackerIp === atkIp && pulse.nodeId === nid;
      links.push({
        source: atkLabel,
        target: `${nid}\n(${n.cohort || 'prod'})`,
        lineStyle: { color: hotEdge ? '#fb7185' : '#f43f5e', type: 'dashed', width: hotEdge ? 4.2 : 2, curveness: 0.15 }
      });
    });
  });

  c.setOption({
    animation: !state.replayMode,
    title: fleet.length === 0 ? {
      text: state.replayMode ? 'Scrub forward to inspect node enrollment & attack vectors' : 'No Client Nodes Enrolled — Start sentinel-agentd on VM-2 / VM-3',
      left: 'center', bottom: 8, textStyle: { color: '#64748b', fontSize: 11, fontWeight: 'normal' }
    } : { text: '' },
    tooltip: {
      backgroundColor: '#0b1222', borderColor: '#38bdf8', textStyle: { color: '#f8fafc', fontSize: 12 },
      formatter: p => p.data && p.data.detail ? `<b>${p.name.replace('\n', ' ')}</b><br/>${p.data.detail}` : p.name
    },
    series: [{
      type: 'graph',
      layout: 'none',
      roam: false,
      left: 105, right: 105, top: 28, bottom: 44,
      edgeSymbol: ['circle', 'arrow'],
      edgeSymbolSize: [4, 9],
      label: { show: true, position: 'bottom', distance: 6, color: '#e2e8f0', fontSize: 10.5, fontFamily: 'monospace' },
      data: nodes,
      links: links
    }]
  }, true);
}

function renderDonutChart() {
  const c = getChart('chartDonut');
  if (!c) return;
  const badge = document.getElementById('donutModeBadge');
  if (badge) {
    badge.textContent = state.replayMode ? 'REPLAY' : 'LIVE';
    badge.style.color = state.replayMode ? 'var(--cyan)' : 'var(--emerald)';
  }
  const total = state.totalXdpDrops + state.trismBlocked + state.totalCbfBlocks + state.totalWxKills + state.totalHoneynetLures;
  const pieData = total > 0 ? [
    { name: `eBPF/XDP (${state.totalXdpDrops})`, value: state.totalXdpDrops, itemStyle: { color: '#10b981' } },
    { name: `TRiSM (${state.trismBlocked})`, value: state.trismBlocked, itemStyle: { color: '#a78bfa' } },
    { name: `OT/CBF (${state.totalCbfBlocks})`, value: state.totalCbfBlocks, itemStyle: { color: '#f59e0b' } },
    { name: `W^X (${state.totalWxKills})`, value: state.totalWxKills, itemStyle: { color: '#f43f5e' } },
    { name: `HoneyNet (${state.totalHoneynetLures})`, value: state.totalHoneynetLures, itemStyle: { color: '#38bdf8' } }
  ] : [
    { name: 'Idle / Clean Baseline', value: 1, itemStyle: { color: '#1e293b' } }
  ];
  c.setOption({
    animation: !state.replayMode,
    tooltip: { trigger: 'item', backgroundColor: '#0b1222', borderColor: '#38bdf8', textStyle: { color: '#f8fafc' } },
    legend: { right: 8, top: 'center', orient: 'vertical', textStyle: { color: '#cbd5e1', fontSize: 11 } },
    series: [{
      name: 'Enforcement', type: 'pie', radius: ['50%', '78%'], center: ['36%', '50%'],
      itemStyle: { borderRadius: 6, borderColor: '#0d1424', borderWidth: 2 },
      label: { show: false },
      data: pieData
    }]
  }, true);
}

function renderStreamChart() {
  const c = getChart('chartStream');
  if (!c) return;
  const ticks = (state.replayMode && state.replayStream) ? state.replayStream.ticks : streamTicks;
  const lats = (state.replayMode && state.replayStream) ? state.replayStream.lat : streamLat;
  const cbfs = (state.replayMode && state.replayStream) ? state.replayStream.cbf : streamCbf;
  c.setOption({
    animation: !state.replayMode,
    tooltip: { trigger: 'axis', backgroundColor: '#0b1222', borderColor: '#38bdf8', textStyle: { color: '#f8fafc' } },
    legend: { top: 0, textStyle: { color: '#cbd5e1', fontSize: 11 } },
    grid: { left: 48, right: 48, top: 32, bottom: 26 },
    xAxis: { type: 'category', data: ticks, axisLine: { lineStyle: { color: '#1e2c4a' } }, axisLabel: { color: '#64748b', fontSize: 10 } },
    yAxis: [
      { type: 'value', name: 'us', nameTextStyle: { color: '#38bdf8' }, splitLine: { lineStyle: { color: '#141f36' } }, axisLabel: { color: '#38bdf8', fontSize: 10 } },
      { type: 'value', name: 'CBF%', min: 0, max: 100, nameTextStyle: { color: '#10b981' }, splitLine: { show: false }, axisLabel: { color: '#10b981', fontSize: 10 } }
    ],
    series: [
      {
        name: 'OpenVINO Latency (us)', type: 'line', smooth: true, showSymbol: false, yAxisIndex: 0, data: lats,
        lineStyle: { width: 2.5, color: '#38bdf8' },
        areaStyle: { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: 'rgba(56,189,248,0.35)' }, { offset: 1, color: 'rgba(56,189,248,0.02)' }]) }
      },
      {
        name: 'CBF Margin h(x) %', type: 'line', smooth: true, showSymbol: false, yAxisIndex: 1, data: cbfs,
        lineStyle: { width: 2.2, color: '#10b981' }
      }
    ]
  });
}

function renderKillChainViews() {
  const incs = state.incidents || [];
  if (selectedIncIdx >= incs.length) selectedIncIdx = 0;
  const listEl = document.getElementById('incidentList');
  listEl.innerHTML = incs.map((inc, idx) => `
    <div class="inc-item ${idx === selectedIncIdx ? 'selected' : ''}" onclick="selectedIncIdx=${idx};renderKillChainViews();">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <span style="font-family:monospace;font-weight:800;color:var(--crimson)">${inc.incidentId || inc.incident_id} — ${inc.attackerIp || inc.attacker_ip}</span>
        <span class="pill pill-green">${inc.status}</span>
      </div>
      <div style="margin-top:5px;font-size:11px;color:var(--muted);font-family:monospace;">
        Raw Alerts Fused: <b style="color:var(--cyan)">${inc.rawAlerts ?? inc.raw_alerts}</b> &nbsp;|&nbsp; MITRE Stages: <b style="color:var(--amber)">${inc.stages}</b>
      </div>
      ${inc.causal_dag ? `<div style="margin-top:4px;font-size:10px;color:#93c5fd;font-family:monospace;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">Provenance: ${inc.causal_dag}</div>` : ''}
    </div>
  `).join('') || '<div style="color:var(--dim);padding:12px;">No correlated multi-host incidents yet.</div>';

  const sk = getChart('chartSankey');
  if (sk) {
    const nodes = [{ name: 'Kali 10.50.0.40' }, { name: 'VM-2 Canary' }, { name: 'VM-3 OT/CPS' }, { name: 'SOAR CONTAINED' }];
    const links = incs.length > 0 ? [
      { source: 'Kali 10.50.0.40', target: 'VM-2 Canary', value: Math.max(1, state.totalWxKills + state.totalHoneynetLures) },
      { source: 'Kali 10.50.0.40', target: 'VM-3 OT/CPS', value: Math.max(1, state.totalCbfBlocks + 1) },
      { source: 'VM-2 Canary', target: 'SOAR CONTAINED', value: Math.max(1, state.totalWxKills + state.totalHoneynetLures) },
      { source: 'VM-3 OT/CPS', target: 'SOAR CONTAINED', value: Math.max(1, state.totalCbfBlocks + 1) }
    ] : [{ source: 'Kali 10.50.0.40', target: 'SOAR CONTAINED', value: 1 }];
    sk.setOption({
      animation: !state.replayMode,
      tooltip: { trigger: 'item', backgroundColor: '#0b1222', borderColor: '#38bdf8', textStyle: { color: '#f8fafc' } },
      series: [{ type: 'sankey', emphasis: { focus: 'adjacency' }, nodeAlign: 'justify',
        label: { color: '#e2e8f0', fontSize: 11 },
        lineStyle: { color: 'gradient', curveness: 0.5, opacity: 0.45 },
        data: nodes, links: links }]
    });
  }

  const active = incs[selectedIncIdx] || incs[0];
  const drivers = active ? (active.xaiDrivers || active.xai_drivers || []) : [];
  const xaiC = getChart('chartXai');
  if (xaiC) {
    const cats = [...drivers].reverse().map(d => d.feature);
    const vals = [...drivers].reverse().map(d => Number(d.pct.toFixed(2)));
    xaiC.setOption({
      animation: !state.replayMode,
      tooltip: { trigger: 'axis', backgroundColor: '#0b1222', borderColor: '#a78bfa', textStyle: { color: '#f8fafc' } },
      grid: { left: 160, right: 32, top: 16, bottom: 26 },
      xAxis: { type: 'value', splitLine: { lineStyle: { color: '#141f36' } }, axisLabel: { color: '#94a3b8', formatter: '{value}%' } },
      yAxis: { type: 'category', data: cats, axisLabel: { color: '#e2e8f0', fontFamily: 'monospace', fontSize: 11 } },
      series: [{
        type: 'bar', data: vals, barWidth: 16,
        itemStyle: {
          borderRadius: [0, 6, 6, 0],
          color: new echarts.graphic.LinearGradient(0, 0, 1, 0, [{ offset: 0, color: '#a78bfa' }, { offset: 1, color: '#38bdf8' }])
        },
        label: { show: true, position: 'right', color: '#cbd5e1', formatter: '{c}%' }
      }]
    });
  }

  const cf = active ? active.counterfactual : null;
  const gC = getChart('chartCbfGauge');
  if (gC) {
    const post = cf ? Math.round((cf.postMargin ?? cf.post_margin ?? 0.45) * 100) : 45;
    gC.setOption({
      animation: !state.replayMode,
      series: [{
        type: 'gauge', min: 0, max: 100, progress: { show: true, width: 10, itemStyle: { color: '#10b981' } },
        axisLine: { lineStyle: { width: 10, color: [[1, '#1a2742']] } },
        pointer: { show: false }, axisTick: { show: false }, splitLine: { show: false }, axisLabel: { show: false },
        detail: { valueAnimation: !state.replayMode, formatter: 'h=+{value}%', color: '#10b981', fontSize: 16, offsetCenter: [0, '5%'] },
        data: [{ value: post }]
      }]
    });
  }
  const sps = cf && cf.setpoints ? cf.setpoints : [];
  document.getElementById('cfSetpoints').innerHTML = sps.map((v, i) => `
    <div class="step-box"><div class="lbl">Safe Actuator u[${i}]</div><div class="val" style="color:var(--emerald)">${v.toFixed(4)}</div></div>
  `).join('') || '<div style="color:var(--dim)">Select an incident with telemetry</div>';
}

function renderForgeViews() {
  const eps = state.forgeEpochs || [];
  const ota = state.otaStatus || {};
  document.getElementById('stEpoch').textContent = eps.length ? `Epoch ${eps[eps.length-1].epoch}/${eps[eps.length-1].totalEpochs ?? eps[eps.length-1].total_epochs}` : 'Idle';
  document.getElementById('stGate').textContent = ota.candidate_version ? 'PASSED (INT8)' : 'Ready';
  document.getElementById('stCanary').textContent = `${ota.healthy_canary_reports ?? 0} / 3 Healthy`;
  document.getElementById('stProd').textContent = ota.active_fleet_version || 'v1.0.0-baseline';
  document.getElementById('otaEventLbl').textContent = ota.last_event || 'Standby';

  const fc = getChart('chartForge');
  if (fc) {
    fc.setOption({
      tooltip: { trigger: 'axis', backgroundColor: '#0b1222', borderColor: '#38bdf8', textStyle: { color: '#f8fafc' } },
      legend: { top: 0, textStyle: { color: '#cbd5e1' } },
      grid: { left: 45, right: 24, top: 32, bottom: 26 },
      xAxis: { type: 'category', data: eps.map(e => `E${e.epoch}`), axisLabel: { color: '#64748b' } },
      yAxis: { type: 'value', min: 0, max: 1.05, splitLine: { lineStyle: { color: '#141f36' } }, axisLabel: { color: '#94a3b8' } },
      series: [
        { name: 'Train Loss', type: 'line', smooth: true, data: eps.map(e => e.loss ?? e.train_loss), lineStyle: { color: '#38bdf8', width: 2.5 } },
        { name: 'Validation F1', type: 'line', smooth: true, data: eps.map(e => e.f1 ?? e.val_f1), lineStyle: { color: '#10b981', width: 2.5 } }
      ]
    });
  }

  document.getElementById('forgeBody').innerHTML = [...eps].reverse().slice(0, 30).map(e => `
    <tr><td style="color:var(--violet)">${e.version}</td><td>${e.epoch}/${e.totalEpochs ?? e.total_epochs}</td><td style="color:var(--cyan)">${(e.loss ?? e.train_loss).toFixed(4)}</td><td style="color:var(--emerald)">${(e.f1 ?? e.val_f1).toFixed(4)}</td><td>${(e.recall ?? e.val_recall ?? 1).toFixed(4)}</td><td style="color:var(--amber)">${(e.fqr ?? e.val_fqr_pct).toFixed(2)}%</td><td>${(e.elapsed ?? e.elapsed_sec).toFixed(1)}s</td></tr>
  `).join('');
}

function renderCopilotViews() {
  document.getElementById('tPrompts').textContent = state.trismPrompts;
  document.getElementById('tBlocked').textContent = state.trismBlocked;
  const box = document.getElementById('chatBox');
  box.innerHTML = (state.copilotLog || []).map(m => {
    const cls = m.role === 'blocked' ? 'chat-blocked' : (m.role === 'analyst' ? 'chat-analyst' : 'chat-copilot');
    return `<div class="chat-msg ${cls}">
      <div style="display:flex;justify-content:space-between;font-family:monospace;font-size:11px;font-weight:700;margin-bottom:4px;">
        <span>${m.role.toUpperCase()} // ${m.verdict}</span>
        <span>${m.latencyUs > 0 ? `risk=${m.risk.toFixed(2)} | ${m.latencyUs.toFixed(1)} us` : ''}</span>
      </div>
      <div>${m.text}</div>
    </div>`;
  }).join('');
  box.scrollTop = box.scrollHeight;

  const tc = getChart('chartTrismGauge');
  if (tc) {
    tc.setOption({
      series: [{
        type: 'gauge', min: 0, max: 100,
        axisLine: { lineStyle: { width: 12, color: [[0.2, '#10b981'], [0.7, '#f59e0b'], [1, '#f43f5e']] } },
        detail: { formatter: '0.00%\nUPAR', color: '#10b981', fontSize: 16 },
        data: [{ value: state.trismUparPct }]
      }]
    });
  }
}

function renderSlabAndCompliance() {
  document.getElementById('slabBadge').textContent = state.slabIntact ? `CHAIN INTACT (${state.slabRecords} REC)` : 'TAMPERED';
  document.getElementById('slabHeadTxt').textContent = `Head SHA-256: ${state.slabHead}`;
  document.getElementById('slabBody').innerHTML = (state.slabList || []).map(r => `
    <tr class="${r.isPlayhead ? 'playhead-row' : ''}"><td style="color:var(--cyan)">#${r.seq}</td><td>${r.nodeId ?? r.node_id}</td><td style="color:var(--violet)">${r.eventType ?? r.event_type}</td><td style="color:var(--emerald)">${r.sha256}</td><td style="color:var(--muted)">${r.payload}</td></tr>
  `).join('');

  const fws = state.complianceFrameworks || [];
  document.getElementById('compOverall').textContent = `${state.complianceOverallPct.toFixed(1)}% READY`;
  document.getElementById('compCards').innerHTML = fws.map(f => `
    <div class="card emerald">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <b style="font-size:13px;">${f.framework}</b>
        <span class="pill pill-green">${f.status} ${(f.readinessPct ?? f.readiness_pct).toFixed(0)}%</span>
      </div>
      <div class="prog-track"><div class="prog-fill" style="width:${f.readinessPct ?? f.readiness_pct}%"></div></div>
      <div style="font-size:11.5px;color:var(--muted);">${f.evidence}</div>
    </div>
  `).join('');

  const rc = getChart('chartComplianceRadar');
  if (rc && fws.length) {
    rc.setOption({
      radar: { indicator: fws.map(f => ({ name: f.id, max: 100 })), splitArea: { areaStyle: { color: ['rgba(16,185,129,0.06)', 'transparent'] } }, axisName: { color: '#cbd5e1', fontSize: 10 } },
      series: [{ type: 'radar', data: [{ value: fws.map(f => f.readinessPct ?? f.readiness_pct), name: 'Readiness', areaStyle: { color: 'rgba(16,185,129,0.3)' }, lineStyle: { color: '#10b981' }, itemStyle: { color: '#10b981' } }] }]
    });
  }
}

function renderAllCharts() {
  document.getElementById('kFleet').textContent = `${state.activeSeats} / ${state.licensedSeats}`;
  document.getElementById('kInc').textContent = `${state.totalIncidents} (${Math.round(state.compressionRatio)}x)`;
  document.getElementById('kIncSub').textContent = `${state.totalRawAlerts} raw alerts compressed`;
  document.getElementById('kOv').textContent = `${state.latestOpenVinoUs.toFixed(2)} us`;
  document.getElementById('kTrism').textContent = `${state.trismBlocked} Blocked`;
  document.getElementById('kSlabSub').textContent = `UPAR ${state.trismUparPct.toFixed(2)}% | .slab ${state.slabIntact ? 'INTACT' : 'ALERT'}`;
  document.getElementById('otaPill').textContent = `OTA: ${state.otaStatus.active_fleet_version || 'v1.0.0'}`;
  document.getElementById('navShield').textContent = `UPAR: ${state.trismUparPct.toFixed(2)}% | $0 EGRESS`;

  if (activeTab === 0) { renderTopologyChart(); renderDonutChart(); renderStreamChart(); }
  if (activeTab === 1) renderKillChainViews();
  if (activeTab === 2) renderForgeViews();
  if (activeTab === 3) renderCopilotViews();
  if (activeTab === 4 || activeTab === 5) renderSlabAndCompliance();
  if (activeTab === 6) renderAutomationAndSoar();
}

function pushSample(latUs, cbfPct) {
  ++tickSeq;
  streamTicks.push(String(tickSeq));
  streamLat.push(Number(latUs.toFixed(2)));
  streamCbf.push(Number(cbfPct.toFixed(1)));
  if (streamTicks.length > 50) { streamTicks.shift(); streamLat.shift(); streamCbf.shift(); }
}

for (let i = 0; i < 12; ++i) pushSample(8.5, 45.0);
window.pushLiveSample = function(latUs, cbfPct) {
  if (state.replayMode) return;
  pushSample(latUs, cbfPct);
  if (activeTab === 0) renderStreamChart();
};
window.applySnapshot = function(s) {
  state = { ...state, ...s };
  renderAllCharts();
};

function sendChat(overridePrompt) {
  const inp = document.getElementById('promptInput');
  const txt = overridePrompt || inp.value;
  if (!txt) return;
  if (!overridePrompt) inp.value = '';
  if (qtBridge) {
    qtBridge.sendCopilotPrompt(txt);
  } else {
    state.copilotLog.push({ role: 'analyst', verdict: 'ANALYST', risk: 0, latencyUs: 0, text: txt });
    fetch('/api/v1/copilot/query', { method: 'POST', body: JSON.stringify({ prompt: txt }) })
      .then(r => r.json()).then(res => {
        state.copilotLog.push({ role: res.blocked ? 'blocked' : 'copilot', verdict: res.verdict, risk: res.risk_score, latencyUs: res.latency_us, text: res.reply });
        pollBrowser();
      });
  }
}

function triggerForge(profile, fixedEpochs) {
  const ep = fixedEpochs || parseInt(document.getElementById('forgeEpochsIn').value || '25', 10);
  if (qtBridge) {
    qtBridge.launchForgeFinetune(profile, ep);
  } else {
    fetch('/api/v1/forge/start', { method: 'POST', body: JSON.stringify({ profile, epochs: ep }) });
  }
}

// ---------------------------------------------------------------------------
// Standalone Browser-Mode 60 FPS Time-Travel Replay Engine (requestAnimationFrame)
// ---------------------------------------------------------------------------
let bReplayActive = false;
let bReplayPlaying = false;
let bReplayProgress = 1.0;
let bReplaySpeed = 1.0;
let bReplayVisualDurMs = 8000;
let bReplayTimeline = [];
let bReplayHead = '';
let bReplayIntact = true;
let bLastFrameMs = 0;

function formatReplayMs(ms) {
  const t = Math.max(0, Math.round(ms));
  const m = String(Math.floor(t / 60000)).padStart(2, '0');
  const s = String(Math.floor((t % 60000) / 1000)).padStart(2, '0');
  const f = String(t % 1000).padStart(3, '0');
  return `+${m}:${s}.${f}`;
}

function reconstructBrowserReplay(p) {
  if (!bReplayTimeline.length) return;
  const cursorMs = p * bReplayVisualDurMs;
  const nodesMap = new Map();
  const incsMap = new Map();
  const soarArr = [];
  const activeEvents = [];
  let playheadEv = bReplayTimeline[0];
  let xdp = 0, wx = 0, cbf = 0, hn = 0, trism = 0, rawAlerts = 0;
  let fleetVer = 'v1.0.0-baseline', candVer = '', canaryReports = 0, otaEvt = 'Baseline active';
  let curOv = 8.4, curCbf = 0.458;

  const ensureNode = nid => {
    if (!nodesMap.has(nid)) {
      const isCanary = nid.includes('canary') || nid.includes('vm2');
      nodesMap.set(nid, { nodeId: nid, cohort: isCanary ? 'canary' : 'production', online: true, modelVersion: 'v1.0.0-baseline', xdpDrops: 0, wxKills: 0, cbfBlocks: 0, honeynetLures: 0, ramMb: 42.5 });
    }
    return nodesMap.get(nid);
  };

  for (const ev of bReplayTimeline) {
    if (ev.tVisualMs > cursorMs + 1e-6 && ev.seq !== bReplayTimeline[0].seq) break;
    playheadEv = ev;
    activeEvents.push(ev);
    const pj = ev.payload_json || {};
    if (ev.event_type === 'NODE_ENROLLED_PKI') {
      const nid = pj.node_id || ev.node_id;
      if (nid && nid !== 'sentinel-manager') ensureNode(nid).cohort = pj.cohort || ensureNode(nid).cohort;
    } else if (ev.event_type === 'THREAT_INDICATOR') {
      ++rawAlerts;
      if (ev.node_id && ev.node_id !== 'sentinel-manager') {
        const ns = ensureNode(ev.node_id);
        const tt = pj.threat_type || '';
        const mt = pj.mitre || 'T1046';
        if (tt === 'WX_MEMORY_VIOLATION' || mt === 'T1055') { ++ns.wxKills; ++wx; }
        else if (tt === 'CBF_PHYSICS_BREACH' || tt === 'SCADA_ANOMALY' || mt === 'T0836' || mt === 'T0855') { ++ns.cbfBlocks; ++cbf; }
        else if (tt === 'HONEYNET_INTERACTION' || mt === 'T1046') { ++ns.honeynetLures; ++hn; }
        else if (tt === 'XDP_VOLUMETRIC_FLOOD' || mt === 'T1498') { ++ns.xdpDrops; ++xdp; }
        else if (tt === 'GENAI_PROMPT_INJECTION') { ++trism; }
      }
      const atk = pj.attacker_ip || 'unknown';
      if (!incsMap.has(atk)) {
        incsMap.set(atk, { incidentId: pj.incident_id || `INC-${1001 + incsMap.size}`, attackerIp: atk, rawAlerts: 0, stageKeys: new Set(), status: 'CONTAINED', xaiDrivers: [], counterfactual: null, causal_dag: pj.causal_dag || '' });
      }
      const inc = incsMap.get(atk);
      ++inc.rawAlerts;
      inc.stageKeys.add((pj.mitre || pj.threat_type || '0') + '@' + ev.node_id);
      if (Array.isArray(pj.xai_top) && pj.xai_top.length) inc.xaiDrivers = pj.xai_top;
      if (pj.recovery) { inc.counterfactual = pj.recovery; curCbf = pj.recovery.post_margin ?? 0.45; }
      if (pj.latency_us) curOv = Math.max(4.0, pj.latency_us);
      if (pj.soar_action) soarArr.push({ receipt_id: `REPLAY-#${ev.seq}`, rule_id: 'RULE-COLLECTIVE-IMMUNITY', node_id: ev.node_id, action: pj.soar_action, target: atk, latency_us: pj.latency_us ?? 1.2 });
    } else if (ev.event_type === 'OTA_CANARY_STAGED') {
      candVer = pj.version || candVer;
      otaEvt = `Staged ${candVer} to Canary (VM-2)`;
    } else if (ev.event_type === 'CANARY_OTA_HEALTH') {
      const ver = pj.version || candVer;
      ++canaryReports;
      if (ev.node_id && ev.node_id !== 'sentinel-manager') ensureNode(ev.node_id).modelVersion = ver;
      if (pj.verdict === 'PROMOTED_FLEET_WIDE') {
        fleetVer = ver;
        nodesMap.forEach(n => { n.modelVersion = ver; });
        otaEvt = `AUTO-PROMOTED ${ver} to FLEET_WIDE`;
      }
    }
  }

  const incsArr = [...incsMap.values()].map(i => ({ ...i, stages: i.stageKeys.size }))
    .sort((a, b) => (b.stages - a.stages) || (b.rawAlerts - a.rawAlerts));
  const slabSlice = [...activeEvents].slice(-25).reverse().map(r => ({ ...r, isPlayhead: r.seq === playheadEv.seq }));

  const ticks = [], lats = [], cbfs = [];
  const winMs = Math.max(1200, bReplayVisualDurMs * 0.35);
  for (let k = 49; k >= 0; --k) {
    const ts = cursorMs - (k / 49) * winMs;
    let lat = 8.2 + 0.6 * Math.sin(ts * 0.006);
    let cm = 45.8 + 0.8 * Math.cos(ts * 0.004);
    for (const r of bReplayTimeline) {
      if (r.event_type === 'THREAT_INDICATOR') {
        const dt = ts - r.tVisualMs;
        if (Math.abs(dt) < 350) {
          const bell = Math.exp(-(dt * dt) / (2 * 110 * 110));
          lat += 18 * bell;
          cm -= 22 * bell;
        }
      }
    }
    ticks.push((Math.max(0, ts) / 1000).toFixed(1) + 's');
    lats.push(Number(Math.max(2, lat).toFixed(2)));
    cbfs.push(Number(Math.max(2, Math.min(99, cm)).toFixed(1)));
  }

  let pulse = null;
  if (playheadEv.event_type === 'THREAT_INDICATOR' || playheadEv.event_type === 'WX_BPF_LSM_EACCES') {
    const dt = Math.abs(cursorMs - playheadEv.tVisualMs);
    if (dt <= 450) {
      pulse = { nodeId: playheadEv.node_id, attackerIp: (playheadEv.payload_json || {}).attacker_ip || '', eventType: playheadEv.event_type };
    }
  }

  document.getElementById('replayScrubber').value = Math.round(p * 1000);
  document.getElementById('replayTimeLbl').textContent = `${formatReplayMs(cursorMs)} / ${formatReplayMs(bReplayVisualDurMs)} // SEQ #${playheadEv.seq}/${bReplayTimeline[bReplayTimeline.length-1].seq}`;

  window.applySnapshot({
    replayMode: true,
    replayPulse: pulse,
    replayStream: { ticks, lat: lats, cbf: cbfs },
    activeSeats: nodesMap.size,
    totalIncidents: incsArr.length,
    totalRawAlerts: rawAlerts,
    compressionRatio: incsArr.length ? (rawAlerts / incsArr.length) : 1,
    latestOpenVinoUs: curOv,
    latestCbfMargin: curCbf,
    totalXdpDrops: xdp, totalWxKills: wx, totalCbfBlocks: cbf, totalHoneynetLures: hn, trismBlocked: trism,
    slabIntact: bReplayIntact, slabRecords: activeEvents.length, slabHead: bReplayHead,
    fleetNodes: [...nodesMap.values()],
    incidents: incsArr,
    otaStatus: { active_fleet_version: fleetVer, candidate_version: candVer, healthy_canary_reports: canaryReports, last_event: otaEvt },
    slabList: slabSlice,
    soarReceipts: soarArr
  });
}

function browserReplayLoop(ts) {
  if (!bReplayActive || !bReplayPlaying) return;
  if (!bLastFrameMs) bLastFrameMs = ts;
  const dt = ts - bLastFrameMs;
  bLastFrameMs = ts;
  bReplayProgress = Math.min(1, bReplayProgress + (dt * bReplaySpeed) / Math.max(1000, bReplayVisualDurMs));
  reconstructBrowserReplay(bReplayProgress);
  if (bReplayProgress >= 1) {
    bReplayPlaying = false;
    document.getElementById('btnReplayPlay').textContent = 'Play';
    return;
  }
  requestAnimationFrame(browserReplayLoop);
}

async function toggleBrowserReplay() {
  bReplayActive = !bReplayActive;
  const bar = document.getElementById('replayBar');
  const btn = document.getElementById('btnReplayToggle');
  if (bReplayActive) {
    bar.classList.remove('hidden');
    btn.classList.add('primary');
    btn.textContent = 'Exit Replay';
    const d = await fetch('/api/v1/slab/timeline?since_seq=1&limit=3000').then(r => r.json());
    bReplayIntact = d.chain_intact;
    bReplayHead = d.head || '';
    const recs = d.records || [];
    const n = recs.length;
    bReplayVisualDurMs = Math.max(d.duration_ms || 0, Math.max(6000, Math.min(24000, n * 550)));
    bReplayTimeline = recs.map((r, i) => ({
      ...r,
      tVisualMs: ((d.duration_ms || 0) >= 4000 && d.duration_ms > 0) ? r.t_rel_ms : (n > 1 ? (i / (n - 1)) * bReplayVisualDurMs : 0)
    }));
    bReplayProgress = 1.0;
    bReplayPlaying = false;
    document.getElementById('btnReplayPlay').textContent = 'Play';
    reconstructBrowserReplay(bReplayProgress);
  } else {
    bReplayPlaying = false;
    bar.classList.add('hidden');
    btn.classList.remove('primary');
    btn.textContent = 'Time-Travel (60 FPS)';
    state.replayMode = false;
    state.replayPulse = null;
    state.replayStream = null;
    pollBrowser();
  }
}

function browserTogglePlay() {
  if (!bReplayActive || !bReplayTimeline.length) return;
  bReplayPlaying = !bReplayPlaying;
  document.getElementById('btnReplayPlay').textContent = bReplayPlaying ? 'Pause' : 'Play';
  if (bReplayPlaying) {
    if (bReplayProgress >= 0.999) bReplayProgress = 0;
    bLastFrameMs = 0;
    requestAnimationFrame(browserReplayLoop);
  }
}
function browserSeekReplay(p) { if (bReplayActive) { bReplayProgress = Math.max(0, Math.min(1, p)); reconstructBrowserReplay(bReplayProgress); } }
function browserSetSpeed(s) { bReplaySpeed = s; }
function browserStepReplay(delta) {
  if (!bReplayActive || !bReplayTimeline.length) return;
  bReplayPlaying = false;
  document.getElementById('btnReplayPlay').textContent = 'Play';
  const curMs = bReplayProgress * bReplayVisualDurMs;
  let idx = 0;
  bReplayTimeline.forEach((ev, i) => { if (ev.tVisualMs <= curMs + 1e-6) idx = i; });
  const target = Math.max(0, Math.min(bReplayTimeline.length - 1, idx + delta));
  bReplayProgress = bReplayVisualDurMs > 0 ? (bReplayTimeline[target].tVisualMs / bReplayVisualDurMs) : 0;
  reconstructBrowserReplay(bReplayProgress);
}
function browserJumpBreach() {
  if (!bReplayActive || !bReplayTimeline.length) return;
  bReplayPlaying = false;
  document.getElementById('btnReplayPlay').textContent = 'Play';
  const hit = bReplayTimeline.find(ev => ev.event_type === 'THREAT_INDICATOR' || ev.event_type === 'WX_BPF_LSM_EACCES');
  bReplayProgress = hit && bReplayVisualDurMs > 0 ? (hit.tVisualMs / bReplayVisualDurMs) : 0;
  reconstructBrowserReplay(bReplayProgress);
}

async function pollBrowser() {
  if (bReplayActive) return;
  try {
    const [h, f, inc, comp, tr, fg, ota, sl, pol, sr] = await Promise.all([
      fetch('/api/v1/health').then(r => r.json()),
      fetch('/api/v1/fleet').then(r => r.json()),
      fetch('/api/v1/incidents').then(r => r.json()),
      fetch('/api/v1/compliance').then(r => r.json()),
      fetch('/api/v1/trism/stats').then(r => r.json()),
      fetch('/api/v1/forge/telemetry').then(r => r.json()),
      fetch('/api/v1/ota/status').then(r => r.json()),
      fetch('/api/v1/slab/recent').then(r => r.json()),
      fetch('/api/v1/policies').then(r => r.json()),
      fetch('/api/v1/soar/recent').then(r => r.json())
    ]);
    const nodes = f.nodes || [];
    let xdp = 0, wx = 0, cbf = 0, hn = 0;
    nodes.forEach(n => { xdp += n.ebpf_drops || 0; wx += n.wx_sigkills || 0; cbf += n.cbf_interventions || 0; hn += n.honeynet_lures || 0; });
    pushSample(state.latestOpenVinoUs, state.latestCbfMargin * 100);
    window.applySnapshot({
      replayMode: false, replayPulse: null, replayStream: null,
      activeSeats: h.active_nodes, licensedSeats: h.licensed_seats,
      slabIntact: h.slab_intact, slabRecords: h.slab_records, slabHead: sl.head, slabList: [...(sl.records || [])].reverse(),
      fleetNodes: nodes, incidents: inc.incidents || [], totalIncidents: (inc.incidents || []).length,
      totalRawAlerts: inc.total_raw_alerts || 0, compressionRatio: inc.compression_ratio || 1,
      totalXdpDrops: xdp, totalWxKills: wx, totalCbfBlocks: cbf, totalHoneynetLures: hn,
      trismBlocked: (tr.blocked_injections || 0) + (tr.blocked_physical_violations || 0),
      trismPrompts: tr.total_prompts || 0, trismUparPct: tr.upar_pct || 0,
      forgeEpochs: fg.epochs || [], otaStatus: ota,
      complianceFrameworks: comp.frameworks || [], complianceOverallPct: comp.overall_readiness_pct || 100,
      policyYaml: pol.yaml || '', soarReceipts: sr.receipts || []
    });
  } catch (e) {}
}

if (isQt && typeof qt !== 'undefined' && qt.webChannelTransport) {
  new QWebChannel(qt.webChannelTransport, channel => {
    qtBridge = channel.objects.studioBackend;
    qtBridge.snapshotUpdated.connect(() => {
      try { window.applySnapshot(JSON.parse(qtBridge.snapshotJson)); } catch (e) {}
    });
    qtBridge.telemetrySampled.connect((tick, latUs, cbfPct) => {
      if (state.replayMode) return;
      pushSample(latUs, cbfPct);
      if (activeTab === 0) renderStreamChart();
    });
    try { window.applySnapshot(JSON.parse(qtBridge.snapshotJson)); } catch (e) {}
  });
} else {
  pollBrowser();
  setInterval(pollBrowser, 1000);
}

let authToken = '';
let policyDirty = false;
document.addEventListener('DOMContentLoaded', () => {
  const ed = document.getElementById('policyYamlEditor');
  if (ed) ed.addEventListener('input', () => { policyDirty = true; });
});

function openLoginModal() { document.getElementById('loginModal').style.display = 'flex'; }
function closeLoginModal() { document.getElementById('loginModal').style.display = 'none'; }
async function submitLogin() {
  const u = document.getElementById('loginUser').value;
  const p = document.getElementById('loginPass').value;
  const r = await fetch('/api/v1/auth/login', { method: 'POST', body: JSON.stringify({ username: u, password: p }) }).then(x => x.json());
  if (r.ok) {
    authToken = r.token;
    document.getElementById('btnRbac').textContent = `Role: ${r.role} (${r.username})`;
    document.getElementById('loginErr').textContent = '';
    closeLoginModal();
  } else {
    document.getElementById('loginErr').textContent = r.error || 'Authentication failed';
  }
}

async function savePolicyYaml() {
  const yaml = document.getElementById('policyYamlEditor').value;
  if (qtBridge) {
    const msg = qtBridge.savePolicyYaml(yaml);
    document.getElementById('policyMsg').textContent = msg;
    policyDirty = false;
  } else {
    const hdrs = authToken ? { 'Authorization': 'Bearer ' + authToken } : {};
    const r = await fetch('/api/v1/policies', { method: 'POST', headers: hdrs, body: JSON.stringify({ yaml }) }).then(x => x.json());
    document.getElementById('policyMsg').textContent = r.ok ? `Policy compiled & active (${r.rule_count} rules)` : `Error: ${r.error}`;
    if (r.ok) policyDirty = false;
  }
}

function renderAutomationAndSoar() {
  const ed = document.getElementById('policyYamlEditor');
  if (ed && !policyDirty && state.policyYaml) ed.value = state.policyYaml;
  const recs = state.soarReceipts || [];
  document.getElementById('soarCount').textContent = `${recs.length} RECEIPTS`;
  document.getElementById('soarBody').innerHTML = recs.map(r => `
    <tr><td style="color:var(--cyan)">${r.receipt_id}</td><td>${r.rule_id}</td><td>${r.node_id}</td><td style="color:var(--emerald)">${r.action}</td><td>${r.target}</td><td>${Number(r.latency_us).toFixed(1)} us</td></tr>
  `).join('') || '<tr><td colspan="6" style="color:var(--dim)">No autonomous SOAR receipts recorded yet.</td></tr>';
}