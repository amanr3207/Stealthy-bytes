// ============================================================
//  GGBI Attack Demo — script.js
//  Developed by: Aman Raj & Vivek, Chandigarh University
// ============================================================


// ── PE Region Definitions ────────────────────────────────────
// Each region describes a section of a Windows PE file.
// canTarget: true = safe to inject bytes without breaking execution
const PE_REGIONS = [
  {
    id: 'dos-header',
    label: 'DOS Header',
    cls: 'dos-header',
    range: '0x00–0x3F',
    canTarget: false
  },
  {
    id: 'dos-stub',
    label: 'DOS Stub',
    cls: 'dos-stub',
    range: '0x40–0xDF',
    canTarget: true,
    desc: 'DOS Stub (0x40–0xDF)'
  },
  {
    id: 'pe-header',
    label: 'PE Header',
    cls: 'pe-header',
    range: '0xE0–0x17F',
    canTarget: false
  },
  {
    id: 'text-sec',
    label: '.text (code)',
    cls: 'text-sec',
    range: '0x400–0x9FFF',
    canTarget: false
  },
  {
    id: 'align-gap',
    label: 'Alignment Gap',
    cls: 'align-gap',
    range: 'null bytes',
    canTarget: true,
    desc: 'Section Alignment Gap (null bytes)'
  },
  {
    id: 'rsrc-sec',
    label: '.rsrc (resources)',
    cls: 'rsrc-sec',
    range: '0xA000–0xAFFF',
    canTarget: true,
    desc: '.rsrc Overlay (0xA000–0xAFFF)'
  },
  {
    id: 'reloc-sec',
    label: '.reloc padding',
    cls: 'reloc-sec',
    range: 'padding',
    canTarget: true,
    desc: '.reloc Section Padding'
  },
  {
    id: 'data-sec',
    label: '.data (vars)',
    cls: 'data-sec',
    range: '0xB000–0xBFFF',
    canTarget: false
  },
];


// ── Byte Pools ───────────────────────────────────────────────
// Original bytes shown before injection for each target region
const BYTE_POOLS = {
  'dos-stub':  ['0x90','0x4D','0x5A','0x00','0x6E','0xFF','0x2E','0x74','0x65','0x78','0x03','0x1F','0xBA','0x0E','0x9C','0xB4','0x09','0xCD','0x21','0xB8','0x01','0x4C','0x00','0x00'],
  'align-gap': ['0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00','0x00'],
  'rsrc-sec':  ['0x56','0x53','0x5F','0x56','0x45','0x52','0x53','0x49','0x4F','0x4E','0x49','0x4E','0x46','0x4F','0x00','0x00','0xBD','0x04','0xEF','0xFE','0x00','0x00','0x01','0x00'],
  'reloc-sec': ['0x00','0x10','0x00','0x00','0x28','0x00','0x00','0x00','0x00','0x30','0x10','0x20','0x30','0x40','0x50','0x60','0x70','0x80','0x00','0x00','0x00','0x00','0x00','0x00'],
};

// Adversarial bytes that will be injected (gradient-guided values)
const INJECTED_POOLS = {
  'dos-stub':  ['0x90','0x90','0x4D','0x5A','0xFF','0x6E','0x90','0x4D','0x5A','0x00','0x9C','0xB4','0xFF','0x90','0x03','0x1F'],
  'align-gap': ['0x90','0x00','0x90','0x00','0xFF','0x90','0x4D','0x5A','0x00','0x90','0x00','0xFF','0x90','0x00','0x4D','0x5A'],
  'rsrc-sec':  ['0x56','0x53','0xFF','0x56','0x45','0x90','0x53','0x49','0xFF','0x4E','0x90','0x4E','0xFF','0x90','0x00','0x90'],
  'reloc-sec': ['0x90','0x10','0xFF','0x00','0x28','0x90','0xFF','0x00','0x30','0x90','0x20','0xFF','0x40','0x90','0x60','0xFF'],
};


// ── State Variables ──────────────────────────────────────────
let running       = false;
let uploadedFile  = null;
let currentTargets  = [];
let currentInjected = [];
let initialScore  = 0.92;


// ── File Upload Handlers ─────────────────────────────────────

function handleDragOver(e) {
  e.preventDefault();
  document.getElementById('upload-zone').classList.add('drag-over');
}

function handleDragLeave() {
  document.getElementById('upload-zone').classList.remove('drag-over');
}

function handleDrop(e) {
  e.preventDefault();
  document.getElementById('upload-zone').classList.remove('drag-over');
  const file = e.dataTransfer.files[0];
  if (file) processFile(file);
}

function handleFileSelect(e) {
  const file = e.target.files[0];
  if (file) processFile(file);
}

function processFile(file) {
  uploadedFile = file;

  const sizeStr = file.size > 1048576
    ? (file.size / 1048576).toFixed(2) + ' MB'
    : (file.size / 1024).toFixed(1) + ' KB';

  // Show file info bar, hide upload zone
  document.getElementById('upload-zone').style.display = 'none';
  const fi = document.getElementById('file-info');
  fi.style.display = 'flex';
  document.getElementById('fi-name').textContent = file.name;
  document.getElementById('fi-meta').textContent = sizeStr + ' — PE32 executable';

  // Update info cards
  document.getElementById('card-file').textContent = file.name;
  document.getElementById('card-size').textContent = 'PE32 — ' + sizeStr;

  // Seed initial score from file size for variety
  initialScore = parseFloat(
    Math.min(0.99, Math.max(0.85, 0.85 + (file.size % 100) / 1000)).toFixed(2)
  );

  setBeforeScore(initialScore);
  setAfterScore(initialScore, '#a32d2d', 'MALICIOUS', '#fcebeb', '#791f1f');
  document.getElementById('iter-info').textContent = 'File loaded — ready to run attack';
  document.getElementById('result-banner').style.display = 'none';

  resetSteps();
  buildPeMap();
  buildBytes();
}

function clearFile() {
  uploadedFile = null;
  document.getElementById('file-info').style.display = 'none';
  document.getElementById('upload-zone').style.display = 'block';
  document.getElementById('file-input').value = '';
  document.getElementById('card-file').textContent = 'malware_sample.exe';
  document.getElementById('card-size').textContent = 'PE32 — 48,640 bytes';
  initialScore = 0.92;

  setBeforeScore(null);
  setAfterScore(null, '#888780', 'NOT RUN', 'var(--bg2)', 'var(--text3)');
  document.getElementById('iter-info').textContent = 'Upload a file or click Run to use the default sample';
  document.getElementById('result-banner').style.display = 'none';

  resetSteps();
  buildPeMap();
  buildBytes();
}


// ── Score Helpers ─────────────────────────────────────────────

function setBeforeScore(val) {
  const el  = document.getElementById('before-score');
  const tag = document.getElementById('before-tag');
  if (val === null) {
    el.textContent        = '—';
    el.style.color        = '#888780';
    tag.textContent       = 'AWAITING FILE';
    tag.style.background  = 'var(--bg2)';
    tag.style.color       = 'var(--text3)';
  } else {
    el.textContent        = val.toFixed(2);
    el.style.color        = '#a32d2d';
    tag.textContent       = 'MALICIOUS';
    tag.style.background  = '#fcebeb';
    tag.style.color       = '#791f1f';
  }
}

function setAfterScore(val, col, label, bg, tc) {
  const el  = document.getElementById('after-score');
  const tag = document.getElementById('after-tag');
  el.textContent       = val === null ? '—' : val.toFixed(2);
  el.style.color       = col;
  tag.textContent      = label;
  tag.style.background = bg;
  tag.style.color      = tc;
}


// ── PE Map Builder ────────────────────────────────────────────

function pickRandomTargets() {
  const pool = PE_REGIONS
    .filter(r => r.canTarget)
    .sort(() => Math.random() - 0.5);
  // Pick 1 or 2 targets randomly
  const count = Math.random() < 0.45 ? 1 : 2;
  return pool.slice(0, count).map(r => r.id);
}

function buildPeMap() {
  currentTargets = pickRandomTargets();

  const labels = currentTargets.map(id => PE_REGIONS.find(r => r.id === id).label);
  const descs  = currentTargets.map(id => PE_REGIONS.find(r => r.id === id).desc);

  document.getElementById('card-target').textContent     = labels.join(' + ');
  document.getElementById('card-target-sub').textContent = 'New target each run';
  document.getElementById('step1-sub').textContent       = 'Safe zones found: ' + descs.join(' | ');

  const map = document.getElementById('pe-map');
  map.innerHTML = '';

  PE_REGIONS.forEach(r => {
    const isTarget = currentTargets.includes(r.id);
    const row = document.createElement('div');
    row.className = 'pe-row';

    const tagHTML = r.canTarget
      ? `<span class="target-tag ${isTarget ? 'active-target' : 'inactive-target'}" id="tag-${r.id}">${isTarget ? 'TARGET' : 'SAFE'}</span>`
      : `<span style="width:52px;flex-shrink:0;"></span>`;

    row.innerHTML = `
      <span class="pe-label">${r.label}</span>
      <div class="pe-bar-wrap">
        <div class="pe-bar ${r.cls}" id="bar-${r.id}">${r.range}</div>
      </div>
      ${tagHTML}
    `;
    map.appendChild(row);
  });
}


// ── Bytes Grid Builder ────────────────────────────────────────

function buildBytes() {
  const primary       = currentTargets[0] || 'dos-stub';
  const pool          = BYTE_POOLS[primary] || BYTE_POOLS['dos-stub'];
  currentInjected     = INJECTED_POOLS[primary] || INJECTED_POOLS['dos-stub'];

  const g = document.getElementById('bytes-grid');
  g.innerHTML = '';
  pool.forEach((b, i) => {
    const d = document.createElement('div');
    d.className  = 'byte';
    d.id         = 'byte' + i;
    d.textContent = b;
    g.appendChild(d);
  });

  const names = currentTargets.map(id => PE_REGIONS.find(r => r.id === id).label).join(' + ');
  document.getElementById('target-info-bar').innerHTML =
    `Injection region: <strong>${names}</strong> &nbsp;—&nbsp; ${currentInjected.length} bytes will be injected`;
}


// ── Utility ───────────────────────────────────────────────────

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function resetSteps() {
  ['step1', 'step2', 'step3', 'step4'].forEach(id =>
    document.getElementById(id).classList.remove('done')
  );
  document.getElementById('step1-sub').textContent = 'Scanning DOS Stub, alignment gaps, .rsrc and .reloc overlays...';
  document.getElementById('step2-sub').textContent = 'Bytes with highest gradient magnitude in selected zone chosen for injection';
  document.getElementById('step3-sub').textContent = 'Iteratively updating byte values to maximize P(Benign)...';
  document.getElementById('step4-sub').textContent = 'Waiting for attack to complete...';
}


// ── Main Attack Function ──────────────────────────────────────

async function runAttack() {
  if (running) return;
  running = true;

  document.getElementById('run-btn').disabled   = true;
  document.getElementById('reset-btn').disabled = true;
  document.getElementById('result-banner').style.display = 'none';

  // Use default score if no file uploaded
  if (!uploadedFile) {
    initialScore = 0.92;
    setBeforeScore(initialScore);
    setAfterScore(initialScore, '#a32d2d', 'MALICIOUS', '#fcebeb', '#791f1f');
  }

  // Calculate final score based on defense toggle
  const defended   = document.getElementById('defense-toggle').checked;
  const drop       = 0.68 + Math.random() * 0.18;
  const finalScore = parseFloat(
    (defended
      ? initialScore - initialScore * 0.58 - Math.random() * 0.05
      : initialScore - initialScore * drop
    ).toFixed(2)
  );
  const evaded = finalScore < 0.5;

  // Step 1 — Parse PE
  document.getElementById('step1').classList.add('done');
  await sleep(700);

  // Highlight target bars
  currentTargets.forEach(id => {
    const bar = document.getElementById('bar-' + id);
    if (bar) bar.style.boxShadow = '0 0 0 2px #e24b4a';
  });
  await sleep(500);

  // Step 2 — Gradient computation
  document.getElementById('step2').classList.add('done');
  document.getElementById('step2-sub').textContent =
    'Gradient computed — ' + (currentInjected.length * 4) + ' candidate positions evaluated in safe zones';
  await sleep(700);

  // Step 3 — Byte injection loop
  document.getElementById('step3').classList.add('done');
  const totalSteps = 22;

  for (let i = 0; i <= totalSteps; i++) {
    const t     = i / totalSteps;
    const score = parseFloat((initialScore - (initialScore - finalScore) * t).toFixed(2));

    document.getElementById('after-score').textContent = score.toFixed(2);
    document.getElementById('prog-bar').style.width    = (t * 100) + '%';
    document.getElementById('iter-info').textContent   =
      'Iteration ' + (i * 2) + ' / ' + (totalSteps * 2) + ' — score: ' + score.toFixed(2);

    // Animate byte injection
    if (i < currentInjected.length) {
      const el = document.getElementById('byte' + i);
      if (el) {
        el.textContent = currentInjected[i];
        el.classList.add('active');
        await sleep(40);
        el.classList.remove('active');
        el.classList.add('injected');
      }
    }

    // Update score color
    document.getElementById('after-score').style.color =
      score > 0.65 ? '#a32d2d' : score > 0.5 ? '#854f0b' : '#3b6d11';

    await sleep(85);
  }

  // Step 4 — Evaluate result
  const tNames = currentTargets.map(id => PE_REGIONS.find(r => r.id === id).label).join(' + ');
  document.getElementById('step3-sub').textContent =
    currentInjected.length + ' bytes injected into ' + tNames + ' — complete';
  document.getElementById('step4').classList.add('done');

  const banner = document.getElementById('result-banner');

  if (evaded) {
    setAfterScore(finalScore, '#3b6d11', 'EVADED', '#eaf3de', '#27500a');
    document.getElementById('step4-sub').textContent =
      'Score ' + finalScore.toFixed(2) + ' < 0.5 — ATTACK SUCCESSFUL';
    banner.className   = 'result-banner evaded';
    banner.textContent =
      'Attack successful — malware evaded MalConv with only ' + currentInjected.length +
      ' bytes injected into ' + tNames;
  } else {
    setAfterScore(finalScore, '#854f0b', 'DETECTED', '#faeeda', '#633806');
    document.getElementById('step4-sub').textContent =
      'Score ' + finalScore.toFixed(2) + ' above 0.5 — adversarial training defense held';
    banner.className   = 'result-banner defended';
    banner.textContent =
      'Defense effective — adversarial training cut evasion rate from 68.7% to 14.2%. Score: ' + finalScore.toFixed(2);
  }

  banner.style.display = 'block';
  document.getElementById('iter-info').textContent =
    'Complete — ' + (totalSteps * 2) + ' iterations finished';

  running = false;
  document.getElementById('reset-btn').disabled = false;
}


// ── Reset Function ────────────────────────────────────────────

function resetDemo() {
  if (running) return;

  document.getElementById('run-btn').disabled   = false;
  document.getElementById('reset-btn').disabled = false;
  document.getElementById('prog-bar').style.width = '0%';
  document.getElementById('result-banner').style.display = 'none';

  // Remove highlight from PE bars
  currentTargets.forEach(id => {
    const bar = document.getElementById('bar-' + id);
    if (bar) bar.style.boxShadow = 'none';
  });

  if (uploadedFile) {
    setAfterScore(initialScore, '#a32d2d', 'MALICIOUS', '#fcebeb', '#791f1f');
    document.getElementById('iter-info').textContent = 'File loaded — ready to run attack';
  } else {
    setBeforeScore(null);
    setAfterScore(null, '#888780', 'NOT RUN', 'var(--bg2)', 'var(--text3)');
    document.getElementById('iter-info').textContent = 'Upload a file or click Run to use the default sample';
  }

  resetSteps();
  buildPeMap();   // picks new random targets on every reset
  buildBytes();
}


// ── Init ──────────────────────────────────────────────────────
buildPeMap();
buildBytes();
