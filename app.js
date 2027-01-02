(() => {
'use strict';

window.va = window.va || function () { (window.vaq = window.vaq || []).push(arguments); };
let vaSeen = null;
const visit = p => { if (p !== vaSeen) { vaSeen = p; window.va('pageview', { route: p, path: p }); } };

// ===== SAFE MAPS, VALIDATORS & TRUSTED TYPES SANITIZER =====
const nullMap = obj => Object.assign(Object.create(null), obj);
const hasOwn = (obj, k) => !!obj && Object.prototype.hasOwnProperty.call(obj, k);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const safeCol = c => (typeof c === 'string' && /^#[0-9a-fA-F]{3,8}$/.test(c.trim())) ? c.trim() : '#0a5c6b';
const safeImgSrc = u => (typeof u === 'string' && /^data:image\/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(u.trim())) ? u.trim() : '';

const SAFE_TAGS = new Set([
  'article', 'b', 'button', 'circle', 'defs', 'details', 'div', 'ellipse', 'em',
  'figcaption', 'figure', 'g', 'h3', 'h4', 'i', 'img', 'kbd', 'li', 'line',
  'lineargradient', 'mark', 'ol', 'p', 'path', 'polygon', 'rect', 'small',
  'span', 'stop', 'summary', 'svg', 'text', 'textarea', 'title', 'ul'
]);
const SVG_CANON = nullMap({ lineargradient: 'linearGradient' });
const ATTR_CANON = nullMap({ viewbox: 'viewBox' });
const SAFE_ATTRS = new Set([
  'alt', 'class', 'cx', 'cy', 'd', 'disabled', 'fill', 'fill-opacity',
  'font-family', 'font-size', 'font-weight', 'height', 'id', 'offset',
  'opacity', 'open', 'placeholder', 'points', 'r', 'role', 'rx', 'ry',
  'src', 'stop-color', 'stop-opacity', 'stroke', 'stroke-dasharray',
  'stroke-dashoffset', 'stroke-linecap', 'stroke-linejoin', 'stroke-opacity',
  'stroke-width', 'text-anchor', 'title', 'transform', 'type', 'viewbox',
  'width', 'x', 'x1', 'x2', 'y', 'y1', 'y2'
]);
const SAFE_PAINT_RE = /^(?:none|currentColor|#[0-9a-fA-F]{3,8}|var\(--[a-z0-9-]+\)|url\(#[a-zA-Z0-9_-]+\))$/;
const SAFE_TRANS_RE = /^(?:(?:rotate|translate|scale)\([0-9eE.,+\-\s]+\)\s*)+$/;
const STRIP_BLOCKS_RE = /<(script|style|iframe|object|embed|noscript|template)\b[^>]*>[\s\S]*?<\/\1>/gi;

function sanitizeMarkup(input) {
  const s = String(input == null ? '' : input)
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(STRIP_BLOCKS_RE, '');
  let out = '';
  let i = 0;
  const n = s.length;
  while (i < n) {
    const lt = s.indexOf('<', i);
    if (lt === -1) { out += s.slice(i); break; }
    out += s.slice(i, lt);
    // Find matching '>' outside quotes
    let j = lt + 1;
    let q = '';
    while (j < n) {
      const ch = s[j];
      if (q) { if (ch === q) q = ''; }
      else if (ch === '"' || ch === "'") q = ch;
      else if (ch === '>') break;
      j++;
    }
    if (j >= n) { out += esc(s.slice(lt)); break; }
    const rawTag = s.slice(lt + 1, j).trim();
    i = j + 1;
    if (!rawTag) continue;
    const isClose = rawTag[0] === '/';
    const selfClose = !isClose && rawTag[rawTag.length - 1] === '/';
    const body = rawTag.slice(isClose ? 1 : 0, selfClose ? -1 : rawTag.length).trim();
    const tm = body.match(/^([a-zA-Z][a-zA-Z0-9-]*)([\s\S]*)$/);
    if (!tm) continue;
    const tagLower = tm[1].toLowerCase();
    if (!SAFE_TAGS.has(tagLower)) continue;
    const tagName = SVG_CANON[tagLower] || tagLower;
    if (isClose) { out += `</${tagName}>`; continue; }

    // Parse & allowlist attributes
    const rest = tm[2];
    let attrsOut = '';
    let k = 0;
    const rn = rest.length;
    while (k < rn) {
      while (k < rn && /\s/.test(rest[k])) k++;
      if (k >= rn) break;
      const aStart = k;
      while (k < rn && !/[\s=/>]/.test(rest[k])) k++;
      const rawName = rest.slice(aStart, k);
      if (!rawName) { k++; continue; }
      const nameL = rawName.toLowerCase();
      while (k < rn && /\s/.test(rest[k])) k++;
      let hasVal = false;
      let val = '';
      if (k < rn && rest[k] === '=') {
        hasVal = true;
        k++;
        while (k < rn && /\s/.test(rest[k])) k++;
        if (k < rn && (rest[k] === '"' || rest[k] === "'")) {
          const qc = rest[k++];
          const vStart = k;
          while (k < rn && rest[k] !== qc) k++;
          val = rest.slice(vStart, k);
          if (k < rn && rest[k] === qc) k++;
        } else {
          const vStart = k;
          while (k < rn && !/[\s>]/.test(rest[k])) k++;
          val = rest.slice(vStart, k);
        }
      }
      // Strictly reject event handlers, style attributes, href/xlink/srcdoc, and unknown attrs
      if (nameL.startsWith('on') || nameL === 'style') continue;
      const allowed = SAFE_ATTRS.has(nameL) || /^(?:data|aria)-[a-z0-9-]+$/.test(nameL);
      if (!allowed) continue;
      const canonName = ATTR_CANON[nameL] || nameL;
      if (!hasVal) {
        if (canonName === 'disabled' || canonName === 'open') attrsOut += ` ${canonName}`;
        continue;
      }
      // Unescape basic entities once before value validation so encoded payloads cannot slip past
      const decoded = val.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
      if (canonName === 'src') {
        const cleanSrc = safeImgSrc(decoded);
        if (!cleanSrc) continue;
        attrsOut += ` src="${esc(cleanSrc)}"`;
        continue;
      }
      if (canonName === 'fill' || canonName === 'stroke' || canonName === 'stop-color') {
        if (!SAFE_PAINT_RE.test(decoded.trim())) continue;
      }
      if (canonName === 'transform' && !SAFE_TRANS_RE.test(decoded.trim())) continue;
      attrsOut += ` ${canonName}="${esc(decoded)}"`;
    }
    out += `<${tagName}${attrsOut}${selfClose ? '/' : ''}>`;
  }
  return out;
}

const uiPolicy = (window.trustedTypes && typeof window.trustedTypes.createPolicy === 'function')
  ? window.trustedTypes.createPolicy('qbank-ui', { createHTML: sanitizeMarkup })
  : null;

function applyDynStyles(root) {
  if (!root || !root.querySelectorAll) return;
  root.querySelectorAll('[data-k]').forEach(el => {
    const c = safeCol(el.dataset.k);
    el.style.setProperty('--k', c);
  });
  root.querySelectorAll('[data-bc]').forEach(el => {
    const c = safeCol(el.dataset.bc);
    el.style.setProperty('--bc', c);
  });
  root.querySelectorAll('[data-bg]').forEach(el => {
    const c = safeCol(el.dataset.bg);
    el.style.backgroundColor = c;
  });
  root.querySelectorAll('[data-col]').forEach(el => {
    const c = safeCol(el.dataset.col);
    el.style.color = c;
  });
  root.querySelectorAll('[data-delay]').forEach(el => {
    if (/^\d{1,4}$/.test(el.dataset.delay)) el.style.animationDelay = el.dataset.delay + 'ms';
  });
  root.querySelectorAll('[data-sw]').forEach(el => {
    const v = Number(el.dataset.sw);
    if (Number.isFinite(v)) el.style.width = Math.min(100, Math.max(0, v)) + '%';
  });
}

function setHTML(el, html) {
  if (!el) return;
  el.innerHTML = uiPolicy ? uiPolicy.createHTML(html) : sanitizeMarkup(html);
  applyDynStyles(el);
}

// ===== LOAD DATA =====
let D = [];
try {
  const rawEl = document.getElementById('data');
  const parsed = JSON.parse(rawEl ? rawEl.textContent : '[]');
  if (Array.isArray(parsed)) D = parsed;
} catch (_) {
  D = [];
}
for (const c of D) {
  c.es = Array.isArray(c.es) ? c.es : [];
  for (const q of c.qs) { q.px = !!q.p; q.s = q.s || ''; }
  for (const eq of c.es) { eq.px = !!eq.p; eq.s = eq.s || ''; }
}
D.forEach(c => {
  c.qs.forEach((q, i) => { q._c = c.id; q._i = i; q._ch = c; });
  c.es.forEach((eq, i) => { eq._c = c.id; eq._i = i; eq._ch = c; });
});

const DMAP = Object.create(null);
const COL = Object.create(null);
for (const c of D) {
  if (typeof c.id === 'string' && !FORBIDDEN_KEYS.has(c.id)) {
    DMAP[c.id] = c;
    COL[c.id] = safeCol(c.col);
  }
}

const $ = i => document.getElementById(i);
const L = 'ABCDEFGH';

// Custom surgical line icons + virtual hub icons (null-prototype map)
const ICO = nullMap({
  git: '<path d="M9.5 3v3.2c-2.6-.3-4.5 1.5-4.5 4.3 0 3 2.2 5 5.2 5h4.3a2.2 2.2 0 0 1 0 4.4H8.5a2 2 0 0 0-2 2"/><path d="M13 3v2.8c0 1.8 1 2.8 2.8 3.2 1.8.4 3.2 1.7 3.2 3.8 0 1.6-.8 2.9-2 3.6"/>',
  esoph: '<path d="M9.5 3v4.5c0 1.2.8 1.8.8 3s-.8 1.8-.8 3v4c0 1.8-1 2.8-2.5 3.5M14.5 3v4.5c0 1.2-.8 1.8-.8 3s.8 1.8.8 3v4c0 1.8 1 2.8 2.5 3.5"/><path d="M8 10.5h8M8 16.5h8"/>',
  stomach: '<path d="M10.5 3v4c-2.8-.6-5.5 1.4-5.5 5 0 4.5 3.4 8 8 8 3 0 5-1.6 6-3.8l1.8-.6M13.5 3v3.5c0 2.2 1.2 3.8 3.2 4.2 1.8.3 3.3 1.4 3.3 3.5"/>',
  bariatric: '<path d="M9 3v14c0 2 1.6 3.5 3.6 3.5H15"/><path d="M13 3v12.5c0 1 .8 1.5 2 1.5"/><path d="M9 7.5c-3 0-5 2.4-5 5.2s1.8 4.8 4.2 5" stroke-dasharray="2.2 2.2"/><path d="M17 7l3 3-3 3"/>',
  smallint: '<path d="M6 6h10a2.5 2.5 0 0 1 0 5H8a2.5 2.5 0 0 0 0 5h8a2.5 2.5 0 0 1 0 5H9"/>',
  colorectal: '<path d="M6 19V8.5a2.5 2.5 0 0 1 2.5-2.5h7A2.5 2.5 0 0 1 18 8.5V16a3 3 0 0 1-3 3h-2.5v2.5"/><path d="M6 11h2M6 15h2M16 11h2M11 6v2"/>',
  anal: '<circle cx="12" cy="12" r="7.5"/><circle cx="12" cy="12" r="3.5"/><path d="M12 4.5v2M12 17.5v2M4.5 12h2M17.5 12h2"/>',
  liver: '<path d="M3.5 13.5C3.5 8 8.2 5 15.5 6.5c3.2.7 5 2.7 5 5.5 0 3.4-3 6-7 6-2.5 0-4.2-1.2-6-2-2.2-1-4-1.2-4-2.5z"/><path d="M13 6.2L11.5 17.4"/>',
  gallbladder: '<path d="M14 4v16"/><path d="M14 11l-4-2.5"/><path d="M7.5 12.5c-2.2-.8-3.2-3-2-4.8 1.2-1.7 3.6-1.5 5 0 1.4 1.5.5 4.2-1.2 4.8-.6.2-1.2.2-1.8 0z"/><path d="M14 4l-2.5-1.5M14 4l2.5-1.5"/>',
  pancreas: '<path d="M4.5 15.5c-.8-2 1-4.8 4-5.5l8-1.8c2-.4 3.5.8 3.5 2.6 0 2-1.8 3.6-4.2 4.2l-6.3 1.4c-2.4.5-4.3.7-5-.9z"/><path d="M7.5 14.5l10-2.8"/>',
  spleen: '<path d="M16.5 6.5c-2.5-2.8-7.5-2.5-10 .8-2.4 3.1-2 7.8.8 10.2 2.4 2.1 6.5 1.8 8.8-.8 1.2-1.4 1.4-3.3.5-4.7-.7-1.1-.7-2.4.2-3.4.6-.7.4-1.4-.3-2.1z"/><path d="M16 12h4"/>',
  appendix: '<path d="M7 5v9a4.5 4.5 0 0 0 9 0V5"/><path d="M11.5 18.5c0 2 1.8 2.8 3.8 2.2 1.6-.5 2.5-1.8 2.2-3.2"/>',
  peritoneum: '<rect x="4" y="4" width="16" height="16" rx="5"/><rect x="7.5" y="7.5" width="9" height="9" rx="3" stroke-dasharray="2.5 2"/><circle cx="12" cy="12" r="1.5"/>',
  mis: '<path d="M4 5l9 9M20 5l-9 9"/><circle cx="12" cy="15.5" r="3.5"/><path d="M3 7l3-3M21 7l-3-3"/>',
  hernia: '<rect x="4" y="5" width="16" height="14" rx="3"/><path d="M4 10h16M4 14h16M9 5v14M15 5v14"/><circle cx="12" cy="12" r="2.2" fill="#ffffff33"/>',
  peds: '<circle cx="12" cy="7.5" r="3.8"/><path d="M7 20.5c0-3 2.2-5 5-5s5 2 5 5"/><path d="M10.4 7.5h.01M13.6 7.5h.01M10.8 9.2c.7.6 1.7.6 2.4 0"/>',
  ortho: '<path d="M6.5 6.5a2.2 2.2 0 1 1 3-3 2.2 2.2 0 0 1 3 3L11 8m2 2l4.5 4.5a2.2 2.2 0 1 1-3 3 2.2 2.2 0 0 1-3-3L10 13"/><path d="M9.5 11.5l5-1"/>',
  neuro: '<path d="M12 5a3 3 0 0 0-5.6-1.5A3 3 0 0 0 4 8a3 3 0 0 0-.5 5A3.5 3.5 0 0 0 7 18.5 3 3 0 0 0 12 19zM12 5a3 3 0 0 1 5.6-1.5A3 3 0 0 1 20 8a3 3 0 0 1 .5 5 3.5 3.5 0 0 1-3.5 5.5A3 3 0 0 1 12 19z"/><path d="M12 5v14"/>',
  anesth: '<path d="M5 19l9-9M14 4l6 6M16 6l-3.5 3.5M9.5 10l4.5 4.5M7 13.5 10.5 17M3 21l2-2"/>',
  urology: '<path d="M9 5.5c-2.5 0-4.5 2-4.5 4.5 0 2 1.2 3.8 3 4.3V19M15 5.5c2.5 0 4.5 2 4.5 4.5 0 2-1.2 3.8-3 4.3V19"/><circle cx="12" cy="18.5" r="2.2"/>',
  cts: '<path d="M12 20s-7-4.4-7-10a4 4 0 0 1 7-2.6A4 4 0 0 1 19 10c0 5.6-7 10-7 10z"/><path d="M12 6.5v12M10.2 10h3.6M10.2 13h3.6M10.2 16h3.6"/>',
  _mock: '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.5 1.5M9 2h6M12 2v3"/>',
  _essay: '<path d="M7 4h10a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z"/><path d="M9 9h6M9 13h6M9 17h4"/>',
  _wrong: '<path d="M18 6 6 18M6 6l12 12"/>',
  _flag: '<path d="M5 21V4M5 4h11l-2 4 2 4H5"/>',
  _search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.8-3.8"/>'
});
const ico = id => `<svg viewBox="0 0 24 24" aria-hidden="true">${ICO[id] || ''}</svg>`;

// 10 inline SVG surgical diagrams — theme-aware via CSS variables (--dg-*)
// Every text bounding box verified zero-overflow inside viewBox="0 0 760 360".
const DGN = {
  esoph_narrow: 'Esophageal narrowings, motility & neoplasms',
  pud_vessels: 'Peptic ulcer perforation & bleeding arteries',
  bariatric_ops: 'Bariatric operations & nutritional impact',
  liver_seg: 'Couinaud liver segments & surgical planes',
  hcc_algo: 'HCC management & Child-Pugh decision pathway',
  biliary_oj: 'Biliary tree, Calot triangle & obstructive jaundice',
  hernia_anat: 'Inguinal canal, Hesselbach triangle & femoral ring',
  peds_gi: 'Pediatric surgical emergencies (TEF, DA & intussusception)',
  ortho_neuro: 'Compartment syndrome, nerve injuries & head/spine trauma',
  spinal_anesth: 'Neuraxial anatomy: spinal vs epidural anesthesia'
};

const DG = {
esoph_narrow: `<svg viewBox="0 0 760 360" role="img" aria-label="Esophageal narrowings, motility and neoplasms">
  <rect width="760" height="360" rx="14" fill="var(--dg-bg)"/>
  <text x="24" y="30" class="dt">Esophageal Anatomical Constrictions &amp; Pathology Map</text>
  <text x="24" y="48" class="ds">Distances measured endoscopically from the upper incisor teeth</text>
  <!-- Left panel: anatomical tube -->
  <rect x="20" y="64" width="336" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="34" y="86" class="dh">4 Physiological Constrictions</text>
  <!-- Esophageal lumen path (shifted slightly left for generous label room) -->
  <path d="M112 102 C112 112,118 116,118 124 C118 132,112 138,112 162 C112 170,118 174,118 182 C118 190,112 196,112 212 C112 220,118 224,118 232 C118 240,112 248,112 280 C112 290,118 296,118 304 C118 314,104 320,94 326" fill="none" stroke="var(--dg-teal)" stroke-width="3.2" stroke-linecap="round"/>
  <path d="M148 102 C148 112,142 116,142 124 C142 132,148 138,148 162 C148 170,142 174,142 182 C142 190,148 196,148 212 C148 220,142 224,142 232 C142 240,148 248,148 280 C148 290,142 296,142 304 C142 314,158 320,168 326" fill="none" stroke="var(--dg-teal)" stroke-width="3.2" stroke-linecap="round"/>
  <!-- Killian / Zenker pouch hint -->
  <path d="M112 114 C92 114,90 134,108 136" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-width="2"/>
  <text x="30" y="126" class="dl" fill="var(--dg-amber)">Zenker</text>
  <text x="30" y="140" class="dm">(Killian)</text>
  <!-- 4 constriction markers -->
  <line x1="145" y1="124" x2="168" y2="124" stroke="var(--dg-red)" stroke-width="1.6" stroke-dasharray="3 2"/>
  <circle cx="130" cy="124" r="4" fill="var(--dg-red)"/>
  <text x="174" y="121" class="db">15 cm — Cricopharyngeus</text>
  <text x="174" y="135" class="dm">Upper sphincter (narrowest)</text>

  <line x1="145" y1="182" x2="168" y2="182" stroke="var(--dg-blue)" stroke-width="1.6" stroke-dasharray="3 2"/>
  <circle cx="130" cy="182" r="4" fill="var(--dg-blue)"/>
  <text x="174" y="179" class="db">23 cm — Aortic arch</text>
  <text x="174" y="193" class="dm">T4 level, left indentation</text>

  <line x1="145" y1="232" x2="168" y2="232" stroke="var(--dg-purple)" stroke-width="1.6" stroke-dasharray="3 2"/>
  <circle cx="130" cy="232" r="4" fill="var(--dg-purple)"/>
  <text x="174" y="229" class="db">27 cm — Left main bronchus</text>
  <text x="174" y="243" class="dm">T4–T5 level (broncho-aortic)</text>

  <line x1="145" y1="304" x2="168" y2="304" stroke="var(--dg-green)" stroke-width="1.6" stroke-dasharray="3 2"/>
  <circle cx="130" cy="304" r="4" fill="var(--dg-green)"/>
  <text x="174" y="301" class="db">40 cm — Diaphragm hiatus</text>
  <text x="174" y="315" class="dm">T10 level / Lower sphincter (LES)</text>
  <!-- Diaphragm line -->
  <path d="M78 306 Q130 294 170 306" fill="none" stroke="var(--dg-mut)" stroke-width="1.5" stroke-dasharray="5 3"/>

  <!-- Right panel: 3 high-yield radiographic & clinical contrasts -->
  <rect x="368" y="64" width="372" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="384" y="86" class="dh">High-Yield Esophageal Contrasts</text>

  <!-- Card 1: Achalasia -->
  <rect x="382" y="98" width="344" height="72" rx="10" fill="var(--dg-teal-bg)" stroke="var(--dg-teal)" stroke-opacity=".4"/>
  <path d="M398 110 L398 138 Q398 154 412 162 M426 110 L426 138 Q426 154 412 162" fill="none" stroke="var(--dg-teal)" stroke-width="2.5"/>
  <text x="440" y="118" class="db">Achalasia — "Bird-Beak" Sign</text>
  <text x="440" y="134" class="dm">Auerbach loss → aperistalsis + tight LES</text>
  <text x="440" y="150" class="dm">Solids &amp; liquids · Rx: Heller myotomy</text>

  <!-- Card 2: Squamous vs Adeno -->
  <rect x="382" y="180" width="344" height="72" rx="10" fill="var(--dg-red-bg)" stroke="var(--dg-red)" stroke-opacity=".4"/>
  <path d="M400 192 L400 242 M424 192 L424 242" fill="none" stroke="var(--dg-mut)" stroke-width="2"/>
  <path d="M400 206 C410 208,410 220,400 222 M424 204 C412 208,412 222,424 224" fill="var(--dg-red)" fill-opacity=".35" stroke="var(--dg-red)" stroke-width="2"/>
  <text x="440" y="200" class="db">Carcinoma — "Apple-Core / Shouldering"</text>
  <text x="440" y="216" class="dm">Middle 1/3: Squamous (smoking, alcohol)</text>
  <text x="440" y="232" class="dm">Lower 1/3: Adeno (GERD → Barrett)</text>

  <!-- Card 3: Perforation & Tears -->
  <rect x="382" y="262" width="344" height="68" rx="10" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-opacity=".45"/>
  <text x="396" y="282" class="db">Perforation &amp; Tears</text>
  <text x="396" y="298" class="dm">Boerhaave: full-thickness distal tear → Mackler triad</text>
  <text x="396" y="314" class="dm">Mallory-Weiss: mucosal tear · Dx: water-soluble dye</text>
</svg>`,

pud_vessels: `<svg viewBox="0 0 760 360" role="img" aria-label="Peptic ulcer perforation and bleeding arteries">
  <rect width="760" height="360" rx="14" fill="var(--dg-bg)"/>
  <text x="24" y="30" class="dt">Peptic Ulcer Disease: Vascular Supply &amp; Complication Sites</text>
  <text x="24" y="48" class="ds">Ulcer wall location dictates whether perforation or brisk arterial hemorrhage predominates</text>

  <!-- Left panel: Stomach & Duodenum schematic -->
  <rect x="20" y="64" width="382" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="36" y="86" class="dh">Stomach &amp; First Part of Duodenum</text>
  <!-- Stomach outline -->
  <path d="M164 96 L164 124 C136 112,88 126,84 176 C80 228,114 286,180 294 C224 299,250 276,270 252 L306 242 C328 238,338 252,336 282 L334 312 L364 312 L366 278 C368 224,340 202,298 210 L260 218 C238 222,222 210,210 188 C198 164,194 134,194 96" fill="var(--dg-teal-bg)" stroke="var(--dg-teal)" stroke-width="2.8" stroke-linejoin="round"/>
  <!-- Left gastric artery along lesser curvature -->
  <path d="M210 114 C206 156,218 194,250 210" fill="none" stroke="var(--dg-red)" stroke-width="3" stroke-linecap="round"/>
  <text x="220" y="138" class="dl" fill="var(--dg-red)">Left gastric artery</text>
  <text x="220" y="152" class="dm">(lesser curvature GU)</text>
  <!-- Gastroduodenal artery running behind 1st part of duodenum -->
  <path d="M308 168 L308 292" fill="none" stroke="var(--dg-red)" stroke-width="3.6" stroke-dasharray="6 4"/>
  <circle cx="308" cy="226" r="10" fill="var(--dg-red)" fill-opacity=".22" stroke="var(--dg-red)" stroke-width="2"/>
  <text x="318" y="176" class="dl" fill="var(--dg-red)">GDA</text>
  <text x="114" y="330" class="dm">Dashed = Posterior gastroduodenal artery (GDA)</text>
  <!-- Anterior DU perforation marker -->
  <circle cx="286" cy="226" r="7" fill="var(--dg-amber)" stroke="var(--dg-card)" stroke-width="2"/>
  <line x1="286" y1="218" x2="286" y2="188" stroke="var(--dg-amber)" stroke-width="1.8"/>
  <text x="206" y="182" class="dl" fill="var(--dg-amber)">Anterior DU → Perforates</text>
  <!-- Gastric ulcer marker on lesser curvature -->
  <circle cx="218" cy="196" r="6" fill="var(--dg-purple)" stroke="var(--dg-card)" stroke-width="2"/>
  <text x="104" y="210" class="db">Stomach</text>
  <text x="104" y="226" class="dm">Body &amp; Antrum</text>
  <!-- Splenic artery behind fundus -->
  <path d="M100 166 C140 162,168 158,196 164" fill="none" stroke="var(--dg-red)" stroke-width="2" stroke-dasharray="3 3" opacity=".75"/>
  <text x="30" y="156" class="dm">Splenic a.</text>
  <text x="30" y="169" class="dm">(posterior)</text>

  <!-- Right panel: Clinical rules -->
  <rect x="416" y="64" width="324" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="432" y="86" class="dh">Complication Rules &amp; Surgery</text>

  <rect x="430" y="98" width="296" height="68" rx="10" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-opacity=".45"/>
  <text x="442" y="116" class="db">Anterior Duodenal Ulcer → Perforation</text>
  <text x="442" y="132" class="dm">Board-like rigidity + free air (erect CXR)</text>
  <text x="442" y="148" class="dm">Rx: Graham omental patch + H. pylori Rx</text>

  <rect x="430" y="176" width="296" height="68" rx="10" fill="var(--dg-red-bg)" stroke="var(--dg-red)" stroke-opacity=".45"/>
  <text x="442" y="194" class="db">Posterior Duodenal Ulcer → Hemorrhage</text>
  <text x="442" y="210" class="dm">Erodes GDA → shock / hematemesis</text>
  <text x="442" y="226" class="dm">Rx: ABCs → Endoscopy → 3-point suture</text>

  <rect x="430" y="254" width="296" height="74" rx="10" fill="var(--dg-blue-bg)" stroke="var(--dg-blue)" stroke-opacity=".4"/>
  <text x="442" y="272" class="db">Gastric Outlet Obstruction &amp; Dumping</text>
  <text x="442" y="288" class="dm">GOO: non-bilious vomiting + hypo-Cl/K</text>
  <text x="442" y="302" class="dm">metabolic alkalosis + paradoxical aciduria</text>
  <text x="442" y="316" class="dm">Early (30 m osmotic) vs Late (2–3 h insulin)</text>
</svg>`,

bariatric_ops: `<svg viewBox="0 0 760 360" role="img" aria-label="Bariatric operations compared">
  <rect width="760" height="360" rx="14" fill="var(--dg-bg)"/>
  <text x="24" y="30" class="dt">Bariatric Surgery Procedures &amp; Mechanisms</text>
  <text x="24" y="48" class="ds">BMI ≥ 40 kg/m² alone, or ≥ 35 kg/m² with obesity-related comorbidities (course thresholds)</text>

  <!-- Panel 1: Sleeve Gastrectomy -->
  <rect x="20" y="64" width="230" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <rect x="20" y="64" width="230" height="34" rx="12" fill="var(--dg-teal-bg)"/>
  <text x="135" y="86" text-anchor="middle" class="dh" fill="var(--dg-teal)">1. Sleeve Gastrectomy</text>
  <path d="M114 110 L114 146 C96 144,78 164,80 198 C82 224,104 242,126 238" fill="none" stroke="var(--dg-mut)" stroke-width="2" stroke-dasharray="4 3"/>
  <path d="M118 110 L118 228 C118 242,138 246,154 238 L174 230" fill="none" stroke="var(--dg-teal)" stroke-width="3.5" stroke-linecap="round"/>
  <path d="M136 110 L136 218 C136 226,148 226,166 218" fill="none" stroke="var(--dg-teal)" stroke-width="3.5" stroke-linecap="round"/>
  <text x="54" y="182" class="dm">Fundus</text>
  <text x="50" y="195" class="dm">resected</text>
  <text x="34" y="266" class="db">Mechanism: Restrictive</text>
  <text x="34" y="282" class="dm">• Removes 75–80% greater curve</text>
  <text x="34" y="297" class="dm">• ↓ Ghrelin (hunger hormone)</text>
  <text x="34" y="312" class="dm">• Risks: staple-line leak,</text>
  <text x="34" y="326" class="dm">  worsening GERD (avoid Barrett)</text>

  <!-- Panel 2: Roux-en-Y Gastric Bypass -->
  <rect x="265" y="64" width="230" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <rect x="265" y="64" width="230" height="34" rx="12" fill="var(--dg-purple-bg)"/>
  <text x="380" y="86" text-anchor="middle" class="dh" fill="var(--dg-purple)">2. Roux-en-Y (RYGB)</text>
  <rect x="358" y="112" width="26" height="30" rx="10" fill="var(--dg-purple-bg)" stroke="var(--dg-purple)" stroke-width="2.5"/>
  <path d="M342 150 C316 154,310 190,334 202 C350 210,362 198,364 186" fill="none" stroke="var(--dg-mut)" stroke-width="2" stroke-dasharray="4 3"/>
  <path d="M372 142 L372 238" fill="none" stroke="var(--dg-purple)" stroke-width="3.2"/>
  <path d="M348 202 C348 218,362 218,372 214" fill="none" stroke="var(--dg-amber)" stroke-width="2.6"/>
  <circle cx="372" cy="214" r="4" fill="var(--dg-amber)"/>
  <text x="392" y="130" class="dm">30 mL pouch</text>
  <text x="392" y="176" class="dm">Roux limb</text>
  <text x="392" y="218" class="dm">J-J junction</text>
  <text x="280" y="266" class="db">Mechanism: Combined</text>
  <text x="280" y="282" class="dm">• Gold standard for severe GERD</text>
  <text x="280" y="297" class="dm">• Best T2DM remission (GLP-1 ↑)</text>
  <text x="280" y="312" class="dm">• Risks: internal hernia, marginal</text>
  <text x="280" y="326" class="dm">  ulcer, dumping, Fe/B12/Ca ↓</text>

  <!-- Panel 3: OAGB & Follow-up -->
  <rect x="510" y="64" width="230" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <rect x="510" y="64" width="230" height="34" rx="12" fill="var(--dg-blue-bg)"/>
  <text x="625" y="86" text-anchor="middle" class="dh" fill="var(--dg-blue)">3. OAGB &amp; Key Alerts</text>
  <rect x="606" y="112" width="20" height="58" rx="8" fill="var(--dg-blue-bg)" stroke="var(--dg-blue)" stroke-width="2.5"/>
  <path d="M578 192 C580 172,606 170,616 172 C628 174,650 184,650 230" fill="none" stroke="var(--dg-blue)" stroke-width="3"/>
  <circle cx="616" cy="172" r="4" fill="var(--dg-red)"/>
  <text x="634" y="146" class="dm">Long pouch</text>
  <text x="634" y="162" class="dm">1 anastomosis</text>
  <text x="524" y="220" class="db">Red-Flag Complication</text>
  <text x="524" y="236" class="dm" fill="var(--dg-red)">Tachycardia (&gt;120/min) =</text>
  <text x="524" y="250" class="dm" fill="var(--dg-red)">earliest sign of staple-line leak</text>
  <text x="524" y="274" class="db">Lifelong Supplements</text>
  <text x="524" y="290" class="dm">• Iron, Vitamin B12, Folate</text>
  <text x="524" y="305" class="dm">• Calcium citrate + Vitamin D</text>
  <text x="524" y="320" class="dm">• Thiamine (B1) if vomiting</text>
</svg>`,

liver_seg: `<svg viewBox="0 0 760 360" role="img" aria-label="Couinaud liver segments and surgical planes">
  <rect width="760" height="360" rx="14" fill="var(--dg-bg)"/>
  <text x="24" y="30" class="dt">Couinaud Functional Liver Segments (I–VIII)</text>
  <text x="24" y="48" class="ds">Divided vertically by the 3 hepatic veins and horizontally by the portal vein bifurcation</text>

  <!-- Main liver schematic -->
  <rect x="20" y="64" width="445" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <path d="M88 122 C136 96,262 96,368 118 C422 130,444 166,436 226 C428 286,374 316,312 316 C252 316,226 286,184 268 C132 246,72 232,60 186 C52 156,64 134,88 122 Z" fill="var(--dg-red-bg)" stroke="var(--dg-red)" stroke-width="2.5"/>
  <ellipse cx="268" cy="108" rx="22" ry="9" fill="var(--dg-blue-bg)" stroke="var(--dg-blue)" stroke-width="2"/>
  <text x="268" y="112" text-anchor="middle" class="dm" fill="var(--dg-blue)">IVC</text>
  <line x1="280" y1="115" x2="368" y2="306" stroke="var(--dg-blue)" stroke-width="2.6" stroke-dasharray="5 3"/>
  <line x1="268" y1="117" x2="274" y2="306" stroke="var(--dg-amber)" stroke-width="3.2"/>
  <line x1="254" y1="115" x2="180" y2="262" stroke="var(--dg-blue)" stroke-width="2.6" stroke-dasharray="5 3"/>
  <path d="M64 196 Q240 190 436 202" fill="none" stroke="var(--dg-teal)" stroke-width="3"/>
  <ellipse cx="276" cy="310" rx="14" ry="8" fill="var(--dg-green-bg)" stroke="var(--dg-green)" stroke-width="2"/>
  <text x="292" y="334" text-anchor="middle" class="dl" fill="var(--dg-green)">GB Fossa (Cantlie Line)</text>

  <circle cx="382" cy="158" r="17" fill="var(--dg-card)" stroke="var(--dg-red)" stroke-width="1.8"/><text x="382" y="163" text-anchor="middle" class="db">VII</text>
  <circle cx="316" cy="158" r="17" fill="var(--dg-card)" stroke="var(--dg-red)" stroke-width="1.8"/><text x="316" y="163" text-anchor="middle" class="db">VIII</text>
  <circle cx="236" cy="158" r="17" fill="var(--dg-card)" stroke="var(--dg-purple)" stroke-width="1.8"/><text x="236" y="163" text-anchor="middle" class="db">IVa</text>
  <circle cx="144" cy="156" r="17" fill="var(--dg-card)" stroke="var(--dg-teal)" stroke-width="1.8"/><text x="144" y="161" text-anchor="middle" class="db">II</text>

  <circle cx="394" cy="248" r="17" fill="var(--dg-card)" stroke="var(--dg-red)" stroke-width="1.8"/><text x="394" y="253" text-anchor="middle" class="db">VI</text>
  <circle cx="316" cy="252" r="17" fill="var(--dg-card)" stroke="var(--dg-red)" stroke-width="1.8"/><text x="316" y="257" text-anchor="middle" class="db">V</text>
  <circle cx="234" cy="246" r="17" fill="var(--dg-card)" stroke="var(--dg-purple)" stroke-width="1.8"/><text x="234" y="251" text-anchor="middle" class="db">IVb</text>
  <circle cx="134" cy="222" r="17" fill="var(--dg-card)" stroke="var(--dg-teal)" stroke-width="1.8"/><text x="134" y="227" text-anchor="middle" class="db">III</text>

  <!-- Caudate lobe I inset (widened to fit all text cleanly) -->
  <rect x="30" y="268" width="166" height="58" rx="9" fill="var(--dg-purple-bg)" stroke="var(--dg-purple)" stroke-opacity=".5"/>
  <text x="40" y="286" class="db">Segment I (Caudate)</text>
  <text x="40" y="301" class="dm">Posterior, direct IVC veins</text>
  <text x="40" y="315" class="dm">Spared in Budd-Chiari</text>

  <!-- Right legend panel -->
  <rect x="480" y="64" width="260" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="496" y="86" class="dh">Surgical Resections</text>

  <rect x="494" y="98" width="232" height="52" rx="8" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-opacity=".45"/>
  <text x="506" y="116" class="db">Cantlie's Line (Main Portal)</text>
  <text x="506" y="132" class="dm">GB fossa → IVC (Middle Hepatic V.)</text>
  <text x="506" y="145" class="dm">True functional Right vs Left liver</text>

  <text x="496" y="174" class="db">Standard Hepatectomies</text>
  <text x="496" y="192" class="dm">• Right hepatectomy: V, VI, VII, VIII</text>
  <text x="496" y="208" class="dm">• Left hepatectomy: II, III, IV</text>
  <text x="496" y="224" class="dm">• Left lateral sectionectomy: II, III</text>
  <text x="496" y="240" class="dm">• Extended right (trisection): IV–VIII</text>

  <rect x="494" y="256" width="232" height="72" rx="8" fill="var(--dg-teal-bg)" stroke="var(--dg-teal)" stroke-opacity=".4"/>
  <text x="506" y="274" class="db">Pringle Maneuver</text>
  <text x="506" y="290" class="dm">Clamps hepatoduodenal ligament:</text>
  <text x="506" y="304" class="dm">Hepatic artery + Portal vein + CBD</text>
  <text x="506" y="318" class="dm">Bleeding persists? → Hepatic V./IVC</text>
</svg>`,

hcc_algo: `<svg viewBox="0 0 760 360" role="img" aria-label="HCC management and Child-Pugh decision pathway">
  <rect width="760" height="360" rx="14" fill="var(--dg-bg)"/>
  <text x="24" y="30" class="dt">Hepatocellular Carcinoma (HCC) &amp; Child-Pugh Pathway</text>
  <text x="24" y="48" class="ds">Triphasic CT/MRI: arterial phase enhancement + portal venous washout (biopsy rarely required)</text>

  <rect x="20" y="62" width="720" height="62" rx="10" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="34" y="81" class="dh">Child-Pugh Score (5–15 pts): Bili · Alb · INR · Ascites · Encephalopathy</text>
  <rect x="34" y="90" width="210" height="24" rx="6" fill="var(--dg-green-bg)" stroke="var(--dg-green)" stroke-opacity=".5"/>
  <text x="139" y="106" text-anchor="middle" class="dl" fill="var(--dg-green)">Class A (5–6 pts) — Compensated</text>
  <rect x="260" y="90" width="220" height="24" rx="6" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-opacity=".5"/>
  <text x="370" y="106" text-anchor="middle" class="dl" fill="var(--dg-amber)">Class B (7–9 pts) — Moderate</text>
  <rect x="496" y="90" width="230" height="24" rx="6" fill="var(--dg-red-bg)" stroke="var(--dg-red)" stroke-opacity=".5"/>
  <text x="611" y="106" text-anchor="middle" class="dl" fill="var(--dg-red)">Class C (10–15 pts) — Decompensated</text>

  <rect x="20" y="140" width="170" height="202" rx="12" fill="var(--dg-card)" stroke="var(--dg-green)" stroke-width="1.8"/>
  <rect x="20" y="140" width="170" height="32" rx="12" fill="var(--dg-green-bg)"/>
  <text x="105" y="161" text-anchor="middle" class="db" fill="var(--dg-green)">Hepatic Resection</text>
  <text x="32" y="192" class="db">Best Candidate</text>
  <text x="32" y="209" class="dm">• Solitary tumor</text>
  <text x="32" y="225" class="dm">• Child-Pugh Class A</text>
  <text x="32" y="241" class="dm">• Normal bilirubin</text>
  <text x="32" y="257" class="dm">• NO portal hypertension</text>
  <text x="32" y="273" class="dm">  (Plt &gt;100k, no varices)</text>
  <text x="32" y="300" class="dl" fill="var(--dg-green)">Curative intent</text>
  <text x="32" y="316" class="dm">Needs adequate FLR</text>

  <rect x="203" y="140" width="170" height="202" rx="12" fill="var(--dg-card)" stroke="var(--dg-teal)" stroke-width="1.8"/>
  <rect x="203" y="140" width="170" height="32" rx="12" fill="var(--dg-teal-bg)"/>
  <text x="288" y="161" text-anchor="middle" class="db" fill="var(--dg-teal)">RFA / Microwave</text>
  <text x="215" y="192" class="db">Best Candidate</text>
  <text x="215" y="209" class="dm">• Small tumor ≤ 3 cm</text>
  <text x="215" y="225" class="dm">• 1–3 nodules</text>
  <text x="215" y="241" class="dm">• Child A or B cirrhosis</text>
  <text x="215" y="257" class="dm">• Unfit for resection /</text>
  <text x="215" y="273" class="dm">  portal hypertension</text>
  <text x="215" y="300" class="dl" fill="var(--dg-teal)">Curative (&lt;3 cm)</text>
  <text x="215" y="316" class="dm">Spares liver parenchyma</text>

  <rect x="386" y="140" width="170" height="202" rx="12" fill="var(--dg-card)" stroke="var(--dg-blue)" stroke-width="1.8"/>
  <rect x="386" y="140" width="170" height="32" rx="12" fill="var(--dg-blue-bg)"/>
  <text x="471" y="161" text-anchor="middle" class="db" fill="var(--dg-blue)">Liver Transplant</text>
  <text x="398" y="192" class="db">Milan Criteria</text>
  <text x="398" y="209" class="dm">• Single lesion ≤ 5 cm</text>
  <text x="398" y="225" class="dm">• OR ≤ 3 lesions, each</text>
  <text x="398" y="241" class="dm">  ≤ 3 cm</text>
  <text x="398" y="257" class="dm">• NO vascular invasion</text>
  <text x="398" y="273" class="dm">• NO extrahepatic spread</text>
  <text x="398" y="300" class="dl" fill="var(--dg-blue)">Cures tumor + cirrhosis</text>
  <text x="398" y="316" class="dm">Ideal for Child B/PHTN</text>

  <rect x="569" y="140" width="171" height="202" rx="12" fill="var(--dg-card)" stroke="var(--dg-amber)" stroke-width="1.8"/>
  <rect x="569" y="140" width="171" height="32" rx="12" fill="var(--dg-amber-bg)"/>
  <text x="654" y="161" text-anchor="middle" class="db" fill="var(--dg-amber)">TACE / Systemic</text>
  <text x="581" y="192" class="db">Intermediate (BCLC B)</text>
  <text x="581" y="208" class="dm">• Multinodular, Child A/B</text>
  <text x="581" y="223" class="dm">• Rx: TACE (chemoembol.)</text>
  <text x="581" y="248" class="db">Advanced (BCLC C)</text>
  <text x="581" y="264" class="dm">• Portal vein thrombosis /</text>
  <text x="581" y="279" class="dm">  distant metastases</text>
  <text x="581" y="294" class="dm">• Rx: Sorafenib / immuno</text>
  <text x="581" y="318" class="dl" fill="var(--dg-red)">Child C → Best supportive</text>
</svg>`,

biliary_oj: `<svg viewBox="0 0 760 360" role="img" aria-label="Biliary tree, Calot triangle and obstructive jaundice">
  <rect width="760" height="360" rx="14" fill="var(--dg-bg)"/>
  <text x="24" y="30" class="dt">Biliary Tree, Hepatocystic (Calot) Triangle &amp; Obstructive Jaundice</text>
  <text x="24" y="48" class="ds">Safe laparoscopic cholecystectomy requires the Critical View of Safety before clipping any duct</text>

  <!-- Left: Biliary anatomy -->
  <rect x="20" y="64" width="366" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="36" y="86" class="dh">Calot's Triangle &amp; Extrahepatic Ducts</text>
  <path d="M50 126 Q188 108 350 128" fill="none" stroke="var(--dg-red)" stroke-width="3.2"/>
  <text x="202" y="108" text-anchor="middle" class="dl" fill="var(--dg-red)">Inferior border of liver</text>
  <polygon points="150,122 218,121 218,196" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-width="1.8" stroke-dasharray="4 3"/>
  <path d="M192 102 L218 124 M244 102 L218 124 L218 292 L258 304" fill="none" stroke="var(--dg-green)" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M84 184 C64 176,62 150,88 146 C112 142,136 154,154 172 L218 196" fill="var(--dg-green-bg)" stroke="var(--dg-green)" stroke-width="3.2" stroke-linejoin="round"/>
  <path d="M232 168 L180 156 L138 162" fill="none" stroke="var(--dg-red)" stroke-width="2.4"/>
  <circle cx="180" cy="156" r="3.5" fill="var(--dg-red)"/>
  <path d="M324 286 L258 304" fill="none" stroke="var(--dg-blue)" stroke-width="3.2" stroke-linecap="round"/>
  <path d="M250 274 C268 276,270 324,250 332" fill="none" stroke="var(--dg-teal)" stroke-width="2.5"/>
  <text x="60" y="206" class="db">Gallbladder</text>
  <text x="112" y="220" class="dm">Cystic duct (spiral</text>
  <text x="112" y="233" class="dm">valves of Heister)</text>
  <text x="230" y="148" class="db">CHD</text>
  <text x="234" y="166" class="dl" fill="var(--dg-red)">Cystic artery</text>
  <text x="234" y="180" class="dm">(from R. hepatic a.)</text>
  <text x="230" y="242" class="db">Common Bile Duct</text>
  <text x="230" y="256" class="dm">(CBD normal ≤ 6–7 mm)</text>
  <text x="272" y="324" class="dm">Ampulla of Vater</text>
  <text x="38" y="276" class="dl" fill="var(--dg-amber)">Calot's Triangle:</text>
  <text x="38" y="292" class="dm">Sup: Liver · Med: CHD · Inf: Cystic duct</text>
  <text x="38" y="308" class="dm">Content: Cystic artery &amp; Lund node</text>

  <!-- Right: Obstructive Jaundice differential -->
  <rect x="400" y="64" width="340" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="416" y="86" class="dh">Obstructive Jaundice — Courvoisier's Law</text>

  <rect x="414" y="98" width="312" height="72" rx="10" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-opacity=".45"/>
  <text x="426" y="116" class="db">Calculous Obstruction (CBD Stone)</text>
  <text x="426" y="132" class="dm">• Fluctuating painful jaundice + fibrotic GB</text>
  <text x="426" y="147" class="dm">• Charcot triad: fever + RUQ pain + jaundice</text>
  <text x="426" y="162" class="dm">• Reynolds pentad: + shock + AMS (ERCP)</text>

  <rect x="414" y="180" width="312" height="68" rx="10" fill="var(--dg-red-bg)" stroke="var(--dg-red)" stroke-opacity=".45"/>
  <text x="426" y="198" class="db">Malignant (Pancreatic Head / Periampullary)</text>
  <text x="426" y="214" class="dm">• Painless progressive jaundice + palpable GB</text>
  <text x="426" y="230" class="dm">• ↑ Direct bilirubin, ↑ ALP/GGT, pale stool</text>

  <rect x="414" y="258" width="312" height="72" rx="10" fill="var(--dg-teal-bg)" stroke="var(--dg-teal)" stroke-opacity=".4"/>
  <text x="426" y="276" class="db">Diagnostic &amp; Therapeutic Ladder</text>
  <text x="426" y="292" class="dm">1. Abdominal US (1st line: stones &amp; ducts)</text>
  <text x="426" y="307" class="dm">2. MRCP (non-invasive biliary gold standard)</text>
  <text x="426" y="322" class="dm">3. ERCP (therapeutic stone extraction/stent)</text>
</svg>`,

hernia_anat: `<svg viewBox="0 0 760 360" role="img" aria-label="Inguinal canal, Hesselbach triangle and femoral ring">
  <rect width="760" height="360" rx="14" fill="var(--dg-bg)"/>
  <text x="24" y="30" class="dt">Groin Hernia Anatomy: Hesselbach's Triangle &amp; Femoral Ring</text>
  <text x="24" y="48" class="ds">Right groin anterior view — relation to inferior epigastric vessels &amp; inguinal ligament</text>

  <rect x="20" y="64" width="420" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <rect x="334" y="88" width="78" height="174" rx="8" fill="var(--dg-purple-bg)" stroke="var(--dg-purple)" stroke-width="1.8"/>
  <text x="373" y="176" text-anchor="middle" class="db" fill="var(--dg-purple)">Rectus</text>
  <text x="373" y="192" text-anchor="middle" class="dm">abdominis</text>

  <polygon points="218,220 334,118 334,262" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-width="1.8" stroke-dasharray="4 3"/>
  <text x="291" y="206" text-anchor="middle" class="db" fill="var(--dg-amber)">DIRECT</text>
  <text x="291" y="220" text-anchor="middle" class="dm">Hesselbach</text>
  <text x="291" y="233" text-anchor="middle" class="dm">triangle</text>

  <line x1="214" y1="222" x2="332" y2="112" stroke="var(--dg-red)" stroke-width="3.5" stroke-linecap="round"/>
  <text x="164" y="114" class="dl" fill="var(--dg-red)">Inferior epigastric</text>
  <text x="164" y="128" class="dm">vessels (landmark)</text>

  <circle cx="164" cy="184" r="24" fill="var(--dg-teal-bg)" stroke="var(--dg-teal)" stroke-width="2.6"/>
  <text x="164" y="181" text-anchor="middle" class="db" fill="var(--dg-teal)">INDIRECT</text>
  <text x="164" y="196" text-anchor="middle" class="dm">Deep ring</text>

  <line x1="56" y1="184" x2="342" y2="266" stroke="var(--dg-ink)" stroke-width="4.5" stroke-linecap="round"/>
  <circle cx="56" cy="184" r="5" fill="var(--dg-ink)"/>
  <text x="42" y="172" class="db">ASIS</text>
  <circle cx="342" cy="266" r="6" fill="var(--dg-blue)"/>
  <text x="372" y="286" text-anchor="middle" class="db" fill="var(--dg-blue)">Pubic tubercle</text>
  <text x="64" y="218" class="db" transform="rotate(16 64 218)">Inguinal lig.</text>

  <line x1="120" y1="208" x2="114" y2="318" stroke="var(--dg-amber)" stroke-width="2.8"/>
  <text x="108" y="330" text-anchor="middle" class="dm">N</text>
  <line x1="164" y1="220" x2="158" y2="318" stroke="var(--dg-red)" stroke-width="4"/>
  <text x="158" y="330" text-anchor="middle" class="dl" fill="var(--dg-red)">A</text>
  <line x1="204" y1="230" x2="198" y2="318" stroke="var(--dg-blue)" stroke-width="4.2"/>
  <text x="198" y="330" text-anchor="middle" class="dl" fill="var(--dg-blue)">V</text>
  <circle cx="246" cy="276" r="22" fill="var(--dg-red-bg)" stroke="var(--dg-red)" stroke-width="2.6"/>
  <text x="246" y="274" text-anchor="middle" class="db" fill="var(--dg-red)">FEMORAL</text>
  <text x="246" y="288" text-anchor="middle" class="dm">Ring</text>
  <path d="M272 260 Q296 276 334 268" fill="none" stroke="var(--dg-mut)" stroke-width="2.5"/>
  <text x="276" y="314" class="dm">Lacunar lig. (medial)</text>
  <text x="276" y="328" class="dm">→ tight neck = strangulation!</text>

  <rect x="456" y="64" width="284" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="472" y="86" class="dh">Clinical Exam &amp; Key Distinctions</text>

  <rect x="470" y="98" width="256" height="72" rx="10" fill="var(--dg-teal-bg)" stroke="var(--dg-teal)" stroke-opacity=".4"/>
  <text x="482" y="116" class="db">Inguinal (Above &amp; Medial to PT)</text>
  <text x="482" y="132" class="dm">• Indirect: lateral to IEV, enters scrotum,</text>
  <text x="482" y="146" class="dm">  controlled by deep-ring occlusion</text>
  <text x="482" y="160" class="dm">• Direct: medial to IEV, rare strangulation</text>

  <rect x="470" y="178" width="256" height="72" rx="10" fill="var(--dg-red-bg)" stroke="var(--dg-red)" stroke-opacity=".4"/>
  <text x="482" y="196" class="db">Femoral (Below &amp; Lateral to PT)</text>
  <text x="482" y="212" class="dm">• Highest strangulation risk (rigid ring)</text>
  <text x="482" y="226" class="dm">• Medial to femoral vein (most vulnerable)</text>
  <text x="482" y="240" class="dm">• Urgent repair; incise lacunar lig. medially</text>

  <rect x="470" y="258" width="256" height="70" rx="10" fill="var(--dg-blue-bg)" stroke="var(--dg-blue)" stroke-opacity=".4"/>
  <text x="482" y="276" class="db">Named Special Hernias</text>
  <text x="482" y="292" class="dm">• Richter: antimesenteric wall (no obst.)</text>
  <text x="482" y="306" class="dm">• Littre: Meckel · Amyand: Appendix</text>
  <text x="482" y="320" class="dm">• Maydl: W-loop · Spigelian: semilunaris</text>
</svg>`,

peds_gi: `<svg viewBox="0 0 760 360" role="img" aria-label="Pediatric surgical emergencies">
  <rect width="760" height="360" rx="14" fill="var(--dg-bg)"/>
  <text x="24" y="30" class="dt">Pediatric GI Emergencies: High-Yield Visual Summary</text>
  <text x="24" y="48" class="ds">Age of onset, vomit color, plain radiograph signature, and emergency priority</text>

  <rect x="20" y="64" width="230" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <rect x="20" y="64" width="230" height="34" rx="12" fill="var(--dg-purple-bg)"/>
  <text x="135" y="86" text-anchor="middle" class="dh" fill="var(--dg-purple)">1. EA + Distal TEF (85%)</text>
  <line x1="100" y1="112" x2="100" y2="210" stroke="var(--dg-blue)" stroke-width="5"/>
  <path d="M100 184 L82 210 M100 184 L118 210" stroke="var(--dg-blue)" stroke-width="4" stroke-linecap="round"/>
  <path d="M148 112 L148 144 C148 156,166 156,166 144 L166 112" fill="var(--dg-purple-bg)" stroke="var(--dg-purple)" stroke-width="2.6"/>
  <path d="M157 110 L157 148 C153 148,153 136,161 136" fill="none" stroke="var(--dg-red)" stroke-width="2"/>
  <path d="M102 178 L156 196 L156 226" fill="none" stroke="var(--dg-purple)" stroke-width="4" stroke-linecap="round"/>
  <text x="34" y="248" class="db">Neonatal Frothy Saliva</text>
  <text x="34" y="265" class="dm">• Choking/cyanosis on 1st feed</text>
  <text x="34" y="280" class="dm">• CXR: coiled NG tube in pouch</text>
  <text x="34" y="295" class="dm">• Gas in stomach = distal TEF</text>
  <text x="34" y="310" class="dm">• Avoid barium (aspiration!)</text>
  <text x="34" y="325" class="dm">• With DA → ligate TEF first</text>

  <rect x="265" y="64" width="230" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <rect x="265" y="64" width="230" height="34" rx="12" fill="var(--dg-amber-bg)"/>
  <text x="380" y="86" text-anchor="middle" class="dh" fill="var(--dg-amber)">2. IHPS vs Duodenal Atresia</text>
  <circle cx="350" cy="146" r="24" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-width="2.4"/>
  <circle cx="404" cy="156" r="16" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-width="2.4"/>
  <text x="380" y="190" text-anchor="middle" class="dl" fill="var(--dg-amber)">"Double-Bubble" Sign (DA)</text>
  <text x="279" y="216" class="db">Duodenal Atresia (Day 1)</text>
  <text x="279" y="232" class="dm">• Bilious vomiting · Trisomy 21</text>
  <text x="279" y="246" class="dm">• Rx: Duodenoduodenostomy</text>
  <line x1="279" y1="258" x2="480" y2="258" stroke="var(--dg-line)"/>
  <text x="279" y="276" class="db">Pyloric Stenosis (3–6 wks)</text>
  <text x="279" y="292" class="dm">• Non-bilious projectile vomiting</text>
  <text x="279" y="307" class="dm">• Olive mass · Hypo-Cl/K alkalosis</text>
  <text x="279" y="322" class="dm">• Resuscitate FIRST → Ramstedt</text>

  <rect x="510" y="64" width="230" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <rect x="510" y="64" width="230" height="34" rx="12" fill="var(--dg-red-bg)"/>
  <text x="625" y="86" text-anchor="middle" class="dh" fill="var(--dg-red)">3. Intussusception (6–18 m)</text>
  <rect x="538" y="132" width="110" height="38" rx="14" fill="var(--dg-red-bg)" stroke="var(--dg-red)" stroke-width="2.6"/>
  <rect x="580" y="140" width="96" height="22" rx="10" fill="var(--dg-teal-bg)" stroke="var(--dg-teal)" stroke-width="2.4"/>
  <text x="625" y="190" text-anchor="middle" class="dl" fill="var(--dg-red)">Ileocolic telescoping · US Target</text>
  <text x="524" y="216" class="db">Classic Triad &amp; Exam</text>
  <text x="524" y="232" class="dm">• Intermittent colic (drawing legs)</text>
  <text x="524" y="247" class="dm">• Red currant jelly stools</text>
  <text x="524" y="262" class="dm">• RUQ sausage mass + Dance sign</text>
  <line x1="524" y1="274" x2="725" y2="274" stroke="var(--dg-line)"/>
  <text x="524" y="292" class="db">Pneumatic Enema Reduction</text>
  <text x="524" y="308" class="dm" fill="var(--dg-red)">Contraindicated if: free air</text>
  <text x="524" y="323" class="dm" fill="var(--dg-red)">(perforation), peritonitis, shock</text>
</svg>`,

ortho_neuro: `<svg viewBox="0 0 760 360" role="img" aria-label="Compartment syndrome, nerve injuries and head/spine trauma">
  <rect width="760" height="360" rx="14" fill="var(--dg-bg)"/>
  <text x="24" y="30" class="dt">Orthopedic &amp; Neurosurgical Trauma Essentials</text>
  <text x="24" y="48" class="ds">Limb-threatening compartment ischemia, classic fracture-nerve pairings, and intracranial hematomas</text>

  <!-- Panel 1: Compartment Syndrome -->
  <rect x="20" y="64" width="230" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <rect x="20" y="64" width="230" height="34" rx="12" fill="var(--dg-amber-bg)"/>
  <text x="135" y="86" text-anchor="middle" class="dh" fill="var(--dg-amber)">1. Compartment Syndrome</text>
  <circle cx="135" cy="156" r="46" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-width="2.6"/>
  <line x1="135" y1="110" x2="135" y2="202" stroke="var(--dg-amber)" stroke-width="1.6"/>
  <line x1="89" y1="156" x2="181" y2="156" stroke="var(--dg-amber)" stroke-width="1.6"/>
  <circle cx="121" cy="142" r="10" fill="var(--dg-card)" stroke="var(--dg-ink)" stroke-width="1.6"/>
  <circle cx="153" cy="166" r="6" fill="var(--dg-card)" stroke="var(--dg-ink)" stroke-width="1.6"/>
  <text x="135" y="218" text-anchor="middle" class="dl" fill="var(--dg-red)">↑ Pressure → Capillary Collapse</text>
  <text x="34" y="242" class="db">Diagnosis = CLINICAL</text>
  <text x="34" y="258" class="dm">• Severe pain out of proportion</text>
  <text x="34" y="273" class="dm">• Worsened by passive stretch</text>
  <text x="34" y="288" class="dm">• Pulses remain intact early!</text>
  <text x="34" y="308" class="db" fill="var(--dg-red)">Emergency Treatment:</text>
  <text x="34" y="324" class="dm">Split cast → Urgent fasciotomy</text>

  <!-- Panel 2: Fracture -> Nerve Map -->
  <rect x="262" y="64" width="236" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <rect x="262" y="64" width="236" height="34" rx="12" fill="var(--dg-teal-bg)"/>
  <text x="380" y="86" text-anchor="middle" class="dh" fill="var(--dg-teal)">2. Fracture → Nerve Map</text>

  <rect x="272" y="108" width="216" height="46" rx="8" fill="var(--dg-bg)" stroke="var(--dg-line)"/>
  <text x="282" y="126" class="db">Ant. Shoulder / Surgical Neck</text>
  <text x="282" y="143" class="dm">→ Axillary n. (deltoid, badge area)</text>

  <rect x="272" y="162" width="216" height="46" rx="8" fill="var(--dg-bg)" stroke="var(--dg-line)"/>
  <text x="282" y="180" class="db">Mid-Shaft Humerus Fracture</text>
  <text x="282" y="197" class="dm">→ Radial n. (wrist drop, spiral gr.)</text>

  <rect x="272" y="216" width="216" height="46" rx="8" fill="var(--dg-bg)" stroke="var(--dg-line)"/>
  <text x="282" y="234" class="db">Supracondylar Humerus (Child)</text>
  <text x="282" y="251" class="dm">→ Brachial a. (Volkmann) &amp; AIN</text>

  <rect x="272" y="270" width="216" height="58" rx="8" fill="var(--dg-bg)" stroke="var(--dg-line)"/>
  <text x="282" y="288" class="db">Post. Hip Disloc. / Fibular Neck</text>
  <text x="282" y="304" class="dm">→ Sciatic / Common peroneal n.</text>
  <text x="282" y="319" class="dm">→ Foot drop (dorsiflexion loss)</text>

  <!-- Panel 3: EDH vs SDH & GCS -->
  <rect x="510" y="64" width="230" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <rect x="510" y="64" width="230" height="34" rx="12" fill="var(--dg-blue-bg)"/>
  <text x="625" y="86" text-anchor="middle" class="dh" fill="var(--dg-blue)">3. EDH vs SDH &amp; GCS</text>
  <ellipse cx="566" cy="144" rx="34" ry="38" fill="var(--dg-bg)" stroke="var(--dg-mut)" stroke-width="2"/>
  <path d="M594 124 Q580 144 594 164 Q604 144 594 124 Z" fill="var(--dg-red)"/>
  <text x="566" y="196" text-anchor="middle" class="db">EDH (Lens)</text>
  <text x="566" y="210" text-anchor="middle" class="dm">MMA · Lucid int.</text>

  <ellipse cx="680" cy="144" rx="34" ry="38" fill="var(--dg-bg)" stroke="var(--dg-mut)" stroke-width="2"/>
  <path d="M704 114 Q720 144 704 174 Q706 144 704 114 Z" fill="var(--dg-purple)" stroke="var(--dg-purple)" stroke-width="4"/>
  <text x="680" y="196" text-anchor="middle" class="db">SDH (Crescent)</text>
  <text x="680" y="210" text-anchor="middle" class="dm">Bridging veins</text>

  <line x1="522" y1="224" x2="726" y2="224" stroke="var(--dg-line)"/>
  <text x="522" y="244" class="db">Glasgow Coma Scale (3–15)</text>
  <text x="522" y="260" class="dm">• E (1–4) + V (1–5) + M (1–6)</text>
  <text x="522" y="275" class="dm">• Mild 13–15 · Mod 9–12 · Sev ≤8</text>
  <text x="522" y="294" class="db">Normal ICP: 7–15 mmHg</text>
  <text x="522" y="310" class="dm">• 1st test: Non-contrast CT brain</text>
  <text x="522" y="325" class="dm">• Lower ICP: HOB 30°, mannitol</text>
</svg>`,

spinal_anesth: `<svg viewBox="0 0 760 360" role="img" aria-label="Neuraxial anatomy spinal versus epidural anesthesia">
  <rect width="760" height="360" rx="14" fill="var(--dg-bg)"/>
  <text x="24" y="30" class="dt">Neuraxial Anesthesia: Spinal (Subarachnoid) vs Epidural Block</text>
  <text x="24" y="48" class="ds">Sagittal lumbar spine — needle depth, anatomical planes, and autonomic hemodynamic effects</text>

  <!-- Left: Sagittal lumbar anatomy -->
  <rect x="20" y="64" width="386" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="36" y="86" class="dh">Lumbar Vertebral Canal (Needle Below L2)</text>

  <rect x="46" y="102" width="42" height="36" rx="6" fill="var(--dg-bg)" stroke="var(--dg-mut)" stroke-width="1.8"/><text x="67" y="125" text-anchor="middle" class="db">L1</text>
  <rect x="46" y="148" width="42" height="36" rx="6" fill="var(--dg-bg)" stroke="var(--dg-mut)" stroke-width="1.8"/><text x="67" y="171" text-anchor="middle" class="db">L2</text>
  <rect x="46" y="194" width="42" height="36" rx="6" fill="var(--dg-bg)" stroke="var(--dg-mut)" stroke-width="1.8"/><text x="67" y="217" text-anchor="middle" class="db">L3</text>
  <rect x="46" y="240" width="42" height="36" rx="6" fill="var(--dg-bg)" stroke="var(--dg-mut)" stroke-width="1.8"/><text x="67" y="263" text-anchor="middle" class="db">L4</text>
  <rect x="46" y="286" width="42" height="36" rx="6" fill="var(--dg-bg)" stroke="var(--dg-mut)" stroke-width="1.8"/><text x="67" y="309" text-anchor="middle" class="db">L5</text>

  <rect x="104" y="102" width="64" height="220" rx="6" fill="var(--dg-blue-bg)" stroke="var(--dg-blue)" stroke-width="2"/>
  <path d="M124 102 L124 148 Q136 174 148 148 L148 102 Z" fill="var(--dg-purple-bg)" stroke="var(--dg-purple)" stroke-width="2"/>
  <path d="M131 162 L125 318 M136 164 L136 318 M141 162 L147 318" stroke="var(--dg-purple)" stroke-width="1.4" opacity=".7"/>
  <line x1="168" y1="102" x2="168" y2="322" stroke="var(--dg-blue)" stroke-width="3.2"/>
  <rect x="170" y="102" width="24" height="220" fill="var(--dg-amber-bg)"/>
  <line x1="196" y1="102" x2="196" y2="322" stroke="var(--dg-amber)" stroke-width="3.5"/>

  <line x1="302" y1="192" x2="182" y2="192" stroke="var(--dg-amber)" stroke-width="3"/>
  <circle cx="182" cy="192" r="4.5" fill="var(--dg-amber)"/>
  <text x="206" y="180" class="dl" fill="var(--dg-amber)">Epidural needle</text>
  <text x="206" y="208" class="dm">Outside dura (catheter)</text>

  <line x1="302" y1="258" x2="142" y2="258" stroke="var(--dg-teal)" stroke-width="2.6"/>
  <circle cx="142" cy="258" r="4.5" fill="var(--dg-teal)"/>
  <text x="206" y="248" class="dl" fill="var(--dg-teal)">Spinal needle (L3–L4)</text>
  <text x="206" y="274" class="dm">Inside CSF (intrathecal)</text>

  <text x="206" y="122" class="dl" fill="var(--dg-purple)">Conus ends at L1–L2</text>
  <text x="206" y="136" class="dm">(Always inject below L2)</text>
  <text x="206" y="306" class="dm">Skin → Interspinous lig.</text>
  <text x="206" y="320" class="dm">→ Flavum → Epidural → Dura → CSF</text>

  <!-- Right: Comparison & Complications -->
  <rect x="420" y="64" width="320" height="278" rx="12" fill="var(--dg-card)" stroke="var(--dg-line)"/>
  <text x="436" y="86" class="dh">Spinal vs Epidural &amp; Autonomic Effects</text>

  <rect x="434" y="98" width="292" height="68" rx="10" fill="var(--dg-teal-bg)" stroke="var(--dg-teal)" stroke-opacity=".4"/>
  <text x="446" y="116" class="db">Spinal (Subarachnoid / Intrathecal)</text>
  <text x="446" y="132" class="dm">• Single shot into CSF (&lt;L2) · Rapid block</text>
  <text x="446" y="148" class="dm">• Low dose · Post-dural headache risk</text>

  <rect x="434" y="174" width="292" height="68" rx="10" fill="var(--dg-amber-bg)" stroke="var(--dg-amber)" stroke-opacity=".4"/>
  <text x="446" y="192" class="db">Epidural (Extradural)</text>
  <text x="446" y="208" class="dm">• Outside dura · Any vertebral level</text>
  <text x="446" y="224" class="dm">• Catheter → prolonged intra/post-op</text>

  <rect x="434" y="250" width="292" height="78" rx="10" fill="var(--dg-red-bg)" stroke="var(--dg-red)" stroke-opacity=".4"/>
  <text x="446" y="268" class="db">Key Complications &amp; Contraindications</text>
  <text x="446" y="284" class="dm">• Sympathetic block → ↓BP + Bradycardia</text>
  <text x="446" y="299" class="dm">• Also: N/V, urinary retention, headache</text>
  <text x="446" y="314" class="dm">• CI: refusal, local sepsis, coagulopathy</text>
</svg>`
};
Object.setPrototypeOf(DGN, null);
Object.setPrototypeOf(DG, null);


let MOT = true;
try { MOT = localStorage.getItem('surgMotion') !== '0'; } catch (_) {}
if (!MOT) document.documentElement.classList.add('still');
const RM = () => !MOT || matchMedia('(prefers-reduced-motion:reduce)').matches;
const TICK = '<svg viewBox="0 0 16 16"><path d="M3 8.5l3.2 3L13 4.5"/></svg>';
const CROSS = '<svg viewBox="0 0 16 16"><path d="M4 4l8 8M12 4l-8 8"/></svg>';
const setCol = c => { const sc = safeCol(c); document.documentElement.style.setProperty('--c', sc); document.documentElement.style.setProperty('--k', sc); };
let anim = false, xy = null, tInt = null, saveWarned = false;
const TAG = nullMap({ recon: 'Reconstructed', guide: 'Guideline' });

// ===== HARDENED STORAGE & HOSTILE IMPORT VALIDATION =====
const KEY = 'surgQB1';
const MAX_BACKUP_BYTES = 2 * 1024 * 1024; // 2 MB
const MAX_NOTE_LEN = 2000;
const VALID_ACH_IDS = new Set([
  'first', 'fifty', 'century', 'half', 'all', 'explorer', 'chapter',
  'past', 'sharp', 'streak10', 'streak25', 'ace', 'perfect'
]);
const ALLOWED_CH_FIELDS = new Set(['r', 'f', 'n', 'er', 'ef', 'en', 'best', 'last']);
const ALLOWED_GLOBAL_FIELDS = new Set(['_last', '_bs', '_mockBest', '_perf', '_ach']);
const isPlainObj = v => !!v && typeof v === 'object' && !Array.isArray(v);
const isIntInRange = (v, lo, hi) => typeof v === 'number' && Number.isInteger(v) && v >= lo && v <= hi;

function hasForbiddenKeyDeep(val, depth = 0) {
  if (depth > 8 || !val || typeof val !== 'object') return false;
  if (Array.isArray(val)) return val.some(x => hasForbiddenKeyDeep(x, depth + 1));
  for (const k of Object.getOwnPropertyNames(val)) {
    if (FORBIDDEN_KEYS.has(k)) return true;
    if (hasForbiddenKeyDeep(val[k], depth + 1)) return true;
  }
  return false;
}

function sanitizeChapterRecord(raw, ch, strict) {
  if (!isPlainObj(raw)) {
    if (strict) throw new Error('Invalid chapter record type');
    return { r: {}, best: null, last: null };
  }
  const out = { r: {}, best: null, last: null };
  const qLen = ch ? ch.qs.length : 0;
  const eLen = ch ? ch.es.length : 0;

  for (const k of Object.getOwnPropertyNames(raw)) {
    if (FORBIDDEN_KEYS.has(k)) {
      if (strict) throw new Error('Forbidden property name');
      continue;
    }
    if (!ALLOWED_CH_FIELDS.has(k)) {
      if (strict) throw new Error(`Unknown chapter field: ${k}`);
      continue;
    }
    const v = raw[k];
    if (k === 'best' || k === 'last') {
      if (v === null || v === undefined) { out[k] = null; }
      else if (isIntInRange(v, 0, 100)) { out[k] = v; }
      else if (strict) { throw new Error(`Invalid score for ${k}`); }
    } else if (k === 'r') {
      if (!isPlainObj(v)) { if (strict) throw new Error('Invalid answers map'); continue; }
      for (const ik of Object.getOwnPropertyNames(v)) {
        if (!/^\d+$/.test(ik)) { if (strict) throw new Error('Invalid question index'); continue; }
        const idx = Number(ik);
        if (ch && (idx < 0 || idx >= qLen)) { if (strict) throw new Error('Question index out of range'); continue; }
        if (v[ik] === 0 || v[ik] === 1) out.r[ik] = v[ik];
        else if (strict) throw new Error('Invalid answer value');
      }
    } else if (k === 'f') {
      if (!isPlainObj(v)) { if (strict) throw new Error('Invalid flags map'); continue; }
      const f = {};
      for (const ik of Object.getOwnPropertyNames(v)) {
        if (!/^\d+$/.test(ik)) { if (strict) throw new Error('Invalid flag index'); continue; }
        const idx = Number(ik);
        if (ch && (idx < 0 || idx >= qLen)) { if (strict) throw new Error('Flag index out of range'); continue; }
        if (v[ik] === 1 || v[ik] === true) f[ik] = 1;
        else if (strict) throw new Error('Invalid flag value');
      }
      if (Object.keys(f).length) out.f = f;
    } else if (k === 'n') {
      if (!isPlainObj(v)) { if (strict) throw new Error('Invalid notes map'); continue; }
      const n = {};
      for (const ik of Object.getOwnPropertyNames(v)) {
        if (!/^\d+$/.test(ik)) { if (strict) throw new Error('Invalid note index'); continue; }
        const idx = Number(ik);
        if (ch && (idx < 0 || idx >= qLen)) { if (strict) throw new Error('Note index out of range'); continue; }
        if (typeof v[ik] === 'string' && v[ik].length <= MAX_NOTE_LEN) {
          const trimmed = v[ik].trim();
          if (trimmed) n[ik] = trimmed;
        } else if (strict) throw new Error('Invalid note text');
      }
      if (Object.keys(n).length) out.n = n;
    } else if (k === 'er') {
      if (!isPlainObj(v)) { if (strict) throw new Error('Invalid essay ratings map'); continue; }
      const er = {};
      for (const ik of Object.getOwnPropertyNames(v)) {
        if (!/^\d+$/.test(ik)) { if (strict) throw new Error('Invalid essay index'); continue; }
        const idx = Number(ik);
        if (ch && (idx < 0 || idx >= eLen)) { if (strict) throw new Error('Essay index out of range'); continue; }
        if (v[ik] === 0 || v[ik] === 1 || v[ik] === 2) er[ik] = v[ik];
        else if (strict) throw new Error('Invalid essay rating');
      }
      if (Object.keys(er).length) out.er = er;
    } else if (k === 'ef') {
      if (!isPlainObj(v)) { if (strict) throw new Error('Invalid essay flags map'); continue; }
      const ef = {};
      for (const ik of Object.getOwnPropertyNames(v)) {
        if (!/^\d+$/.test(ik)) { if (strict) throw new Error('Invalid essay flag index'); continue; }
        const idx = Number(ik);
        if (ch && (idx < 0 || idx >= eLen)) { if (strict) throw new Error('Essay flag index out of range'); continue; }
        if (v[ik] === 1 || v[ik] === true) ef[ik] = 1;
        else if (strict) throw new Error('Invalid essay flag value');
      }
      if (Object.keys(ef).length) out.ef = ef;
    } else if (k === 'en') {
      if (!isPlainObj(v)) { if (strict) throw new Error('Invalid essay notes map'); continue; }
      const en = {};
      for (const ik of Object.getOwnPropertyNames(v)) {
        if (!/^\d+$/.test(ik)) { if (strict) throw new Error('Invalid essay note index'); continue; }
        const idx = Number(ik);
        if (ch && (idx < 0 || idx >= eLen)) { if (strict) throw new Error('Essay note index out of range'); continue; }
        if (typeof v[ik] === 'string' && v[ik].length <= MAX_NOTE_LEN) {
          const trimmed = v[ik].trim();
          if (trimmed) en[ik] = trimmed;
        } else if (strict) throw new Error('Invalid essay note text');
      }
      if (Object.keys(en).length) out.en = en;
    }
  }
  return out;
}

function sanitizeStoreObj(raw, strict) {
  if (!isPlainObj(raw)) {
    if (strict) throw new Error('Backup data must be a JSON object');
    return {};
  }
  if (hasForbiddenKeyDeep(raw)) {
    if (strict) throw new Error('Backup contains forbidden keys');
  }
  const clean = {};
  for (const k of Object.getOwnPropertyNames(raw)) {
    if (FORBIDDEN_KEYS.has(k)) {
      if (strict) throw new Error('Forbidden key rejected');
      continue;
    }
    const v = raw[k];
    if (k.startsWith('_')) {
      if (!ALLOWED_GLOBAL_FIELDS.has(k)) {
        if (strict) throw new Error(`Unknown global key: ${k}`);
        continue;
      }
      if (k === '_last') {
        if (v === null || v === undefined) continue;
        if (typeof v === 'string' && DMAP[v]) clean._last = v;
        else if (strict) throw new Error('Invalid _last chapter');
      } else if (k === '_bs') {
        if (isIntInRange(v, 0, 10000)) clean._bs = v;
        else if (strict) throw new Error('Invalid _bs value');
      } else if (k === '_mockBest') {
        if (v === null || v === undefined) continue;
        if (isIntInRange(v, 0, 100)) clean._mockBest = v;
        else if (strict) throw new Error('Invalid _mockBest value');
      } else if (k === '_perf') {
        if (v === 0 || v === 1) clean._perf = v;
        else if (strict) throw new Error('Invalid _perf value');
      } else if (k === '_ach') {
        if (!isPlainObj(v)) { if (strict) throw new Error('Invalid _ach map'); continue; }
        const ach = {};
        for (const ak of Object.getOwnPropertyNames(v)) {
          if (!VALID_ACH_IDS.has(ak)) { if (strict) throw new Error(`Unknown achievement: ${ak}`); continue; }
          if (typeof v[ak] === 'number' && Number.isFinite(v[ak]) && v[ak] >= 0) ach[ak] = v[ak];
          else if (strict) throw new Error('Invalid achievement timestamp');
        }
        clean._ach = ach;
      }
    } else if (DMAP[k]) {
      clean[k] = sanitizeChapterRecord(v, DMAP[k], strict);
    } else {
      if (strict) throw new Error(`Unknown chapter key: ${k}`);
      // In non-strict localStorage boot, silently ignore stale legacy chapter keys without crashing
    }
  }
  return clean;
}

function validateBackupPayload(rawText) {
  let obj;
  try {
    obj = JSON.parse(rawText);
  } catch (_) {
    throw new Error('File is not valid JSON');
  }
  if (!isPlainObj(obj)) throw new Error('Root JSON must be an object');
  if (hasForbiddenKeyDeep(obj)) throw new Error('Forbidden prototype keys detected');
  const allowedTop = new Set(['app', 'v', 'exportedAt', 'data']);
  for (const k of Object.getOwnPropertyNames(obj)) {
    if (!allowedTop.has(k)) throw new Error(`Unexpected top-level key: ${k}`);
  }
  if (obj.app !== 'surgery-2-qbank') throw new Error('Backup is not from Surgery 2 Q-Bank');
  if (obj.v !== 1) throw new Error('Unsupported backup version');
  if (obj.exportedAt !== undefined && (typeof obj.exportedAt !== 'string' || obj.exportedAt.length > 64)) {
    throw new Error('Invalid exportedAt field');
  }
  if (!isPlainObj(obj.data)) throw new Error('Missing backup data object');
  return sanitizeStoreObj(obj.data, true);
}

function loadStore() {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return sanitizeStoreObj(parsed, false);
  } catch (_) {
    return {};
  }
}

let store = loadStore();
const save = () => {
  try {
    localStorage.setItem(KEY, JSON.stringify(store));
  } catch (_) {
    if (!saveWarned) {
      saveWarned = true;
      FX.toast('Storage full or blocked — progress may not persist');
    }
  }
};
const rec = id => {
  if (!DMAP[id]) return { r: {}, best: null, last: null };
  if (!isPlainObj(store[id])) store[id] = { r: {}, best: null, last: null };
  if (!isPlainObj(store[id].r)) store[id].r = {};
  return store[id];
};
const isF = (cid, i) => { const r = store[cid]; return !!(isPlainObj(r) && isPlainObj(r.f) && r.f[i]); };
const getNote = (cid, i) => { const r = store[cid]; return (isPlainObj(r) && isPlainObj(r.n) && typeof r.n[i] === 'string') ? r.n[i] : ''; };
const setNote = (cid, i, txt) => { const r = rec(cid); if (!isPlainObj(r.n)) r.n = {}; const v = String(txt).slice(0, MAX_NOTE_LEN).trim(); if (v) r.n[i] = v; else delete r.n[i]; save(); };
const getER = (cid, i) => { const r = store[cid]; return (isPlainObj(r) && isPlainObj(r.er) && hasOwn(r.er, String(i))) ? r.er[i] : null; };
const setER = (cid, i, v) => { const r = rec(cid); if (!isPlainObj(r.er)) r.er = {}; if (v == null) delete r.er[i]; else r.er[i] = v; save(); };
const isEF = (cid, i) => { const r = store[cid]; return !!(isPlainObj(r) && isPlainObj(r.ef) && r.ef[i]); };
const toggleEF = (cid, i) => { const r = rec(cid); if (!isPlainObj(r.ef)) r.ef = {}; if (r.ef[i]) delete r.ef[i]; else r.ef[i] = 1; save(); return !!r.ef[i]; };
const getEN = (cid, i) => { const r = store[cid]; return (isPlainObj(r) && isPlainObj(r.en) && typeof r.en[i] === 'string') ? r.en[i] : ''; };
const setEN = (cid, i, txt) => { const r = rec(cid); if (!isPlainObj(r.en)) r.en = {}; const v = String(txt).slice(0, MAX_NOTE_LEN).trim(); if (v) r.en[i] = v; else delete r.en[i]; save(); };
const ERLBL = ['Need review', 'Partial', 'Mastered'];

let S = {
  view: 'home', ch: null, virt: null, tab: 'mcq', tops: [], set: 'all', mode: 'p',
  pool: 'all', shuf: false, run: null, rf: 'wrong', hubPanel: null,
  mock: { n: 50, set: 'all', mode: 'e', secPerQ: 60 },
  eset: 'all', etops: [], estyle: 'card', epool: 'all', eshuf: false, erun: null,
  ehub: { set: 'all', style: 'card', shuf: false }
};
const inSet = q => S.set === 'all' || (S.set === 'fl' ? isF(q._c, q._i) : S.set === 'hp' ? (q.hy && q.px) : S.set === 'hq' ? (q.hy && !q.px) : S.set === 'px' ? q.px : !q.px);
const hasSet = k => k === 'all' || k === 'fl' || D.some(ch => ch.qs.some(q => k === 'px' ? q.px : k === 'pr' ? !q.px : k === 'hp' ? (q.hy && q.px) : (q.hy && !q.px)));
const inESet = (eq, s = S.eset) => s === 'all' || (s === 'fl' ? isEF(eq._c, eq._i) : s === 'hy' ? !!eq.hy : s === 'px' ? eq.px : s === 'mk' ? !eq.px : true);
const ebadges = (eq, showCh) => (showCh ? `<span class="tag chb" data-bg="${esc(COL[eq._c])}">${esc(eq._ch.title)}</span> ` : '') + '<span class="tag es">Written essay</span> ' + (eq.hy ? '<span class="tag hy">High-yield</span> ' : '') + (eq.px ? '<span class="tag prev">Previous exam</span> ' : '<span class="tag prac">Mock</span> ') + (eq.s && eq.s !== 'Mock' ? `<span class="tag yr">${esc(eq.s)}</span> ` : '');
const fmtEssayStem = q => {
  const ls = String(q).split('\n').map(s => s.trim()).filter(Boolean);
  if (ls.length <= 1) return `<p class="estem">${esc(q)}</p>`;
  return `<p class="estem">${esc(ls[0])}</p><div class="esubqs">${ls.slice(1).map(l => `<div>${esc(l)}</div>`).join('')}</div>`;
};
const fmtEssayAns = lines => {
  let h = '', mode = null;
  const close = () => { if (mode) { h += mode === 'ol' ? '</ol>' : '</ul>'; mode = null; } };
  for (const raw of (lines || [])) {
    if (raw.startsWith('## ')) { close(); h += `<h4>${esc(raw.slice(3))}</h4>`; }
    else if (raw.startsWith('  - ')) { if (mode !== 'sub') { close(); h += '<ul class="esub">'; mode = 'sub'; } h += `<li>${esc(raw.slice(4))}</li>`; }
    else if (raw.startsWith('- ')) { if (mode !== 'ul') { close(); h += '<ul>'; mode = 'ul'; } h += `<li>${esc(raw.slice(2))}</li>`; }
    else if (/^\d+\.\s+/.test(raw)) { if (mode !== 'ol') { close(); h += '<ol>'; mode = 'ol'; } h += `<li>${esc(raw.replace(/^\d+\.\s+/, ''))}</li>`; }
    else { close(); h += `<p>${esc(raw)}</p>`; }
  }
  close();
  return h;
};

// Safe highlight: matches terms on raw text BEFORE escaping so HTML entities are never corrupted
function highlightSafe(rawText, terms) {
  const str = String(rawText || '');
  const active = terms.filter(t => t.length >= 2);
  if (!active.length) return esc(str);
  const rx = new RegExp(active.map(t => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'), 'gi');
  let out = '', last = 0, m;
  while ((m = rx.exec(str)) !== null) {
    if (m.index > last) out += esc(str.slice(last, m.index));
    out += `<mark>${esc(m[0])}</mark>`;
    last = m.index + m[0].length;
    if (m[0].length === 0) break;
  }
  if (last < str.length) out += esc(str.slice(last));
  return out;
}

const why = (q, p) => {
  const m = new Map();
  (q.x || []).forEach((r, i) => { if (r) m.set(r, [...(m.get(r) || []), i]); });
  if (!m.size) return '';
  const isRight = p === q.a;
  const cnt = m.size;
  return `<details class="why"${isRight ? '' : ' open'}><summary>The other options <small>(${cnt} distractor${cnt > 1 ? 's' : ''}${isRight ? ' · tap to expand' : ''})</small></summary><ul>${[...m].map(([r, a]) => `<li${a.includes(p) ? ' class="mine"' : ''}><span>${a.map(i => L[i]).join(', ')}</span><i>${esc(r[0].toUpperCase() + r.slice(1))}</i></li>`).join('')}</ul></details>`;
};
const dgm = q => (q.dg && DGN[q.dg] && DG[q.dg]) ? `<details class="dgf"><summary>Diagram: ${esc(DGN[q.dg])}</summary><div class="dgbox" data-dg="${esc(q.dg)}" title="Click to enlarge diagram">${DG[q.dg]}</div><p class="dghint">Click diagram to enlarge</p></details>` : '';
const figs = (q, w) => {
  const f = (q.im || []).filter(x => x && x.w === w && safeImgSrc(x.f));
  return f.length ? `<div class="figs">${f.map(x => `<figure><img src="${esc(safeImgSrc(x.f))}" alt="${esc(x.c || 'Figure for this question')}">${x.c ? `<figcaption>${esc(x.c)}</figcaption>` : ''}</figure>`).join('')}</div>` : '';
};
const badges = (q, showCh) => (showCh ? `<span class="tag chb" data-bg="${esc(COL[q._c])}">${esc(q._ch.title)}</span> ` : '') + (q.hy ? '<span class="tag hy">High-yield</span> ' : '') + (q.px ? '<span class="tag prev">Previous exam</span> ' : '<span class="tag prac">Practice</span> ') + (q.tag && TAG[q.tag] ? `<span class="tag ${esc(q.tag)}">${esc(TAG[q.tag])}</span> ` : '');

let G = (window.gsap && !RM()) ? window.gsap : null;
if (G) document.documentElement.classList.add('gs');

const FX = {
  enter: false, first: true, beat: null,
  count(sel) {
    document.querySelectorAll(sel).forEach(b => {
      const m = b.textContent.match(/^(\d+)(%?)$/);
      if (!m) return;
      const o = { v: 0 };
      G.to(o, { v: +m[1], duration: 1.3, ease: 'power2.out', delay: .45, onUpdate: () => { b.textContent = Math.round(o.v) + m[2]; } });
    });
  },
  home() {
    if (!G) return;
    if (this.first) {
      this.first = false;
      const tl = G.timeline({ defaults: { ease: 'power3.out' } });
      tl.from('.kick', { y: -18, opacity: 0, duration: .5 })
        .from('.hero h1 .w', { y: 56, rotate: 3, opacity: 0, stagger: .07, duration: .78 }, '-=.2')
        .from('.hero .sub', { y: 16, opacity: 0, duration: .5 }, '-=.45')
        .from('#stats>div', { y: 22, opacity: 0, scale: .88, stagger: .07, duration: .52, ease: 'back.out(1.8)' }, '-=.3');
      if (document.querySelector('#cont .cont')) tl.from('#cont .cont', { scale: .75, opacity: 0, duration: .55, ease: 'back.out(2.2)' }, '-=.2');
      tl.from('.tile.hero', { scale: .97, opacity: 0, duration: .85 }, 0)
        .from('.ringt', { x: 36, opacity: 0, duration: .85 }, .1)
        .from('.hub', { y: 26, opacity: 0, duration: .7 }, .18)
        .from('#ring0', { rotate: -110, scale: .65, opacity: 0, duration: 1.2, ease: 'expo.out', transformOrigin: '50% 50%' }, .15);
      this.count('#stats b');
    }
    G.from('#chs .ch', { y: 48, opacity: 0, rotateX: -24, transformPerspective: 800, stagger: .04, duration: .75, ease: 'back.out(1.35)', delay: this.first ? 0 : .08, clearProps: 'transform,opacity' });
    G.from('.legt', { y: 32, opacity: 0, duration: .65, delay: .5, clearProps: 'transform,opacity' });
    G.fromTo('#chs .ch .hd svg', { scale: 0, rotate: -75 }, { scale: 1, rotate: 0, stagger: .04, duration: .78, ease: 'back.out(1.8)', delay: .4, clearProps: 'transform,scale,rotate' });
  },
  draw(svg) {
    if (!svg) return;
    svg.querySelectorAll('path,circle,rect').forEach(e => {
      let l = 0;
      try { l = e.getTotalLength(); } catch (_) {}
      if (l) G.fromTo(e, { strokeDasharray: l, strokeDashoffset: l }, { strokeDashoffset: 0, duration: 1.05, ease: 'power2.inOut', delay: .2, onComplete: () => { e.style.strokeDasharray = 'none'; } });
    });
  },
  chap() {
    if (!G) return;
    if (this.beat) this.beat.kill();
    G.from('.idc', { x: -36, opacity: 0, duration: .58, ease: 'power3.out' });
    if (document.querySelector('#topics .tbar b')) G.from('#topics .tbar b', { width: 0, stagger: .04, duration: .85, delay: .35, ease: 'power3.out' });
    G.from('.cico', { scale: 0, rotate: -140, duration: .85, ease: 'back.out(1.9)' });
    this.draw($('cico'));
    this.beat = G.to('.cico svg', { scale: 1.12, duration: .24, repeat: -1, yoyo: true, repeatDelay: 1.2, ease: 'sine.inOut', delay: 1.3 });
    G.from('#chname', { x: -32, opacity: 0, duration: .65, ease: 'power3.out' });
    G.from('.cst span', { y: 12, opacity: 0, stagger: .05, duration: .45, delay: .18 });
    if (!$('setup').classList.contains('hide')) {
      G.from('#setup', { y: 42, opacity: 0, duration: .65, ease: 'power3.out', delay: .08 });
      G.from('#setup .chip,#setup .lbl', { y: 10, opacity: 0, stagger: .01, duration: .32, delay: .25, clearProps: 'transform,opacity' });
    }
  },
  burst(x, y, col) {
    for (let i = 0; i < 16; i++) {
      const p = document.createElement('i');
      p.className = 'spark';
      p.style.left = x + 'px';
      p.style.top = y + 'px';
      p.style.background = i % 3 ? col : '#f59e0b';
      document.body.append(p);
      const a = i / 16 * Math.PI * 2 + Math.random() * .3, d = 32 + Math.random() * 52;
      G.to(p, { x: Math.cos(a) * d, y: Math.sin(a) * d, scale: 0, opacity: 0, duration: .5 + Math.random() * .35, ease: 'power2.out', onComplete: () => p.remove() });
    }
  },
  toast(msg) {
    const t = document.createElement('div');
    t.className = 'toast';
    t.textContent = msg;
    document.body.append(t);
    if (G) G.timeline({ onComplete: () => t.remove() }).from(t, { y: 70, scale: .65, opacity: 0, duration: .52, ease: 'back.out(2.2)' }).to(t, { y: -12, opacity: 0, duration: .4, delay: 1.8 });
    else setTimeout(() => t.remove(), 2200);
  },
  q(an, sh, ok, R) {
    if (!G) return;
    if (this.enter) {
      this.enter = false;
      G.from('#qtext', { y: 16, opacity: 0, duration: .36, ease: 'power2.out' });
      if (document.querySelector('#qbadge .tag')) G.from('#qbadge .tag', { scale: .5, opacity: 0, stagger: .06, duration: .42, ease: 'back.out(2.2)' });
      G.from('#opts .optw', { x: 24, opacity: 0, stagger: .045, duration: .42, ease: 'power3.out', delay: .04, clearProps: 'transform,opacity' });
    }
    if (!an || !sh) return;
    const pk = $('opts').querySelector('.pk'), okb = $('opts').querySelector('.opt.ok');
    if (ok && pk) {
      G.fromTo(pk, { scale: .95 }, { scale: 1, duration: .55, ease: 'elastic.out(1,.45)' });
      const pt = pk.querySelector('b path');
      if (pt) { const l = pt.getTotalLength(); G.fromTo(pt, { strokeDasharray: l, strokeDashoffset: l }, { strokeDashoffset: 0, duration: .38, ease: 'power2.out' }); }
      const r = pk.getBoundingClientRect();
      this.burst(xy ? xy[0] : r.left + 32, xy ? xy[1] : r.top + r.height / 2, getComputedStyle(document.documentElement).getPropertyValue('--c').trim());
      if (R.streak === 3 || R.streak === 5 || (R.streak >= 10 && R.streak % 10 === 0)) this.toast(`${R.streak} in a row!`);
    } else if (pk) {
      G.timeline().to(pk, { x: -8, duration: .05 }).to(pk, { x: 8, duration: .05 }).to(pk, { x: -6, duration: .05 }).to(pk, { x: 6, duration: .05 }).to(pk, { x: 0, duration: .06 });
      if (okb) G.fromTo(okb, { scale: .97 }, { scale: 1, duration: .55, delay: .2, ease: 'elastic.out(1,.5)' });
    }
    G.to('#opts .opt:not(.ok):not(.no)', { opacity: .48, duration: .45 });
    if (document.querySelector('#exp .exp')) G.from('#exp .exp', { y: 20, opacity: 0, duration: .45, ease: 'power3.out', delay: .1 });
  },
  res(pc) {
    const n = pc >= 90 ? 3 : pc >= 70 ? 2 : pc >= 50 ? 1 : 0, rg = $('res').querySelector('.ring'), st = document.createElement('div');
    st.className = 'stars';
    setHTML(st, [0, 1, 2].map(i => `<svg viewBox="0 0 24 24" class="${i < n ? 'on' : 'off'}"><path stroke-width="1.5" stroke-linejoin="round" d="M12 2.8l2.8 5.8 6.3.9-4.6 4.4 1.1 6.3L12 17.2l-5.6 3 1.1-6.3L2.9 9.5l6.3-.9z"/></svg>`).join(''));
    rg.after(st);
    if (!G) return;
    G.from('#res>.panel', { y: 46, opacity: 0, duration: .65, ease: 'power3.out' });
    G.from(rg, { scale: .55, rotate: -80, duration: .95, ease: 'back.out(1.5)', transformOrigin: '50% 50%' });
    G.from(st.children, { scale: 0, rotate: -160, stagger: .16, duration: .75, ease: 'elastic.out(1,.5)', delay: .85, transformOrigin: '50% 50%' });
    G.from('#res .row .btn', { y: 18, opacity: 0, stagger: .07, delay: 1, duration: .45, clearProps: 'transform,opacity' });
    this.revScroll();
  },
  revScroll() {
    if (!G) return;
    const cards = document.querySelectorAll('#res .rev>.panel');
    if (cards.length) {
      G.set(cards, { y: 36, opacity: 0 });
      const io = new IntersectionObserver(es => es.forEach(e => {
        if (e.isIntersecting) { io.unobserve(e.target); G.to(e.target, { y: 0, opacity: 1, duration: .55, ease: 'power3.out' }); }
      }), { threshold: .08 });
      cards.forEach(c => io.observe(c));
    }
  },
  wipe(card, cb) {
    if (!G) return cb();
    const r = card.getBoundingClientRect(), d = document.createElement('div');
    d.className = 'wipe';
    d.style.left = r.left + 'px';
    d.style.top = r.top + 'px';
    d.style.width = r.width + 'px';
    d.style.height = r.height + 'px';
    d.style.borderRadius = '24px';
    d.style.background = getComputedStyle(card).getPropertyValue('--k');
    document.body.append(d);
    G.to(d, {
      left: 0, top: 0, width: innerWidth, height: innerHeight, borderRadius: 0, duration: .5, ease: 'power3.inOut',
      onComplete() { cb(); G.to(d, { opacity: 0, duration: .4, delay: .04, onComplete: () => d.remove() }); }
    });
  }
};

// Magnetic primary buttons
if (G) {
  let mag = null;
  addEventListener('pointermove', e => {
    if (e.pointerType !== 'mouse') return;
    const b = e.target.closest('.btn.pri,.cont');
    if (mag && mag !== b) { G.to(mag, { x: 0, y: 0, duration: .65, ease: 'elastic.out(1,.4)' }); mag = null; }
    if (b && !b.disabled) {
      mag = b;
      const r = b.getBoundingClientRect();
      G.to(b, { x: (e.clientX - r.left - r.width / 2) * .22, y: (e.clientY - r.top - r.height / 2) * .32, duration: .28 });
    }
  });
}

// Floating cyan & gold hero particles
{
  const cv = $('parts');
  if (cv) {
    const x = cv.getContext('2d');
    let W, H, ps = [];
    const rs = () => { W = cv.width = cv.offsetWidth; H = cv.height = cv.offsetHeight; };
    rs();
    addEventListener('resize', rs);
    for (let i = 0; i < 36; i++) ps.push({ x: Math.random(), y: Math.random(), r: 1.8 + Math.random() * 5.8, s: .00035 + Math.random() * .001, w: Math.random() * 6, o: .08 + Math.random() * .22, gold: i % 6 === 0 });
    const loop = t => {
      if (RM()) { x.clearRect(0, 0, W, H); }
      else if (!$('home').classList.contains('hide') && !document.hidden) {
        x.clearRect(0, 0, W, H);
        ps.forEach(p => {
          p.y -= p.s;
          if (p.y < -.05) { p.y = 1.05; p.x = Math.random(); }
          const px = (p.x + Math.sin(t / 2200 + p.w) * .022) * W;
          x.beginPath();
          x.arc(px, p.y * H, p.r, 0, 7);
          x.fillStyle = p.gold ? `rgba(251,191,36,${p.o})` : `rgba(125,245,232,${p.o})`;
          x.fill();
        });
      }
      requestAnimationFrame(loop);
    };
    requestAnimationFrame(loop);
  }
}

// Surgical Suture-Stitch SVG motif
{
  let seam = 'M0 30', st = '';
  for (let x = 0; x <= 1200; x += 12) { const y = 30 + Math.sin(x / 110) * 7; seam += ` L${x} ${y.toFixed(1)}`; }
  for (let x = 26; x < 1190; x += 32) { const y = 30 + Math.sin(x / 110) * 7; st += ` M${x - 5} ${(y - 10).toFixed(1)} L${x + 5} ${(y + 10).toFixed(1)}`; }
  $('seamp').setAttribute('d', seam);
  $('stitchp').setAttribute('d', st);
}

// Achievements (13 milestones)
const AG = nullMap({
  star: '<path d="M12 6.5l1.7 3.5 3.8.5-2.8 2.7.7 3.8L12 15.2 8.6 17l.7-3.8-2.8-2.7 3.8-.5z"/>',
  flame: '<path d="M12 18c-2.8 0-4.5-1.9-4.5-4.3 0-2.6 2.2-3.9 2.6-6.7 1.9 1.1 2.8 2.9 2.7 4.4.9-.4 1.5-1.3 1.6-2.3 1.4 1.2 2.1 2.8 2.1 4.6 0 2.4-1.7 4.3-4.5 4.3z"/>',
  target: '<circle cx="12" cy="12" r="5.5"/><circle cx="12" cy="12" r="2.5"/>',
  trophy: '<path d="M8.5 6.5h7v3a3.5 3.5 0 0 1-7 0zM8.5 8H6.5a2 2 0 0 0 2 3M15.5 8h2a2 2 0 0 1-2 3M12 13v2.5M9.5 17.5h5"/>',
  book: '<path d="M6.5 7.5c2-1 4-1 5.5.5 1.5-1.5 3.5-1.5 5.5-.5v9c-2-1-4-1-5.5.5-1.5-1.5-3.5-1.5-5.5-.5zM12 8v9"/>',
  compass: '<circle cx="12" cy="12" r="5.5"/><path d="M14 10l-1.2 2.8L10 14l1.2-2.8z"/>',
  check: '<path d="M8 12.3l2.6 2.6L16 9.4"/>',
  bolt: '<path d="M13 6l-4.5 7H12l-1 5 4.5-7H12z"/>',
  scroll: '<path d="M8 7h8v9a1.5 1.5 0 0 1-1.5 1.5H8.5M8 7a1.5 1.5 0 0 0-1.5 1.5V10H8M10 10h4M10 12.5h4"/>'
});
const medal = (g, c) => {
  const sc = safeCol(c);
  return `<svg viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="m${sc.slice(1)}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${sc}" stop-opacity=".75"/><stop offset="1" stop-color="${sc}"/></linearGradient></defs><circle cx="12" cy="12" r="10.5" fill="url(#m${sc.slice(1)})"/><circle cx="12" cy="12" r="8.6" fill="none" stroke="#fff" stroke-opacity=".45" stroke-width=".6"/><g fill="none" stroke="#fff" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round">${AG[g] || ''}</g></svg>`;
};
function stats() {
  let a = 0, g = 0, px = 0, ch = 0, full = 0, best = store._mockBest || 0;
  const T = D.reduce((s, c) => s + c.qs.length, 0);
  D.forEach(c => {
    const r = rec(c.id), k = Object.keys(r.r);
    a += k.length;
    g += k.filter(i => r.r[i] === 1).length;
    px += k.filter(i => c.qs[i] && c.qs[i].px).length;
    if (k.length) ch++;
    if (k.length === c.qs.length) full++;
    if (r.best != null) best = Math.max(best, r.best);
  });
  return { a, g, px, ch, full, best, T, acc: a ? g / a : 0, bs: store._bs || 0, perf: store._perf || 0 };
}
const ACH = [
  ['first', 'First incision', 'Answer your first question', 'check', '#0a5c6b', s => [s.a, 1]],
  ['fifty', 'Scrubbed in', 'Answer 50 questions', 'bolt', '#c2410c', s => [s.a, 50]],
  ['century', 'Century', 'Answer 100 questions', 'star', '#3730a3', s => [s.a, 100]],
  ['half', 'Halfway there', 'Answer half of the Q-Bank', 'compass', '#0369a1', s => [s.a, Math.ceil(s.T / 2)]],
  ['all', 'Chief resident', 'Answer every question', 'trophy', '#b45309', s => [s.a, s.T]],
  ['explorer', 'All rotations', `Try all ${D.length} chapters`, 'compass', '#15803d', s => [s.ch, D.length]],
  ['chapter', 'Chapter master', 'Finish a whole chapter', 'book', '#991b1b', s => [s.full, 1]],
  ['past', 'Past-paper pro', 'Answer 100 previous-exam questions', 'scroll', '#a16207', s => [s.px, 100]],
  ['sharp', 'Surgical precision', '80% accuracy over 50+ answers', 'target', '#9d174d', s => [s.a >= 50 ? Math.round(s.acc * 100) : 0, 80]],
  ['streak10', 'Hot streak', '10 correct in a row', 'flame', '#c2410c', s => [s.bs, 10]],
  ['streak25', 'Unstoppable', '25 correct in a row', 'flame', '#be123c', s => [s.bs, 25]],
  ['ace', 'Board ace', 'Score 90% or more in an exam', 'trophy', '#1d4ed8', s => [s.best, 90]],
  ['perfect', 'Flawless', '100% in an exam of 10+ questions', 'star', '#b45309', s => [s.perf, 1]]
];

function achView() {
  const s = stats();
  if (!isPlainObj(store._ach)) store._ach = {};
  let n = 0;
  setHTML($('ach'), ACH.map(([id, t, d, g, c, f]) => {
    const [v, m] = f(s), on = !!store._ach[id] || v >= m;
    if (on) n++;
    const pct = Math.min(100, m ? v / m * 100 : 0).toFixed(2);
    return `<div class="bdg ${on ? 'on' : 'off'}" data-bc="${esc(c)}" title="${esc(d)}">${medal(g, c)}<b>${esc(t)}</b><small>${esc(d)}</small>${on ? '' : `<span class="pg"><i data-sw="${pct}"></i></span>`}</div>`;
  }).join(''));
  $('acnt').textContent = `${n} of ${ACH.length} unlocked`;
  if (G) G.from('#ach .bdg', { y: 18, opacity: 0, stagger: .035, duration: .48, delay: .55, clearProps: 'transform,opacity' });
}

function achCheck() {
  const s = stats();
  if (!isPlainObj(store._ach)) store._ach = {};
  const nu = [];
  ACH.forEach(([id, t, d, g, c, f]) => { const [v, m] = f(s); if (v >= m && !store._ach[id]) { store._ach[id] = Date.now(); nu.push([t, g, c]); } });
  if (!nu.length) return;
  save();
  nu.forEach(([t, g, c], k) => setTimeout(() => {
    const el = document.createElement('div');
    el.className = 'toast atoast';
    el.style.background = safeCol(c);
    el.style.bottom = '28px';
    setHTML(el, medal(g, c) + `<span><small>Achievement unlocked</small>${esc(t)}</span>`);
    document.body.append(el);
    if (G) G.timeline({ onComplete: () => el.remove() }).from(el, { y: 100, scale: .55, opacity: 0, duration: .65, ease: 'back.out(2)' }).from(el.querySelector('svg'), { rotate: -360, scale: 0, duration: .85, ease: 'back.out(1.8)' }, '-=.45').to(el, { y: -12, opacity: 0, duration: .4, delay: 2 });
    else setTimeout(() => el.remove(), 2600);
  }, 400 + k * 3000));
}

function tileWidth(id, idx) {
  if (D.length === 20) return ({ liver: 'w3', gallbladder: 'w3', pancreas: 'w4', hernia: 'w3', peds: 'w3', ortho: 'w3', neuro: 'w3' })[id] || 'w2';
  if (D.length === 8) return idx === 0 ? 'w4' : 'w2';
  return (D.length % 3 === 2 && idx < 2) || (D.length % 3 === 1 && idx < 4) ? 'w3' : 'w2';
}

// ===== GLOBAL HUB HELPERS =====
function allItems(pred) {
  const out = [];
  for (const c of D) for (let i = 0; i < c.qs.length; i++) { const q = c.qs[i]; if (pred(c, q, i)) out.push({ cid: c.id, qi: i }); }
  return out;
}
function allEssays(pred) {
  const out = [];
  for (const c of D) for (let i = 0; i < c.es.length; i++) { const eq = c.es[i]; if (!pred || pred(c, eq, i)) out.push({ cid: c.id, ei: i }); }
  return out;
}
function globalWrong() { return allItems((c, q, i) => rec(c.id).r[i] === 0); }
function globalFlagged() { return allItems((c, q, i) => isF(c.id, i)); }

function shuffleArr(a) {
  const b = [...a];
  for (let i = b.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [b[i], b[j]] = [b[j], b[i]]; }
  return b;
}

function updateHubCounts() {
  const w = globalWrong().length, fl = globalFlagged().length, esN = allEssays().length;
  $('wcnt').textContent = w;
  $('drillWrong').disabled = !w;
  $('fcnt').textContent = fl;
  $('drillFlag').disabled = !fl;
  $('dgcnt').textContent = Object.keys(DG).length;
  if ($('escnt')) $('escnt').textContent = esN;
}

function closeHubDraw() {
  S.hubPanel = null;
  $('hdraw').classList.add('hide');
  $('hdraw').textContent = '';
  $('openMock').setAttribute('aria-expanded', 'false');
  $('openWeak').setAttribute('aria-expanded', 'false');
  if ($('openEssays')) $('openEssays').setAttribute('aria-expanded', 'false');
}

function renderEssayHubPanel() {
  const H = S.ehub;
  const pool = allEssays((c, eq, i) => {
    if (H.set === 'px' && !eq.px) return false;
    if (H.set === 'hy' && !eq.hy) return false;
    if (H.set === 'fl' && !isEF(c.id, i)) return false;
    if (H.set === 'weak') { const r = getER(c.id, i); return r === 0 || r === 1; }
    if (H.set === 'new') return getER(c.id, i) == null;
    return true;
  });
  const mast = allEssays((c, eq, i) => getER(c.id, i) === 2).length;
  const totE = allEssays().length;
  setHTML($('hdraw'), `
    <div class="mgrid">
      <div class="mgrp"><p>Essay Pool</p><div class="chips" id="eh-s">
        ${[['all', 'All chapters'], ['px', 'Previous exams'], ['hy', 'High-yield (repeated)'], ['new', 'Not reviewed'], ['weak', 'Need review / Partial'], ['fl', 'Flagged']].map(([k, l]) => `<button type="button" class="chip" data-ehs="${k}" aria-pressed="${H.set === k}">${l}</button>`).join('')}
      </div></div>
      <div class="mgrp"><p>Study View</p><div class="chips" id="eh-v">
        <button type="button" class="chip" data-ehv="card" aria-pressed="${H.style === 'card'}">Active Recall Cards</button>
        <button type="button" class="chip" data-ehv="sheet" aria-pressed="${H.style === 'sheet'}">Rapid Revision Sheet</button>
        <button type="button" class="chip" id="eh-sh" aria-pressed="${H.shuf}">Shuffle</button>
      </div></div>
    </div>
    <div class="row">
      <button type="button" class="btn pri" id="startAllEssays" ${pool.length ? '' : 'disabled'}>Start ${pool.length} Essay${pool.length === 1 ? '' : 's'} →</button>
      <button type="button" class="btn ghost" id="closeDraw">Close</button>
      <span class="note m0">${mast}/${totE} essays mastered across all chapters</span>
    </div>`);
  $('hdraw').classList.remove('hide');
  $('eh-s').addEventListener('click', e => { const b = e.target.closest('[data-ehs]'); if (b) { H.set = b.dataset.ehs; renderEssayHubPanel(); } });
  $('eh-v').addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; if (b.id === 'eh-sh') H.shuf = !H.shuf; else if (b.dataset.ehv) H.style = b.dataset.ehv; renderEssayHubPanel(); });
  $('closeDraw').addEventListener('click', closeHubDraw);
  $('startAllEssays').addEventListener('click', () => {
    const list = H.shuf ? shuffleArr(pool) : pool;
    launchEssaySession({ id: '_essay', title: 'Written Essays (All Chapters)', col: '#5b21b6', isVirt: true, kind: 'essay' }, list, H.style);
  });
}

function renderMockPanel() {
  const M = S.mock;
  const pool = allItems((c, q, i) => {
    if (M.set === 'px' && !q.px) return false;
    if (M.set === 'hy' && !q.hy) return false;
    if (M.set === 'new' && (i in rec(c.id).r)) return false;
    return true;
  });
  const actualN = M.n === 0 ? pool.length : Math.min(M.n, pool.length);
  const mins = M.secPerQ ? Math.ceil(actualN * M.secPerQ / 60) : 0;
  setHTML($('hdraw'), `
    <div class="mgrid">
      <div class="mgrp"><p>Questions</p><div class="chips" id="m-n">
        ${[25, 50, 100, 0].map(v => `<button type="button" class="chip" data-mn="${v}" aria-pressed="${M.n === v}">${v ? v : 'All'}</button>`).join('')}
      </div></div>
      <div class="mgrp"><p>Question Pool</p><div class="chips" id="m-s">
        ${[['all', 'All chapters'], ['px', 'Previous exams'], ['hy', 'High-yield'], ['new', 'Unanswered']].map(([k, l]) => `<button type="button" class="chip" data-ms="${k}" aria-pressed="${M.set === k}">${l}</button>`).join('')}
      </div></div>
      <div class="mgrp"><p>Mode</p><div class="chips" id="m-m">
        <button type="button" class="chip" data-mm="e" aria-pressed="${M.mode === 'e'}">Exam (score at end)</button>
        <button type="button" class="chip" data-mm="p" aria-pressed="${M.mode === 'p'}">Practice (instant)</button>
      </div></div>
      <div class="mgrp"><p>Timer</p><div class="chips" id="m-t">
        ${[[0, 'No timer'], [60, '1 min / Q'], [45, '45s / Q'], [90, '90s / Q']].map(([v, l]) => `<button type="button" class="chip" data-mt="${v}" aria-pressed="${M.secPerQ === v}">${l}</button>`).join('')}
      </div></div>
    </div>
    <div class="row">
      <button type="button" class="btn pri" id="startMock" ${actualN ? '' : 'disabled'}>Start Mock (${actualN} Q${mins ? ` · ${mins} min` : ''})</button>
      <button type="button" class="btn ghost" id="closeDraw">Close</button>
      <span class="note m0">${pool.length} matching questions across all ${D.length} chapters${store._mockBest != null ? ` · Best mock: ${store._mockBest}%` : ''}</span>
    </div>`);
  $('hdraw').classList.remove('hide');
  $('m-n').addEventListener('click', e => { const b = e.target.closest('[data-mn]'); if (b) { M.n = +b.dataset.mn; renderMockPanel(); } });
  $('m-s').addEventListener('click', e => { const b = e.target.closest('[data-ms]'); if (b) { M.set = b.dataset.ms; renderMockPanel(); } });
  $('m-m').addEventListener('click', e => { const b = e.target.closest('[data-mm]'); if (b) { M.mode = b.dataset.mm; renderMockPanel(); } });
  $('m-t').addEventListener('click', e => { const b = e.target.closest('[data-mt]'); if (b) { M.secPerQ = +b.dataset.mt; renderMockPanel(); } });
  $('closeDraw').addEventListener('click', closeHubDraw);
  $('startMock').addEventListener('click', () => {
    const picked = shuffleArr(pool).slice(0, actualN);
    launchVirtual({ id: '_mock', title: 'Final Mock Exam', col: '#0a5c6b', isVirt: true, kind: 'mock', timerSec: M.secPerQ ? actualN * M.secPerQ : 0 }, picked, M.mode);
  });
}

function renderWeakPanel() {
  const rows = [];
  for (const c of D) {
    const r = rec(c.id).r;
    c.topics.forEach((tn, ti) => {
      const qs = c.qs.map((q, i) => [q, i]).filter(([q]) => q.t === ti);
      const ans = qs.filter(([, i]) => i in r);
      if (!ans.length) return;
      const ok = ans.filter(([, i]) => r[i] === 1).length;
      rows.push({ c, ti, tn, ans: ans.length, ok, tot: qs.length, pct: Math.round(ok / ans.length * 100) });
    });
  }
  rows.sort((a, b) => a.pct - b.pct || b.ans - a.ans);
  const top = rows.slice(0, 12);
  setHTML($('hdraw'), top.length ? `
    <div class="sres-hd"><span>Lowest-accuracy topics across your answered questions (${rows.length} topics attempted)</span><button type="button" class="btn ghost btn-xs" id="closeDraw">Close</button></div>
    <div class="wgrid">${top.map(x => `
      <div class="wcard">
        <div class="wcard-top">
          <div><small class="wcard-ch" data-col="${esc(COL[x.c.id])}">${esc(x.c.title)}</small><b>${esc(x.tn)}</b></div>
          <span class="wpct ${x.pct < 60 ? 'lo' : x.pct < 80 ? 'md' : 'hi'}">${x.pct}%</span>
        </div>
        <div class="bar"><i class="g" data-sw="${x.pct}"></i><i class="r" data-sw="${100 - x.pct}"></i></div>
        <div class="wcard-ft"><small>${x.ok}/${x.ans} correct (${x.tot} total)</small><button type="button" class="wdrill" data-wc="${esc(x.c.id)}" data-wt="${x.ti}">Drill topic →</button></div>
      </div>`).join('')}</div>` :
    `<div class="sres-hd"><span>Answer a few questions first — your weakest topics across all ${D.length} chapters will automatically rank here.</span><button type="button" class="btn ghost btn-xs" id="closeDraw">Close</button></div>`);
  $('hdraw').classList.remove('hide');
  $('closeDraw').addEventListener('click', closeHubDraw);
  $('hdraw').querySelectorAll('[data-wc]').forEach(b => b.addEventListener('click', () => {
    const cid = b.dataset.wc, ti = +b.dataset.wt;
    if (!DMAP[cid]) return;
    closeHubDraw();
    S.ch = cid; S.virt = null; S.tab = 'mcq'; S.tops = [ti]; S.set = 'all'; S.pool = 'all'; S.run = null; S.erun = null;
    location.hash = cid;
  }));
}

function renderSearch(raw) {
  const q = String(raw || '').trim();
  $('sclr').classList.toggle('hide', !q);
  if (q.length < 2) { if (S.hubPanel === 'search') closeHubDraw(); return; }
  S.hubPanel = 'search';
  $('openMock').setAttribute('aria-expanded', 'false');
  $('openWeak').setAttribute('aria-expanded', 'false');
  if ($('openEssays')) $('openEssays').setAttribute('aria-expanded', 'false');
  const ql = q.toLowerCase(), terms = ql.split(/\s+/).filter(Boolean);
  const hits = allItems((c, item) => {
    const blob = (item.q + ' ' + item.o.join(' ') + ' ' + item.e + ' ' + c.title + ' ' + c.topics[item.t]).toLowerCase();
    return terms.every(t => blob.includes(t));
  });
  const ehits = allEssays((c, eq) => {
    const blob = (eq.q + ' ' + eq.ans.join(' ') + ' ' + c.title + ' ' + c.topics[eq.t] + ' ' + (eq.s || '')).toLowerCase();
    return terms.every(t => blob.includes(t));
  });
  const totHits = hits.length + ehits.length;
  setHTML($('hdraw'), totHits ? `
    <div class="sres-hd">
      <span>${hits.length} MCQ${hits.length === 1 ? '' : 's'}${ehits.length ? ` · ${ehits.length} Essay${ehits.length === 1 ? '' : 's'}` : ''} matching “${esc(q)}”</span>
      <div class="row">
        ${hits.length ? `<button type="button" class="btn pri btn-sm" id="quizHits">Quiz ${Math.min(hits.length, 60)} MCQs →</button>` : ''}
        ${ehits.length ? `<button type="button" class="btn btn-sm" id="studyEHits">Open ${ehits.length} Essay${ehits.length === 1 ? '' : 's'} →</button>` : ''}
        <button type="button" class="btn ghost btn-sm-g" id="closeDraw">Close</button>
      </div>
    </div>
    <div class="slist">
      ${ehits.slice(0, 15).map((h, idx) => { const c = DMAP[h.cid], eq = c.es[h.ei]; return `
        <button type="button" class="sitem" data-ehi="${idx}">
          <span class="sdot sdot-es"></span>
          <span><b><span class="tag es es-tag-in">Essay</span>${highlightSafe(eq.q.split('\n')[0], terms)}</b><small>${esc(c.title)} · ${esc(c.topics[eq.t])}${eq.s ? ' · ' + esc(eq.s) : ''}</small></span>
        </button>`; }).join('')}
      ${hits.slice(0, 30).map((h, idx) => { const c = DMAP[h.cid], it = c.qs[h.qi]; return `
        <button type="button" class="sitem" data-hi="${idx}">
          <span class="sdot" data-bg="${esc(COL[h.cid])}"></span>
          <span><b>${highlightSafe(it.q, terms)}</b><small>${esc(c.title)} · ${esc(c.topics[it.t])} · ${it.px ? 'Previous exam' : 'Practice'}</small></span>
        </button>`; }).join('')}
    </div>${totHits > 45 ? '<p class="note mt8">Showing top matches — refine keywords or click Quiz MCQs / Open Essays.</p>' : ''}` :
    `<div class="sres-hd"><span>No MCQs or essays matched “${esc(q)}”. Try a shorter term like “Barrett”, “Whipple”, “ASA”, or “femoral”.</span><button type="button" class="btn ghost btn-xs" id="closeDraw">Close</button></div>`);
  $('hdraw').classList.remove('hide');
  $('closeDraw').addEventListener('click', () => { $('gsearch').value = ''; $('sclr').classList.add('hide'); closeHubDraw(); });
  if ($('quizHits')) $('quizHits').addEventListener('click', () => {
    launchVirtual({ id: '_search', title: `Search: “${q}”`, col: '#0369a1', isVirt: true, kind: 'search', timerSec: 0 }, hits.slice(0, 60), 'p');
  });
  if ($('studyEHits')) $('studyEHits').addEventListener('click', () => {
    launchEssaySession({ id: '_essay', title: `Essay Search: “${q}”`, col: '#5b21b6', isVirt: true, kind: 'essay' }, ehits, 'card');
  });
  $('hdraw').querySelectorAll('[data-hi]').forEach(b => b.addEventListener('click', () => {
    const idx = +b.dataset.hi;
    const ordered = [hits[idx], ...hits.slice(0, idx), ...hits.slice(idx + 1)].slice(0, 30);
    launchVirtual({ id: '_search', title: `Search: “${q}”`, col: '#0369a1', isVirt: true, kind: 'search', timerSec: 0 }, ordered, 'p');
  }));
  $('hdraw').querySelectorAll('[data-ehi]').forEach(b => b.addEventListener('click', () => {
    const idx = +b.dataset.ehi;
    const ordered = [ehits[idx], ...ehits.slice(0, idx), ...ehits.slice(idx + 1)];
    launchEssaySession({ id: '_essay', title: `Essay Search: “${q}”`, col: '#5b21b6', isVirt: true, kind: 'essay' }, ordered, 'card');
  }));
}

function openDiagramsGallery() {
  const counts = Object.create(null);
  for (const c of D) for (const q of c.qs) if (q.dg && DG[q.dg]) counts[q.dg] = (counts[q.dg] || 0) + 1;
  const keys = Object.keys(DG);
  $('gtot').textContent = keys.length;
  setHTML($('ggrid'), keys.map(k => `
    <div class="gcard">
      <div class="gcard-top"><b>${esc(DGN[k])}</b><span>${counts[k] || 0} linked Qs</span></div>
      <div class="dgbox" data-dg="${esc(k)}" title="Click to enlarge diagram">${DG[k]}</div>
    </div>`).join(''));
  $('gmodal').classList.remove('hide');
  $('gclose').focus();
}

function stopTimer() { if (tInt) { clearInterval(tInt); tInt = null; } $('qtimer').classList.add('hide'); $('qtimer').classList.remove('low'); }
function startTimer(sec) {
  stopTimer();
  if (!sec || sec <= 0) return;
  const R = S.run;
  R.rem = sec;
  const fmt = s => `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
  const el = $('qtimer');
  el.classList.remove('hide');
  el.textContent = '⏱ ' + fmt(R.rem);
  tInt = setInterval(() => {
    if (!S.run || S.run.fin || $('quiz').classList.contains('hide')) { stopTimer(); return; }
    R.rem--;
    el.textContent = '⏱ ' + fmt(Math.max(0, R.rem));
    el.classList.toggle('low', R.rem <= 120);
    if (R.rem <= 0) { stopTimer(); FX.toast('Time is up — submitting exam'); S.confirmed = 1; R.fin = 1; finish(); S.confirmed = 0; }
  }, 1000);
}

function launchVirtual(virt, items, mode) {
  if (!items.length) { FX.toast('No matching questions'); return; }
  visit('/' + (virt.kind || 'drill'));
  closeHubDraw();
  S.virt = virt; S.ch = virt.id; S.mode = mode; S.erun = null;
  S.run = { items, cur: 0, pick: {}, strike: {}, mode, done: false };
  setCol(virt.col);
  $('home').classList.add('hide'); $('chap').classList.remove('hide');
  $('setup').classList.add('hide'); $('res').classList.add('hide'); $('essay').classList.add('hide'); $('quiz').classList.remove('hide');
  $('ctitle').textContent = virt.title;
  chHero();
  FX.enter = true;
  qView();
  if (virt.timerSec) startTimer(virt.timerSec);
  scrollTo(0, 0);
}

function homeView() {
  stopTimer(); S.virt = null; S.erun = null;
  setTimeout(() => FX.home(), 0);
  let tot = 0, ans = 0, ok = 0;
  setHTML($('chs'), D.map((c, ci) => {
    const r = rec(c.id).r, n = c.qs.length, vals = Object.values(r), a = vals.length, g = vals.filter(v => v === 1).length;
    tot += n; ans += a; ok += g;
    const best = store[c.id].best, flN = Object.keys(store[c.id].f || {}).length;
    const pxN = c.qs.filter(q => q.px).length, prN = n - pxN, esN = c.es.length;
    return `<button type="button" class="ch tile ${tileWidth(c.id, ci)}" data-k="${esc(COL[c.id])}" data-delay="${ci * 50}" data-c="${esc(c.id)}"><div class="hd"><h3>${esc(c.title)}</h3>${ico(c.id)}</div><div class="bd"><small>${n} MCQ${n === 1 ? '' : 's'}${esN ? ` · ${esN} essay${esN === 1 ? '' : 's'}` : ''} · ${pxN} previous · ${prN} practice${flN ? ` · ${flN} flagged` : ''}</small>
    <div class="bar"><i class="g" data-w="${(g / n * 100).toFixed(2)}"></i><i class="r" data-w="${((a - g) / n * 100).toFixed(2)}"></i></div>
    <div class="cstat"><span><b>${a}/${n}</b>answered</span><span><b>${a ? Math.round(g / a * 100) + '%' : '–'}</b>accuracy</span><span><b>${best != null ? best + '%' : '–'}</b>best exam</span></div></div></button>`;
  }).join(''));
  setTimeout(() => document.querySelectorAll('#chs .bar i').forEach(i => { i.style.width = i.dataset.w + '%'; }), RM() ? 0 : 380);
  heroRing();
  const lc = (typeof store._last === 'string' && DMAP[store._last]) ? DMAP[store._last] : null;
  setHTML($('cont'), lc ? `<button type="button" class="cont" id="contb" data-k="${esc(COL[lc.id])}"><i></i>Continue ${esc(lc.title)} →</button>` : '<p class="ring-hint">Select any surgical chapter below to begin</p>');
  if (lc) $('contb').addEventListener('click', () => { location.hash = lc.id; });
  updateHubCounts();
  achView();
  setHTML($('stats'), `<div><b>${tot}</b><span>questions</span></div><div><b>${D.length}</b><span>chapters</span></div><div><b>${ans}</b><span>answered</span></div><div><b>${ans ? Math.round(ok / ans * 100) + '%' : '–'}</b><span>accuracy</span></div>`);
}

function heroRing() {
  const T = D.reduce((s, c) => s + c.qs.length, 0) || 1;
  const R = 100, C = 2 * Math.PI * R, gap = Math.min(8, Math.max(3, Math.round(130 / Math.max(1, D.length))));
  let off = 0, done = 0, h = '<circle class="ticks" cx="130" cy="130" r="116"/>';
  D.forEach(c => {
    const n = c.qs.length, seg = n / T * C, len = Math.max(seg - gap, 2), a = Object.keys(rec(c.id).r).length;
    done += a;
    const tr = `stroke-dasharray="${len.toFixed(2)} ${C.toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}"`;
    h += `<g transform="rotate(-90 130 130)"><circle class="seg trk" cx="130" cy="130" r="${R}" stroke="${esc(COL[c.id])}" ${tr}/><circle class="seg fil" cx="130" cy="130" r="${R}" stroke="${esc(COL[c.id])}" stroke-dasharray="0 ${C.toFixed(2)}" stroke-dashoffset="${(-off).toFixed(2)}" data-l="${a ? Math.max(len * a / n, 2).toFixed(2) : '0'}" data-c="${C.toFixed(2)}"><title>${esc(c.title)}: ${a}/${n}</title></circle></g>`;
    off += seg;
  });
  h += `<text x="130" y="128" text-anchor="middle" font-size="46" font-weight="800">${Math.round(done / T * 100)}%</text><text x="130" y="156" text-anchor="middle" font-size="15" opacity=".78">of the Q-Bank done</text>`;
  setHTML($('ring0'), h);
  setTimeout(() => document.querySelectorAll('#ring0 .fil').forEach(s => s.setAttribute('stroke-dasharray', s.dataset.l + ' ' + s.dataset.c)), RM() ? 0 : 280);
}

function chap() { return S.virt || DMAP[S.ch]; }
function runItem(k) { const it = S.run.items[k], c = DMAP[it.cid]; return { c, q: c.qs[it.qi], cid: it.cid, qi: it.qi }; }
function essayItem(k) { const it = S.erun.items[k], c = DMAP[it.cid]; return { c, eq: c.es[it.ei], cid: it.cid, ei: it.ei }; }

function poolList() {
  const c = chap(), r = rec(c.id).r;
  let ix = c.qs.map((q, i) => i).filter(i => inSet(c.qs[i]) && (!S.tops.length || S.tops.includes(c.qs[i].t)));
  if (S.pool === 'new') ix = ix.filter(i => !(i in r));
  if (S.pool === 'wrong') ix = ix.filter(i => r[i] === 0);
  return ix;
}

function essayPool() {
  const c = chap(), es = c.es || [];
  let ix = es.map((eq, i) => i).filter(i => inESet(es[i]) && (!S.etops.length || S.etops.includes(es[i].t)));
  if (S.epool === 'new') ix = ix.filter(i => getER(c.id, i) == null);
  if (S.epool === 'weak') ix = ix.filter(i => { const v = getER(c.id, i); return v === 0 || v === 1; });
  if (S.epool === 'done') ix = ix.filter(i => getER(c.id, i) === 2);
  return ix;
}

function setupView() {
  stopTimer(); S.erun = null;
  const c = chap(), r = rec(c.id).r, es = c.es || [];
  if (!es.length) S.tab = 'mcq';
  $('ctitle').textContent = c.title;
  chHero();
  const a = Object.keys(r).length;
  const mastE = es.filter((_, i) => getER(c.id, i) === 2).length;
  $('ccnt').textContent = S.tab === 'essay' ? `${mastE}/${es.length} mastered` : `${a}/${c.qs.length} answered`;

  const st = $('sectab');
  if (es.length) {
    st.classList.remove('hide');
    setHTML(st, `<button type="button" role="tab" data-tab="mcq" aria-selected="${S.tab === 'mcq'}">MCQs <em>${c.qs.length}</em></button><button type="button" role="tab" data-tab="essay" aria-selected="${S.tab === 'essay'}">Written Essays <em>${es.length}</em></button>`);
  } else { st.classList.add('hide'); st.textContent = ''; }
  $('mcqSetup').classList.toggle('hide', S.tab === 'essay');
  $('essaySetup').classList.toggle('hide', S.tab !== 'essay');

  if (S.tab === 'mcq') {
    if (!hasSet(S.set)) S.set = 'all';
    const setsDef = [
      ['all', 'All questions', c.qs.length],
      ['px', 'Previous exams', c.qs.filter(q => q.px).length],
      ['pr', 'Practice', c.qs.filter(q => !q.px).length],
      ['hp', 'High-yield · previous', c.qs.filter(q => q.hy && q.px).length],
      ['hq', 'High-yield · practice', c.qs.filter(q => q.hy && !q.px).length],
      ['fl', 'Flagged', c.qs.filter(q => isF(c.id, q._i)).length]
    ].filter(([k]) => hasSet(k));
    setHTML($('sets'), setsDef.map(([k, l, n]) => `<button type="button" class="chip" data-s="${k}" aria-pressed="${S.set === k}">${l}<em>${n}</em></button>`).join(''));
    const cnt = t => c.qs.filter(q => inSet(q) && (t < 0 || q.t === t)).length;
    const tp = t => { const ks = c.qs.map((q, k) => [q, k]).filter(([q]) => t < 0 || q.t === t); return ks.length ? ks.filter(([, k]) => k in r).length / ks.length : 0; };
    setHTML($('topics'), [-1, ...c.topics.map((_, i) => i)].map(i => `<button type="button" class="chip trow" data-t="${i}" aria-pressed="${i < 0 ? !S.tops.length : S.tops.includes(i)}"><span>${i < 0 ? 'All topics' : esc(c.topics[i])}</span><em>${cnt(i)}</em><i class="tbar"><b data-sw="${(tp(i) * 100).toFixed(2)}"></b></i></button>`).join(''));
    document.querySelectorAll('#modes .chip').forEach(b => b.setAttribute('aria-pressed', b.dataset.m === S.mode));
    document.querySelectorAll('#pool [data-p]').forEach(b => b.setAttribute('aria-pressed', b.dataset.p === S.pool));
    $('shuf').setAttribute('aria-pressed', S.shuf);
    const n = poolList().length;
    $('poolinfo').textContent = n ? `${n} question${n > 1 ? 's' : ''} selected` : 'No questions match these filters';
    $('start').disabled = !n;
  } else {
    const pxE = es.filter(x => x.px).length, mkE = es.length - pxE, hyE = es.filter(x => x.hy).length, flE = es.filter((_, i) => isEF(c.id, i)).length;
    const esetsDef = [
      ['all', 'All essays', es.length],
      ['px', 'Previous exams', pxE],
      ['mk', 'Mock', mkE],
      ['hy', 'High-yield (repeated)', hyE],
      ['fl', 'Flagged', flE]
    ].filter(([k, , n]) => k === 'all' || k === 'fl' || n > 0);
    if (!esetsDef.some(([k]) => k === S.eset)) S.eset = 'all';
    setHTML($('esets'), esetsDef.map(([k, l, n]) => `<button type="button" class="chip" data-es="${k}" aria-pressed="${S.eset === k}">${l}<em>${n}</em></button>`).join(''));
    const ecnt = t => es.filter(eq => inESet(eq) && (t < 0 || eq.t === t)).length;
    const etp = t => { const ks = es.map((eq, k) => [eq, k]).filter(([eq]) => t < 0 || eq.t === t); return ks.length ? ks.filter(([, k]) => getER(c.id, k) === 2).length / ks.length : 0; };
    const activeTops = c.topics.map((_, i) => i).filter(i => es.some(eq => eq.t === i));
    setHTML($('etopics'), [-1, ...activeTops].map(i => `<button type="button" class="chip trow" data-et="${i}" aria-pressed="${i < 0 ? !S.etops.length : S.etops.includes(i)}"><span>${i < 0 ? 'All topics' : esc(c.topics[i])}</span><em>${ecnt(i)}</em><i class="tbar"><b data-sw="${(etp(i) * 100).toFixed(2)}"></b></i></button>`).join(''));
    document.querySelectorAll('#estyles [data-es]').forEach(b => b.setAttribute('aria-pressed', b.dataset.es === S.estyle));
    document.querySelectorAll('#epool [data-ep]').forEach(b => b.setAttribute('aria-pressed', b.dataset.ep === S.epool));
    $('eshuf').setAttribute('aria-pressed', S.eshuf);
    const en = essayPool().length;
    $('epoolinfo').textContent = en ? `${en} essay${en > 1 ? 's' : ''} selected` : 'No essays match these filters';
    $('estart').disabled = !en;
  }
  $('setup').classList.remove('hide'); $('quiz').classList.add('hide'); $('res').classList.add('hide'); $('essay').classList.add('hide'); $('chap').classList.remove('inq');
  live();
}

function start() {
  let ix = poolList();
  if (S.shuf) ix = shuffleArr(ix);
  const cid = chap().id;
  S.erun = null;
  S.run = { items: ix.map(qi => ({ cid, qi })), cur: 0, pick: {}, strike: {}, mode: S.mode, done: false };
  store._last = cid;
  save();
  $('setup').classList.add('hide'); $('essay').classList.add('hide'); $('quiz').classList.remove('hide');
  FX.enter = true;
  qView();
}

function launchEssaySession(virt, items, style) {
  if (!items.length) { FX.toast('No matching essays'); return; }
  visit(virt ? '/essays' : '/' + chap().id + '/essays');
  closeHubDraw(); stopTimer();
  S.run = null;
  if (virt) { S.virt = virt; S.ch = virt.id; setCol(virt.col); $('ctitle').textContent = virt.title; }
  else { S.virt = null; store._last = chap().id; save(); }
  S.erun = { items, cur: 0, rev: {}, scratch: {}, style: style || 'card', openNote: false };
  $('home').classList.add('hide'); $('chap').classList.remove('hide');
  $('setup').classList.add('hide'); $('quiz').classList.add('hide'); $('res').classList.add('hide'); $('essay').classList.remove('hide');
  chHero();
  if (S.erun.style === 'sheet') essaySheetView();
  else essayView();
  scrollTo(0, 0);
}

function startEssays() {
  let ix = essayPool();
  if (S.eshuf) ix = shuffleArr(ix);
  const cid = chap().id;
  launchEssaySession(null, ix.map(ei => ({ cid, ei })), S.estyle);
}

function essayLive() {
  const E = S.erun, Lel = $('live');
  if (!E || $('essay').classList.contains('hide')) { Lel.classList.add('hide'); return; }
  Lel.classList.remove('hide');
  const n = E.items.length, C = 2 * Math.PI * 50;
  let r0 = 0, r1 = 0, r2 = 0;
  E.items.forEach(it => { const v = getER(it.cid, it.ei); if (v === 0) r0++; else if (v === 1) r1++; else if (v === 2) r2++; });
  const revd = r0 + r1 + r2;
  setHTML($('lring'), `<circle cx="60" cy="60" r="50" class="lt"/><circle id="lf" cx="60" cy="60" r="50" class="lf" stroke-dasharray="${(C * revd / n).toFixed(2)} ${C.toFixed(2)}" transform="rotate(-90 60 60)"/><text id="ln" x="60" y="62" text-anchor="middle" class="ln">${revd}/${n}</text><text x="60" y="80" text-anchor="middle" class="ls">rated</text>`);
  setHTML($('lst'), `<span><b class="okc">${r2}</b>mastered</span><span><b class="amber-val">${r1}</b>partial</span><span><b class="noc">${r0}</b>review</span><span><b>${n - revd}</b>unrated</span>`);
  setHTML($('dots'), n > 120 ? '' : E.items.map((it, k) => {
    const v = getER(it.cid, it.ei);
    const cl = v === 2 ? 'ok' : v === 1 ? 'part' : v === 0 ? 'no' : '';
    return `<button type="button" class="dot ${cl} ${E.style === 'card' && k === E.cur ? 'cur' : ''}" data-k="${k}" aria-label="Essay ${k + 1}">${k + 1}</button>`;
  }).join(''));
  $('ccnt').textContent = `${r2}/${n} mastered`;
}

function essayView() {
  const ch = chap(), E = S.erun, { c, eq, cid, ei } = essayItem(E.cur);
  E.style = 'card';
  $('chap').classList.add('inq');
  const shown = !!E.rev[E.cur], curR = getER(cid, ei), fl = isEF(cid, ei), nt = getEN(cid, ei), scr = E.scratch[E.cur] || '';
  const topicLbl = ch.isVirt ? `${c.title} · ${c.topics[eq.t]}` : c.topics[eq.t];
  setHTML($('essay'), `
    <div class="qhead"><span>Essay ${E.cur + 1} of ${E.items.length}</span><span>${curR != null ? `<span class="erpill r${curR} mr8">${ERLBL[curR]}</span>` : ''}<span>${esc(topicLbl)}</span></span></div>
    <div class="prog"><i data-sw="${((E.cur + 1) / E.items.length * 100).toFixed(2)}"></i></div>
    <div class="panel" id="ecard">
      <div class="qtools">
        <button type="button" class="flagb noteb" id="enoteb" aria-expanded="${!!(nt || E.openNote)}" data-has="${nt ? 1 : 0}" title="Add or view your personal essay note">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg><span>${nt ? 'Note ●' : 'Note'}</span>
        </button>
        <button type="button" class="flagb" id="eflag" aria-pressed="${fl}" title="Flag this essay to review later">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 21V4M5 4h11l-2 4 2 4H5"/></svg><span>${fl ? 'Flagged' : 'Flag'}</span>
        </button>
      </div>
      <div class="mb10">${ebadges(eq, !!ch.isVirt)}</div>
      ${fmtEssayStem(eq.q)}
      <details class="escratch"${scr ? ' open' : ''}>
        <summary>Write your key points before revealing (optional active recall)</summary>
        <textarea id="escr" placeholder="List your main causes, signs, investigations, or management steps from memory…"></textarea>
      </details>
      <div id="epnote" class="pnote ${nt || E.openNote ? '' : 'hide'}">
        <div class="pnote-hd">Your personal note / mnemonic <span id="ensav">Saved locally</span></div>
        <textarea id="entext" placeholder="Write a quick mnemonic or written-exam outline for this essay…"></textarea>
      </div>
      <div class="eact">
        <button type="button" class="btn pri" id="ereveal">${shown ? 'Hide Model Answer' : 'Reveal Model Answer'}</button>
        <button type="button" class="btn ghost fs14" id="etosheet">Rapid Revision Sheet</button>
        <span class="note m0">Tip: press Space to reveal${shown ? ' · 1–3 to rate' : ''}</span>
      </div>
      ${shown ? `<div class="eans">
        <div class="eans-hd"><span>Model Answer</span><span>${eq.px ? 'Previous Exam' + (eq.s ? ': ' + esc(eq.s) : '') : 'Mock Exam'}</span></div>
        ${fmtEssayAns(eq.ans)}
        <div class="erate-wrap">
          <div class="erate-lbl"><span>How well did you recall this essay?</span><span>Saved offline</span></div>
          <div class="erate" id="erate">
            <button type="button" data-er="0" aria-pressed="${curR === 0}">Need review <kbd>1</kbd></button>
            <button type="button" data-er="1" aria-pressed="${curR === 1}">Partial <kbd>2</kbd></button>
            <button type="button" data-er="2" aria-pressed="${curR === 2}">Mastered <kbd>3</kbd></button>
          </div>
        </div>
      </div>` : ''}
    </div>
    <div class="nav">
      <button type="button" class="btn" id="eprev" ${E.cur === 0 ? 'disabled' : ''}>← Previous</button>
      <button type="button" class="btn ghost" id="esetup">${ch.isVirt ? '← Home' : '← Essay Setup'}</button>
      <button type="button" class="btn pri" id="enext">${E.cur === E.items.length - 1 ? 'Finish & Summary' : 'Next →'}</button>
    </div>`);

  $('escr').value = scr;
  $('entext').value = nt;
  $('ereveal').addEventListener('click', () => { E.rev[E.cur] = !E.rev[E.cur]; essayView(); });
  $('etosheet').addEventListener('click', () => essaySheetView());
  $('escr').addEventListener('input', e => { E.scratch[E.cur] = e.target.value; });
  $('eflag').addEventListener('click', () => { toggleEF(cid, ei); essayView(); });
  $('enoteb').addEventListener('click', () => {
    E.openNote = !E.openNote;
    const box = $('epnote'), open = box.classList.contains('hide');
    box.classList.toggle('hide', !open);
    $('enoteb').setAttribute('aria-expanded', String(open));
    if (open) $('entext').focus();
  });
  $('entext').addEventListener('input', e => {
    setEN(cid, ei, e.target.value);
    const has = !!e.target.value.trim();
    $('enoteb').dataset.has = has ? '1' : '0';
    $('enoteb').querySelector('span').textContent = has ? 'Note ●' : 'Note';
    $('ensav').textContent = 'Saved';
  });
  if ($('erate')) $('erate').addEventListener('click', e => {
    const b = e.target.closest('[data-er]');
    if (!b) return;
    const v = +b.dataset.er;
    setER(cid, ei, curR === v ? null : v);
    chHero();
    essayView();
  });
  $('eprev').addEventListener('click', () => { if (E.cur > 0) { E.cur--; E.openNote = false; essayView(); $('ecard').scrollIntoView({ block: 'nearest' }); } });
  $('enext').addEventListener('click', () => {
    if (E.cur < E.items.length - 1) { E.cur++; E.openNote = false; essayView(); $('ecard').scrollIntoView({ block: 'nearest' }); }
    else { FX.toast('Reached end of essay deck'); essaySheetView(); }
  });
  $('esetup').addEventListener('click', () => { if (ch.isVirt) { S.virt = null; S.erun = null; location.hash = 'home'; } else { S.tab = 'essay'; setupView(); } });
  essayLive();
}

function essaySheetView() {
  const ch = chap(), E = S.erun;
  E.style = 'sheet';
  $('chap').classList.add('inq');
  const allOpen = E.items.every((_, k) => !!E.rev[k]);
  setHTML($('essay'), `
    <div class="esheet-bar">
      <div><b class="sheet-hd">Rapid Revision Sheet</b> <span class="note ml6">${E.items.length} essay${E.items.length === 1 ? '' : 's'} · click any card to reveal</span></div>
      <div class="row">
        <button type="button" class="btn btn-md" id="etogall">${allOpen ? 'Collapse all' : 'Expand all answers'}</button>
        <button type="button" class="btn pri btn-md" id="etocard">Active Recall Cards</button>
        <button type="button" class="btn ghost btn-md-g" id="esetup2">${ch.isVirt ? '← Home' : '← Setup'}</button>
      </div>
    </div>
    <div id="eslist">${E.items.map((it, k) => {
      const c = DMAP[it.cid], eq = c.es[it.ei], open = !!E.rev[k], r = getER(it.cid, it.ei), fl = isEF(it.cid, it.ei);
      return `<article class="ecard" id="escard-${k}">
        <div class="ecard-top">
          <div class="ecard-meta"><span class="erpill">#${k + 1}</span>${ebadges(eq, !!ch.isVirt)}<span class="erpill">${esc(c.topics[eq.t])}</span>${r != null ? `<span class="erpill r${r}">${ERLBL[r]}</span>` : ''}</div>
          <div class="ecard-acts">
            <button type="button" class="flagb flag-sm" data-ef="${k}" aria-pressed="${fl}" title="Flag essay"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 21V4M5 4h11l-2 4 2 4H5"/></svg><span>${fl ? 'Flagged' : 'Flag'}</span></button>
            <button type="button" class="btn btn-es-t" data-etog="${k}">${open ? 'Hide answer' : 'Show answer'}</button>
          </div>
        </div>
        ${fmtEssayStem(eq.q)}
        ${open ? `<div class="eans mt10">
          <div class="eans-hd"><span>Model Answer</span><span>${eq.px ? 'Previous Exam' + (eq.s ? ': ' + esc(eq.s) : '') : 'Mock Exam'}</span></div>
          ${fmtEssayAns(eq.ans)}
          <div class="erate-wrap">
            <div class="erate" data-esk="${k}">
              <button type="button" data-ser="0" aria-pressed="${r === 0}">Need review</button>
              <button type="button" data-ser="1" aria-pressed="${r === 1}">Partial</button>
              <button type="button" data-ser="2" aria-pressed="${r === 2}">Mastered</button>
            </div>
          </div>
        </div>` : ''}
      </article>`;
    }).join('')}</div>`);

  $('etogall').addEventListener('click', () => { const next = !allOpen; E.items.forEach((_, k) => { E.rev[k] = next; }); essaySheetView(); });
  $('etocard').addEventListener('click', () => essayView());
  $('esetup2').addEventListener('click', () => { if (ch.isVirt) { S.virt = null; S.erun = null; location.hash = 'home'; } else { S.tab = 'essay'; setupView(); } });
  $('eslist').addEventListener('click', e => {
    const tg = e.target.closest('[data-etog]');
    if (tg) { const k = +tg.dataset.etog; E.rev[k] = !E.rev[k]; essaySheetView(); return; }
    const flb = e.target.closest('[data-ef]');
    if (flb) { const it = E.items[+flb.dataset.ef]; toggleEF(it.cid, it.ei); essaySheetView(); return; }
    const rb = e.target.closest('[data-ser]');
    if (rb) { const k = +rb.closest('[data-esk]').dataset.esk, it = E.items[k], v = +rb.dataset.ser, cur = getER(it.cid, it.ei); setER(it.cid, it.ei, cur === v ? null : v); chHero(); essaySheetView(); }
  });
  essayLive();
}

function syncNote() {
  if (!S.run) return;
  const { cid, qi } = runItem(S.run.cur), txt = getNote(cid, qi);
  $('noteb').dataset.has = txt ? '1' : '0';
  $('noteb').querySelector('span').textContent = txt ? 'Note ●' : 'Note';
  $('ntext').value = txt;
  $('pnote').classList.toggle('hide', !txt);
  $('noteb').setAttribute('aria-expanded', String(!!txt));
}

function qView() {
  $('chap').classList.add('inq');
  const ch = chap(), R = S.run, { c, q } = runItem(R.cur), p = R.pick[R.cur], shown = p != null && (R.mode === 'p' || R.done);
  const stSet = R.strike[R.cur] || {};
  $('qpos').textContent = `Question ${R.cur + 1} of ${R.items.length}`;
  $('qtop').textContent = ch.isVirt ? `${c.title} · ${c.topics[q.t]}` : c.topics[q.t];
  setHTML($('qbadge'), badges(q, !!ch.isVirt));
  syncFlag();
  syncNote();
  $('qbar').style.width = ((R.cur + 1) / R.items.length * 100) + '%';
  $('qtext').textContent = q.q;
  setHTML($('qimg'), figs(q, 'q'));
  setHTML($('opts'), q.o.map((o, i) => {
    let cl = '';
    if (shown) { if (i === q.a) cl = 'ok'; else if (i === p) cl = 'no'; }
    else { if (i === p) cl = 'sel'; if (stSet[i]) cl += ' strike'; }
    if (shown && i === p) cl += ' pk';
    return `<div class="optw"><button type="button" class="opt ${cl}" data-i="${i}" ${shown ? 'disabled' : ''}><b>${shown && i === q.a ? TICK : shown && i === p ? CROSS : L[i]}</b><span>${esc(o)}</span></button>${shown ? '' : `<button type="button" class="xout" data-x="${i}" aria-pressed="${!!stSet[i]}" aria-label="Cross out option ${L[i]}" title="Cross out option ${L[i]}">×</button>`}</div>`;
  }).join(''));
  $('xhint').classList.toggle('hide', shown);
  $('opts').classList.toggle('anim', anim);
  $('exp').classList.toggle('anim', anim);
  const pk = $('opts').querySelector('.pk');
  if (pk && anim && xy) { const r = pk.getBoundingClientRect(); pk.style.setProperty('--x', (xy[0] - r.left) + 'px'); pk.style.setProperty('--y', (xy[1] - r.top) + 'px'); }
  const st = $('stk');
  if (R.mode === 'p') { st.className = 'streak'; st.textContent = 'Streak ' + (R.streak || 0); if (anim && p === q.a) { void st.offsetWidth; st.classList.add('bump'); } }
  else { st.className = ''; st.textContent = ''; }
  if (anim && shown && p === q.a && pk && xy && !RM()) {
    const s = document.createElement('span');
    s.className = 'plus1';
    s.textContent = '+1';
    const cr = $('qcard').getBoundingClientRect();
    s.style.left = (xy[0] - cr.left) + 'px';
    s.style.top = (xy[1] - cr.top) + 'px';
    $('qcard').append(s);
    setTimeout(() => s.remove(), 950);
  }
  setHTML($('exp'), shown ? `<div class="exp"><div class="verdict ${p === q.a ? 'ok' : 'no'}">${p === q.a ? 'Correct' : 'Wrong. Answer: ' + L[q.a]}</div><p>${esc(q.e)}</p>${why(q, p)}${dgm(q)}${figs(q, 'e')}<div class="src">${q.px ? 'Previous exam' + (q.s ? ': ' + esc(q.s) : '') : 'Practice MCQ'}</div></div>` : '');
  FX.q(anim, shown, p === q.a, R);
  live();
  anim = false; xy = null;
  $('prev').disabled = R.cur === 0;
  const last = R.cur === R.items.length - 1;
  $('next').textContent = last ? (R.mode === 'e' && !R.done ? 'Finish exam' : 'See results') : 'Next →';
  $('quit').classList.toggle('hide', last);
  setHTML($('dots'), R.items.length > 120 ? '' : R.items.map((it, k) => {
    const pk2 = R.pick[k], q2 = DMAP[it.cid].qs[it.qi];
    let cl = '';
    if (pk2 != null) cl = (R.mode === 'p' || R.done) ? (pk2 === q2.a ? 'ok' : 'no') : 'a';
    return `<button type="button" class="dot ${cl} ${k === R.cur ? 'cur' : ''}" data-k="${k}" aria-label="Question ${k + 1}">${k + 1}</button>`;
  }).join(''));
}

function chHero() {
  const c = chap();
  setHTML($('cico'), ico(c.id));
  $('chname').textContent = c.title;
  if (c.isVirt) {
    if (c.kind === 'essay' && S.erun) {
      const n = S.erun.items.length, chs = new Set(S.erun.items.map(it => it.cid)).size;
      const mast = S.erun.items.filter(it => getER(it.cid, it.ei) === 2).length;
      setHTML($('cst'), `<span><b>${n}</b>essay${n === 1 ? '' : 's'}</span><span><b>${chs}</b>chapter${chs === 1 ? '' : 's'}</span><span><b>${mast}</b>mastered</span>`);
      $('ccnt').textContent = `${mast}/${n} mastered`;
      return;
    }
    const n = S.run ? S.run.items.length : 0;
    const chs = S.run ? new Set(S.run.items.map(it => it.cid)).size : 0;
    setHTML($('cst'), `<span><b>${n}</b>question${n === 1 ? '' : 's'}</span><span><b>${chs}</b>chapter${chs === 1 ? '' : 's'}</span>${c.kind === 'mock' && store._mockBest != null ? `<span><b>${store._mockBest}%</b>best mock</span>` : ''}`);
    $('ccnt').textContent = `${Object.keys(S.run?.pick || {}).length}/${n} answered`;
    return;
  }
  const r = rec(c.id), v = Object.values(r.r), a = v.length, g = v.filter(x => x === 1).length, esN = c.es.length;
  const mastE = c.es.filter((_, i) => getER(c.id, i) === 2).length;
  setHTML($('cst'), `<span><b>${c.qs.length}</b>MCQs</span>${esN ? `<span><b>${esN}</b>essays</span>` : ''}<span><b>${a}</b>answered</span><span><b>${a ? Math.round(g / a * 100) + '%' : '–'}</b>accuracy</span>${esN ? `<span><b>${mastE}/${esN}</b>essays done</span>` : `<span><b>${r.best != null ? r.best + '%' : '–'}</b>best exam</span>`}`);
}

function live() {
  if (S.erun && !$('essay').classList.contains('hide')) { essayLive(); return; }
  const R = S.run, Lel = $('live');
  if (!R || $('quiz').classList.contains('hide')) { Lel.classList.add('hide'); return; }
  Lel.classList.remove('hide');
  const n = R.items.length, ks = Object.keys(R.pick).map(Number), a = ks.length, sh = R.mode === 'p' || R.done, g = ks.filter(k => R.pick[k] === runItem(k).q.a).length, C = 2 * Math.PI * 50;
  setHTML($('lring'), '<circle cx="60" cy="60" r="50" class="lt"/><circle id="lf" cx="60" cy="60" r="50" class="lf" stroke-dasharray="0 400" transform="rotate(-90 60 60)"/><text id="ln" x="60" y="62" text-anchor="middle" class="ln"></text><text x="60" y="80" text-anchor="middle" class="ls">answered</text>');
  requestAnimationFrame(() => $('lf').setAttribute('stroke-dasharray', (C * a / n) + ' ' + C));
  $('ln').textContent = a + '/' + n;
  setHTML($('lst'), sh ? `<span><b class="okc">${g}</b>correct</span><span><b class="noc">${a - g}</b>wrong</span><span><b>${a ? Math.round(g / a * 100) + '%' : '–'}</b>accuracy</span><span><b>${R.mode === 'p' ? (R.streak || 0) : '–'}</b>streak</span>` : `<span><b>${n - a}</b>left</span><span><b>Exam</b>answers hidden</span>`);
  if (G && anim) G.from('#lst b', { y: -8, opacity: 0, stagger: .04, duration: .35 });
}

function cnt() { chHero(); const c = chap(); if (!c.isVirt) $('ccnt').textContent = `${Object.keys(rec(c.id).r).length}/${c.qs.length} answered`; }
function go(k, back) {
  const R = S.run, q = $('qcard');
  const f = () => { R.cur = k; FX.enter = true; qView(); q.classList.remove('leave', 'in', 'back'); void q.offsetWidth; q.classList.add('in'); if (back) q.classList.add('back'); };
  if (RM()) f();
  else { q.classList.remove('in'); q.classList.add('leave'); setTimeout(f, 190); }
}

function pick(i) {
  const R = S.run, { cid, qi, q } = runItem(R.cur);
  if (R.mode === 'p' && R.pick[R.cur] != null) return;
  if (R.done) return;
  R.pick[R.cur] = i;
  if (R.mode === 'p') {
    const ok = i === q.a;
    rec(cid).r[qi] = ok ? 1 : 0;
    R.streak = ok ? (R.streak || 0) + 1 : 0;
    if (R.streak > (store._bs || 0)) store._bs = R.streak;
    save(); cnt(); achCheck();
  }
  anim = true;
  qView();
}

function renderRevCards(R, indices, showCh) {
  return indices.map(k => {
    const { q, cid, qi } = runItem(k), p = R.pick[k], ok = p === q.a, nt = getNote(cid, qi);
    return `<div class="panel"><p class="qtext">${esc(q.q)}</p>${figs(q, 'q')}${p != null ? `<p class="ans ${ok ? 'ok' : 'no'}">Your answer: ${L[p]}. ${esc(q.o[p])}</p>` : '<p class="ans no">Not answered</p>'}${ok ? '' : `<p class="ans ok">Correct: ${L[q.a]}. ${esc(q.o[q.a])}</p>`}<div class="exp">${badges(q, showCh)}<p class="mt6">${esc(q.e)}</p>${nt ? `<p class="rev-note"><b>Your note:</b> ${esc(nt)}</p>` : ''}${why(q, p)}${dgm(q)}${figs(q, 'e')}<div class="src">${q.px ? 'Previous exam' + (q.s ? ': ' + esc(q.s) : '') : 'Practice MCQ'}</div></div></div>`;
  }).join('');
}

function finish() {
  stopTimer();
  const ch = chap(), R = S.run;
  if (R.mode === 'e' && !R.done) {
    const un = R.items.length - Object.keys(R.pick).length;
    if (un && !S.confirmed) {
      ask(`${un} question${un > 1 ? 's are' : ' is'} unanswered and will count as wrong. Finish anyway?`, () => { S.confirmed = 1; finish(); S.confirmed = 0; });
      return;
    }
    R.done = true;
    R.items.forEach((it, k) => { if (R.pick[k] != null) rec(it.cid).r[it.qi] = R.pick[k] === DMAP[it.cid].qs[it.qi].a ? 1 : 0; });
  }
  const n = R.items.length, allK = R.items.map((_, k) => k);
  const g = allK.filter(k => R.pick[k] === runItem(k).q.a).length, pc = n ? Math.round(g / n * 100) : 0;
  if (R.mode === 'e' && !R.scored) {
    if (ch.isVirt) { if (ch.kind === 'mock') store._mockBest = Math.max(store._mockBest ?? 0, pc); }
    else { const r = rec(ch.id); r.last = pc; r.best = Math.max(r.best ?? 0, pc); }
    R.scored = 1;
    if (pc === 100 && n >= 10) store._perf = 1;
  }
  save(); cnt();
  let byT = [];
  if (ch.isVirt) {
    byT = D.map(c => { const ks = allK.filter(k => R.items[k].cid === c.id); return { t: c.title, n: ks.length, g: ks.filter(k => R.pick[k] === runItem(k).q.a).length }; }).filter(x => x.n).sort((a, b) => (a.g / a.n) - (b.g / b.n));
  } else {
    byT = ch.topics.map((t, ti) => { const ks = allK.filter(k => runItem(k).q.t === ti); return { t, n: ks.length, g: ks.filter(k => R.pick[k] === runItem(k).q.a).length }; }).filter(x => x.n);
  }
  const wrongK = allK.filter(k => R.pick[k] !== runItem(k).q.a);
  S.rf = wrongK.length ? 'wrong' : 'all';
  $('quiz').classList.add('hide'); $('chap').classList.remove('inq'); chHero(); live();
  const res = $('res');
  res.classList.remove('hide');
  setHTML(res, `<div class="panel"><p class="lbl">${R.mode === 'e' ? (ch.kind === 'mock' ? 'Final Mock Exam result' : 'Exam result') : 'Practice result'}</p><svg class="ring" viewBox="0 0 170 170"><circle cx="85" cy="85" r="70" stroke="var(--soft)"/><circle id="arc" class="ring-arc" cx="85" cy="85" r="70" stroke="var(--c)" stroke-linecap="round" stroke-dasharray="439.8" stroke-dashoffset="439.8" transform="rotate(-90 85 85)"/><text x="85" y="98" text-anchor="middle" font-size="40" font-weight="700" fill="var(--ct)" font-family="Outfit,sans-serif" id="num">0%</text></svg><p class="res-sub">${g} of ${n} correct</p><div class="msg">${pc >= 80 ? 'Excellent work!' : pc >= 50 ? 'Good progress — review the misses' : 'Keep going: review, then retry'}</div>
  <div class="tb">${byT.map(x => `<div><span>${esc(x.t)}</span><span class="tr">${x.g}/${x.n}</span><div class="bar"><i class="g" data-w="${(x.g / x.n * 100).toFixed(2)}"></i><i class="r" data-w="${((x.n - x.g) / x.n * 100).toFixed(2)}"></i></div></div>`).join('')}</div>
  <div class="row">${wrongK.length ? '<button type="button" class="btn pri" id="redo">Retry wrong ones</button>' : ''}${ch.isVirt ? '' : '<button type="button" class="btn" id="again">New quiz</button>'}<button type="button" class="btn ghost" id="tohome">All chapters</button></div></div>
  <div class="rhead"><h3 id="rtitle">${wrongK.length ? `Review: ${wrongK.length} to revisit` : `Full answer review (${allK.length})`}</h3><div class="rtabs">${wrongK.length ? `<button type="button" class="chip" data-rf="wrong" aria-pressed="true">Wrong (${wrongK.length})</button>` : ''}<button type="button" class="chip" data-rf="all" aria-pressed="${!wrongK.length}">All answers (${allK.length})</button></div></div>
  <div class="rev" id="revlist">${renderRevCards(R, wrongK.length ? wrongK : allK, !!ch.isVirt)}</div>`);

  res.querySelectorAll('[data-rf]').forEach(b => b.addEventListener('click', () => {
    S.rf = b.dataset.rf;
    res.querySelectorAll('[data-rf]').forEach(x => x.setAttribute('aria-pressed', x.dataset.rf === S.rf));
    $('rtitle').textContent = S.rf === 'wrong' ? `Review: ${wrongK.length} to revisit` : `Full answer review (${allK.length})`;
    setHTML($('revlist'), renderRevCards(R, S.rf === 'wrong' ? wrongK : allK, !!ch.isVirt));
    FX.revScroll();
  }));
  if (wrongK.length) $('redo').addEventListener('click', () => {
    S.run = { items: wrongK.map(k => R.items[k]), cur: 0, pick: {}, strike: {}, mode: S.mode, done: false };
    res.classList.add('hide'); $('quiz').classList.remove('hide'); FX.enter = true; qView();
  });
  if ($('again')) $('again').addEventListener('click', () => { S.run = null; setupView(); });
  $('tohome').addEventListener('click', () => { S.virt = null; S.run = null; location.hash = 'home'; });
  scrollTo(0, 0);
  const rm = RM(), num = $('num'), t0 = performance.now();
  const tick = t => { const k = rm ? 1 : Math.min(1, (t - t0) / 1100); num.textContent = Math.round(pc * k) + '%'; if (k < 1) requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
  requestAnimationFrame(() => requestAnimationFrame(() => { $('arc').style.strokeDashoffset = String(439.8 * (1 - pc / 100)); }));
  res.querySelectorAll('.tb>div').forEach((d, k) => setTimeout(() => d.querySelectorAll('.bar i').forEach(i => { i.style.width = i.dataset.w + '%'; }), rm ? 0 : 400 + k * 150));
  if (pc >= 80 && !rm && !R.party) { R.party = 1; confetti(); }
  FX.res(pc);
  achCheck();
}

function confetti() {
  const cv = $('confetti'), x = cv.getContext('2d');
  cv.width = innerWidth; cv.height = innerHeight;
  const cols = Object.values(COL).concat(['#f59e0b', '#5fd68f', '#2dd4bf']);
  const ps = Array.from({ length: 160 }, (_, i) => ({ x: i % 2 ? innerWidth - 10 : 10, y: innerHeight - 10, vx: (i % 2 ? -1 : 1) * (4 + Math.random() * 10), vy: -Math.random() * 16 - 10, r: Math.random() * 6 + 4, c: cols[Math.random() * cols.length | 0], a: Math.random() * 6 }));
  let f = 0;
  const step = () => {
    x.clearRect(0, 0, cv.width, cv.height);
    ps.forEach(p => { p.vy += .35; p.x += p.vx; p.y += p.vy; p.a += .2; x.save(); x.translate(p.x, p.y); x.rotate(p.a); x.fillStyle = p.c; x.fillRect(-p.r / 2, -p.r / 4, p.r, p.r / 2); x.restore(); });
    if (++f < 160) requestAnimationFrame(step); else x.clearRect(0, 0, cv.width, cv.height);
  };
  step();
}

// Persistent modal confirmation dialog (single listener, never leaks)
let modalConfirmCb = null;
function ask(t, fn) {
  $('mtext').textContent = t;
  modalConfirmCb = fn;
  $('modal').classList.remove('hide');
  $('myes').focus();
}
$('myes').addEventListener('click', () => {
  $('modal').classList.add('hide');
  const fn = modalConfirmCb;
  modalConfirmCb = null;
  if (typeof fn === 'function') fn();
});
$('mno').addEventListener('click', () => { modalConfirmCb = null; $('modal').classList.add('hide'); });

function route() {
  const h = location.hash.slice(1);
  const c = (h && !FORBIDDEN_KEYS.has(h) && DMAP[h]) ? DMAP[h] : null;
  visit(c ? '/' + c.id : '/');
  if (c) {
    S.virt = null;
    if (S.ch !== c.id) { S.ch = c.id; S.tab = 'mcq'; S.tops = []; S.set = 'all'; S.pool = 'all'; S.etops = []; S.eset = 'all'; S.epool = 'all'; S.run = null; S.erun = null; }
    setCol(COL[c.id]);
    $('home').classList.add('hide'); $('chap').classList.remove('hide');
    if (S.erun) { $('setup').classList.add('hide'); $('quiz').classList.add('hide'); $('res').classList.add('hide'); $('essay').classList.remove('hide'); if (S.erun.style === 'sheet') essaySheetView(); else essayView(); }
    else if (S.run) { $('setup').classList.add('hide'); $('essay').classList.add('hide'); if (S.run.fin) finish(); else { $('quiz').classList.remove('hide'); qView(); } }
    else { setupView(); FX.chap(); }
  } else {
    S.ch = null; S.virt = null; S.run = null; S.erun = null;
    stopTimer();
    setCol('#0a5c6b');
    $('chap').classList.add('hide'); $('home').classList.remove('hide');
    homeView();
  }
  scrollTo(0, 0);
}

// ===== EVENT LISTENERS (100% addEventListener, zero inline handlers) =====
$('gsearch').addEventListener('input', e => renderSearch(e.target.value));
$('sclr').addEventListener('click', () => { $('gsearch').value = ''; $('sclr').classList.add('hide'); closeHubDraw(); $('gsearch').focus(); });
$('openMock').addEventListener('click', () => {
  if (S.hubPanel === 'mock') closeHubDraw();
  else { S.hubPanel = 'mock'; $('openMock').setAttribute('aria-expanded', 'true'); $('openWeak').setAttribute('aria-expanded', 'false'); $('openEssays').setAttribute('aria-expanded', 'false'); renderMockPanel(); }
});
$('openEssays').addEventListener('click', () => {
  if (S.hubPanel === 'essays') closeHubDraw();
  else { S.hubPanel = 'essays'; $('openEssays').setAttribute('aria-expanded', 'true'); $('openMock').setAttribute('aria-expanded', 'false'); $('openWeak').setAttribute('aria-expanded', 'false'); renderEssayHubPanel(); }
});
$('openWeak').addEventListener('click', () => {
  if (S.hubPanel === 'weak') closeHubDraw();
  else { S.hubPanel = 'weak'; $('openWeak').setAttribute('aria-expanded', 'true'); $('openMock').setAttribute('aria-expanded', 'false'); $('openEssays').setAttribute('aria-expanded', 'false'); renderWeakPanel(); }
});
$('drillWrong').addEventListener('click', () => launchVirtual({ id: '_wrong', title: 'Global Wrong Bank', col: '#b91c1c', isVirt: true, kind: 'wrong', timerSec: 0 }, shuffleArr(globalWrong()), 'p'));
$('drillFlag').addEventListener('click', () => launchVirtual({ id: '_flag', title: 'Global Flagged Bank', col: '#b45309', isVirt: true, kind: 'flag', timerSec: 0 }, globalFlagged(), 'p'));
$('openDgs').addEventListener('click', openDiagramsGallery);
$('gclose').addEventListener('click', () => $('gmodal').classList.add('hide'));
$('gmodal').addEventListener('click', e => { if (e.target === $('gmodal')) $('gmodal').classList.add('hide'); });

// Export / Hardened Import Progress JSON Backup
$('expBtn').addEventListener('click', () => {
  const payload = JSON.stringify({ app: 'surgery-2-qbank', v: 1, exportedAt: new Date().toISOString(), data: sanitizeStoreObj(store, false) }, null, 2);
  const blob = new Blob([payload], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `surgery2-qbank-backup-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1500);
  FX.toast('Progress backup downloaded');
});
$('impBtn').addEventListener('click', () => $('impFile').click());
$('impFile').addEventListener('change', e => {
  const f = e.target.files && e.target.files[0];
  e.target.value = '';
  if (!f) return;
  if (f.size > MAX_BACKUP_BYTES) {
    FX.toast('Import rejected: file exceeds 2 MB limit');
    return;
  }
  const rd = new FileReader();
  rd.addEventListener('load', () => {
    let validated;
    try {
      validated = validateBackupPayload(String(rd.result || ''));
    } catch (err) {
      FX.toast('Import rejected: ' + (err && err.message ? err.message : 'invalid backup file'));
      return;
    }
    ask('Restore progress from this validated backup file? This will merge with and update your saved answers, essay ratings, flags, and notes.', () => {
      for (const k of Object.getOwnPropertyNames(validated)) {
        const v = validated[k];
        if (k.startsWith('_')) {
          if (k === '_ach' && isPlainObj(v)) store._ach = Object.assign({}, isPlainObj(store._ach) ? store._ach : {}, v);
          else if (typeof v === 'number') store[k] = Math.max(typeof store[k] === 'number' ? store[k] : 0, v);
          else store[k] = v;
        } else if (DMAP[k] && isPlainObj(v)) {
          const cur = rec(k);
          cur.r = Object.assign({}, cur.r, v.r || {});
          if (v.f) cur.f = Object.assign({}, isPlainObj(cur.f) ? cur.f : {}, v.f);
          if (v.n) cur.n = Object.assign({}, isPlainObj(cur.n) ? cur.n : {}, v.n);
          if (v.er) cur.er = Object.assign({}, isPlainObj(cur.er) ? cur.er : {}, v.er);
          if (v.ef) cur.ef = Object.assign({}, isPlainObj(cur.ef) ? cur.ef : {}, v.ef);
          if (v.en) cur.en = Object.assign({}, isPlainObj(cur.en) ? cur.en : {}, v.en);
          if (v.best != null) cur.best = Math.max(cur.best ?? 0, v.best);
          if (v.last != null) cur.last = v.last;
        }
      }
      save();
      homeView();
      FX.toast('Backup restored!');
    });
  });
  rd.addEventListener('error', () => FX.toast('Could not read backup file'));
  rd.readAsText(f);
});

// Chapter, MCQ & Written Essay interactions
$('chs').addEventListener('click', e => { const b = e.target.closest('[data-c]'); if (b && DMAP[b.dataset.c]) FX.wipe(b, () => { location.hash = b.dataset.c; }); });
$('back').addEventListener('click', () => {
  if (S.run && !S.run.fin && Object.keys(S.run.pick).length && !(S.run.mode === 'e' && S.run.done)) {
    ask('Leave this quiz? Practice answers are already saved; an unfinished exam is not.', () => { S.run = null; S.erun = null; S.virt = null; stopTimer(); location.hash = 'home'; });
  } else {
    S.run = null; S.erun = null; S.virt = null; stopTimer();
    if (location.hash === '#home' || !location.hash) route(); else location.hash = 'home';
  }
});
$('sectab').addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b && b.dataset.tab !== S.tab) { S.tab = b.dataset.tab; setupView(); } });
$('topics').addEventListener('click', e => { const b = e.target.closest('[data-t]'); if (b) { const i = +b.dataset.t; if (i < 0) S.tops = []; else S.tops = S.tops.includes(i) ? S.tops.filter(x => x !== i) : [...S.tops, i].sort((a, b) => a - b); if (S.tops.length === chap().topics.length) S.tops = []; setupView(); } });
$('sets').addEventListener('click', e => { const b = e.target.closest('[data-s]'); if (b) { S.set = b.dataset.s; setupView(); } });
$('modes').addEventListener('click', e => { const b = e.target.closest('[data-m]'); if (b) { S.mode = b.dataset.m; setupView(); } });
$('pool').addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; if (b.id === 'shuf') S.shuf = !S.shuf; else if (b.dataset.p) S.pool = b.dataset.p; setupView(); });
$('start').addEventListener('click', start);
$('esets').addEventListener('click', e => { const b = e.target.closest('[data-es]'); if (b) { S.eset = b.dataset.es; setupView(); } });
$('etopics').addEventListener('click', e => { const b = e.target.closest('[data-et]'); if (b) { const i = +b.dataset.et; if (i < 0) S.etops = []; else S.etops = S.etops.includes(i) ? S.etops.filter(x => x !== i) : [...S.etops, i].sort((a, b) => a - b); setupView(); } });
$('estyles').addEventListener('click', e => { const b = e.target.closest('[data-es]'); if (b) { S.estyle = b.dataset.es; setupView(); } });
$('epool').addEventListener('click', e => { const b = e.target.closest('button'); if (!b) return; if (b.id === 'eshuf') S.eshuf = !S.eshuf; else if (b.dataset.ep) S.epool = b.dataset.ep; setupView(); });
$('estart').addEventListener('click', startEssays);

// Option strike-through
function toggleStrike(i) {
  const R = S.run;
  if (!R || R.done) return;
  const p = R.pick[R.cur];
  if (R.mode === 'p' && p != null) return;
  R.strike[R.cur] = R.strike[R.cur] || {};
  if (R.strike[R.cur][i]) delete R.strike[R.cur][i]; else R.strike[R.cur][i] = 1;
  const btn = $('opts').querySelector(`[data-i="${i}"]`), xb = $('opts').querySelector(`[data-x="${i}"]`);
  if (btn) btn.classList.toggle('strike', !!R.strike[R.cur][i]);
  if (xb) xb.setAttribute('aria-pressed', String(!!R.strike[R.cur][i]));
}
$('opts').addEventListener('click', e => {
  const xb = e.target.closest('[data-x]');
  if (xb) { toggleStrike(+xb.dataset.x); return; }
  const b = e.target.closest('[data-i]');
  if (b) { if (e.clientX || e.clientY) xy = [e.clientX, e.clientY]; pick(+b.dataset.i); }
});
$('opts').addEventListener('contextmenu', e => {
  const b = e.target.closest('[data-i]');
  if (!b || b.disabled) return;
  e.preventDefault();
  toggleStrike(+b.dataset.i);
});

// Personal Note toggle & auto-save
$('noteb').addEventListener('click', () => {
  const box = $('pnote'), open = box.classList.contains('hide');
  box.classList.toggle('hide', !open);
  $('noteb').setAttribute('aria-expanded', String(open));
  if (open) $('ntext').focus();
});
$('ntext').addEventListener('input', e => {
  if (!S.run) return;
  const { cid, qi } = runItem(S.run.cur);
  setNote(cid, qi, e.target.value);
  const has = !!e.target.value.trim();
  $('noteb').dataset.has = has ? '1' : '0';
  $('noteb').querySelector('span').textContent = has ? 'Note ●' : 'Note';
  $('nsav').textContent = 'Saved';
});

// Swipe navigation
{
  let sx = 0, sy = 0, st = 0;
  const q = $('qcard');
  q.addEventListener('touchstart', e => { const t = e.touches[0]; sx = t.clientX; sy = t.clientY; st = Date.now(); }, { passive: true });
  q.addEventListener('touchend', e => {
    const t = e.changedTouches[0], dx = t.clientX - sx, dy = t.clientY - sy;
    if (Date.now() - st > 700 || Math.abs(dx) < 60 || Math.abs(dy) > Math.abs(dx) * .6) return;
    if (dx < 0) $('next').click(); else if (!$('prev').disabled) $('prev').click();
  }, { passive: true });
}

// Spotlight & 3D tilt
$('home').addEventListener('pointermove', e => { const t = e.target.closest('.tile'); if (!t) return; const r = t.getBoundingClientRect(); t.style.setProperty('--mx', (e.clientX - r.left) + 'px'); t.style.setProperty('--my', (e.clientY - r.top) + 'px'); });
$('home').addEventListener('pointerout', e => { const t = e.target.closest('.tile'); if (t && !t.contains(e.relatedTarget)) { t.style.setProperty('--mx', '-400px'); t.style.setProperty('--my', '-400px'); } });
$('chs').addEventListener('pointermove', e => { if (e.pointerType !== 'mouse') return; const c = e.target.closest('.ch'); if (!c) return; const r = c.getBoundingClientRect(); c.style.setProperty('--ry', ((e.clientX - r.left) / r.width - .5) * 11 + 'deg'); c.style.setProperty('--rx', (.5 - (e.clientY - r.top) / r.height) * 11 + 'deg'); });
$('chs').addEventListener('pointerout', e => { const c = e.target.closest('.ch'); if (c && !c.contains(e.relatedTarget)) { c.style.setProperty('--rx', '0deg'); c.style.setProperty('--ry', '0deg'); } });

// Theme switch
{
  const de = document.documentElement, mq = matchMedia('(prefers-color-scheme:dark)'), dark = () => de.dataset.theme ? de.dataset.theme === 'dark' : mq.matches;
  const paint = () => {
    const to = dark() ? 'light' : 'dark', n = to === 'light' ? 'Light mode' : 'Dark mode';
    document.querySelectorAll('.thb').forEach(b => { b.dataset.to = to; b.lastElementChild.textContent = n; b.setAttribute('aria-label', 'Switch to ' + n.toLowerCase()); b.title = 'Switch to ' + n.toLowerCase(); });
  };
  document.querySelectorAll('.thb').forEach(b => b.addEventListener('click', () => {
    const t = dark() ? 'light' : 'dark';
    de.dataset.theme = t;
    try { localStorage.setItem('surgTheme', t); } catch (_) {}
    paint();
  }));
  mq.addEventListener('change', paint);
  paint();
}

// Animations switch
$('motion').checked = MOT;
$('motion').addEventListener('change', e => {
  MOT = e.target.checked;
  try { localStorage.setItem('surgMotion', MOT ? '1' : '0'); } catch (_) {}
  document.documentElement.classList.toggle('still', !MOT);
  G = (window.gsap && !RM()) ? window.gsap : null;
  document.documentElement.classList.toggle('gs', !!G);
});

// Reset chapter MCQ progress — preserves flags, notes, AND essay progress
$('reset').addEventListener('click', () => ask(`Clear all saved MCQ answers and exam scores for ${chap().title}? (Flags, personal notes, and essay progress will be kept.)`, () => {
  const cur = rec(S.ch);
  cur.r = {}; cur.best = null; cur.last = null;
  save(); setupView();
}));

// Reset chapter essay self-ratings — preserves essay flags, notes, AND MCQ progress
$('ereset').addEventListener('click', () => ask(`Clear all saved essay self-ratings for ${chap().title}? (Essay flags, notes, and MCQ progress will be kept.)`, () => {
  const cur = rec(S.ch);
  delete cur.er;
  save(); setupView();
}));

$('dots').addEventListener('click', e => {
  const b = e.target.closest('[data-k]');
  if (!b) return;
  const k = +b.dataset.k;
  if (S.erun && !$('essay').classList.contains('hide')) {
    if (S.erun.style === 'sheet') { const el = $('escard-' + k); if (el) el.scrollIntoView({ behavior: RM() ? 'auto' : 'smooth', block: 'start' }); }
    else if (k !== S.erun.cur) { S.erun.cur = k; S.erun.openNote = false; essayView(); }
    return;
  }
  if (S.run && k !== S.run.cur) go(k, k < S.run.cur);
});
$('prev').addEventListener('click', () => { if (S.run && S.run.cur > 0) go(S.run.cur - 1, true); });
$('next').addEventListener('click', () => {
  const R = S.run;
  if (!R) return;
  if (R.cur < R.items.length - 1) { go(R.cur + 1); $('qcard').scrollIntoView({ block: 'nearest' }); }
  else { R.fin = 1; finish(); }
});
$('quit').addEventListener('click', () => {
  const R = S.run;
  if (!R) return;
  if (R.mode === 'e' && !R.done) { R.fin = 1; finish(); }
  else if (Object.keys(R.pick).length) {
    R.items = R.items.filter((_, k) => R.pick[k] != null);
    const p = {}; let j = 0;
    Object.keys(R.pick).map(Number).sort((a, b) => a - b).forEach(k => { p[j++] = R.pick[k]; });
    R.pick = p; R.cur = R.items.length - 1; R.fin = 1; finish();
  } else {
    S.run = null; stopTimer();
    if (chap().isVirt) { S.virt = null; if (location.hash === '#home' || !location.hash) route(); else location.hash = 'home'; }
    else setupView();
  }
});

function syncFlag() {
  if (!S.run) return;
  const { cid, qi } = runItem(S.run.cur), on = isF(cid, qi);
  $('flag').setAttribute('aria-pressed', on);
  $('flag').querySelector('span').textContent = on ? 'Flagged' : 'Flag';
}
$('flag').addEventListener('click', () => {
  if (!S.run) return;
  const { cid, qi } = runItem(S.run.cur), r = rec(cid);
  if (!isPlainObj(r.f)) r.f = {};
  if (r.f[qi]) delete r.f[qi]; else r.f[qi] = 1;
  save(); syncFlag();
  if (G && r.f[qi]) G.fromTo('#flag svg', { rotate: -25, scale: .6 }, { rotate: 0, scale: 1, duration: .65, ease: 'elastic.out(1,.4)' });
});

// Keyboard shortcuts
addEventListener('keydown', e => {
  const tag = e.target && e.target.tagName;
  if (e.key === 'Escape') {
    const z = document.querySelector('.zoom'); if (z) { z.remove(); return; }
    if (!$('gmodal').classList.contains('hide')) { $('gmodal').classList.add('hide'); return; }
    if (!$('modal').classList.contains('hide')) { modalConfirmCb = null; $('modal').classList.add('hide'); return; }
  }
  if (tag === 'INPUT' || tag === 'TEXTAREA') return;
  if ((e.key === '/' || ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k')) && !$('home').classList.contains('hide')) { e.preventDefault(); $('gsearch').focus(); return; }
  if (!$('modal').classList.contains('hide') || e.metaKey || e.ctrlKey || e.altKey) return;
  if (S.erun && S.erun.style === 'card' && !$('essay').classList.contains('hide')) {
    if (e.key === ' ' || (e.key === 'Enter' && tag !== 'BUTTON')) { e.preventDefault(); if ($('ereveal')) $('ereveal').click(); return; }
    if (S.erun.rev[S.erun.cur] && /^[123]$/.test(e.key)) { const b = document.querySelector(`#erate [data-er="${+e.key - 1}"]`); if (b) { b.click(); e.preventDefault(); } return; }
    if (e.key === 'ArrowRight') { if ($('enext')) $('enext').click(); e.preventDefault(); return; }
    if (e.key === 'ArrowLeft') { if ($('eprev') && !$('eprev').disabled) $('eprev').click(); e.preventDefault(); return; }
    return;
  }
  if (!S.run || $('quiz').classList.contains('hide')) return;
  const k = e.key.toUpperCase();
  let i = -1;
  if (/^[1-8]$/.test(k)) i = +k - 1;
  else if (/^[A-H]$/.test(k)) i = L.indexOf(k);
  const { q } = runItem(S.run.cur);
  if (i >= 0 && i < q.o.length) { pick(i); e.preventDefault(); }
  else if (e.key === 'ArrowRight' || e.key === 'Enter') { if (tag !== 'BUTTON' || e.key !== 'Enter') { $('next').click(); e.preventDefault(); } }
  else if (e.key === 'ArrowLeft') { $('prev').click(); e.preventDefault(); }
});

// Safe DOM-constructed click-to-zoom lightbox (no unvalidated innerHTML)
document.addEventListener('click', e => {
  const dg = e.target.closest('.dgbox');
  if (dg) {
    const key = dg.dataset.dg;
    if (key && hasOwn(DG, key)) {
      const z = document.createElement('div');
      z.className = 'zoom';
      const box = document.createElement('div');
      box.className = 'zsvg';
      setHTML(box, DG[key]);
      z.append(box);
      z.addEventListener('click', () => z.remove());
      document.body.append(z);
    }
    return;
  }
  const im = e.target.closest('.figs img');
  if (im) {
    const cleanSrc = safeImgSrc(im.getAttribute('src'));
    if (!cleanSrc) return;
    const z = document.createElement('div');
    z.className = 'zoom';
    const imgEl = document.createElement('img');
    imgEl.src = cleanSrc;
    imgEl.alt = im.alt || '';
    z.append(imgEl);
    z.addEventListener('click', () => z.remove());
    document.body.append(z);
  }
});

addEventListener('hashchange', route);
route();
})();
