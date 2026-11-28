// DOM helpers. Every dynamic string is rendered with textContent / text nodes, never innerHTML.
// innerHTML is used only for the constant SVG icon strings below.

const ICONS = {
  shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>',
  link: '<path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"/>',
  file: '<path d="M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8z"/><path d="M14 3v5h5"/>',
  upload: '<path d="M12 16V4"/><path d="M7 9l5-5 5 5"/><path d="M5 20h14"/>',
  download: '<path d="M12 4v12"/><path d="M7 11l5 5 5-5"/><path d="M5 20h14"/>',
  trash: '<path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13h10l1-13"/>',
  share: '<circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="18" cy="18" r="2.5"/><path d="M8.2 10.8l7.6-3.6M8.2 13.2l7.6 3.6"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  alert: '<path d="M12 4l9 16H3z"/><path d="M12 10v4"/><path d="M12 17.5v.01"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  wallet: '<path d="M4 7a2 2 0 012-2h11v4"/><rect x="4" y="7" width="16" height="13" rx="2"/><path d="M16 13.5h.01"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  logout: '<path d="M9 4H6a2 2 0 00-2 2v12a2 2 0 002 2h3"/><path d="M16 8l4 4-4 4"/><path d="M20 12H9"/>',
  activity: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  vault: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="12" cy="12" r="3.5"/><path d="M12 8.5v-1M12 16.5v-1M8.5 12h-1M16.5 12h-1"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M18.4 5.6l-2.1 2.1M7.7 16.3l-2.1 2.1"/>',
  external: '<path d="M14 4h6v6"/><path d="M20 4l-9 9"/><path d="M18 14v5a1 1 0 01-1 1H5a1 1 0 01-1-1V7a1 1 0 011-1h5"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 00-2-2H6a2 2 0 00-2 2v8a2 2 0 002 2h2"/>',
  eye: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  chain: '<rect x="3" y="9" width="7" height="6" rx="2"/><rect x="14" y="9" width="7" height="6" rx="2"/><path d="M10 12h4"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.01"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0116 0"/>',
  spinner: '<path d="M12 3a9 9 0 109 9"/>',
  refresh: '<path d="M20 11a8 8 0 10-2.3 5.7"/><path d="M20 4v7h-7"/>',
  hash: '<path d="M5 9h14M5 15h14M10 4L8 20M16 4l-2 16"/>'
};

export function icon(name, extraClass = '') {
  const span = document.createElement('span');
  span.innerHTML = `<svg class="ico ${extraClass}" viewBox="0 0 24 24" aria-hidden="true" focusable="false">${ICONS[name] || ''}</svg>`;
  return span.firstChild;
}

/** Replaces <span data-icon="name"> placeholders inside a container with real SVGs. */
export function hydrateIcons(root) {
  root.querySelectorAll('[data-icon]').forEach((n) => {
    n.append(icon(n.dataset.icon));
    n.removeAttribute('data-icon');
  });
}

function append(node, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    node.append(k.nodeType ? k : document.createTextNode(String(k)));
  }
}

export function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.length > 2 && k.startsWith('on') && typeof v === 'function') n.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v === true) n.setAttribute(k, '');
    else n.setAttribute(k, String(v));
  }
  append(n, kids);
  return n;
}

// ---------- formatting ----------
export function fmtBytes(n) {
  if (!Number.isFinite(n)) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
const dateFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
export const fmtDate = (ms) => (ms ? dateFmt.format(new Date(ms)) : '');
export function fmtUntil(ms, now = Date.now()) {
  const diff = ms - now;
  if (diff <= 0) return 'expired';
  const m = Math.round(diff / 60000);
  if (m < 60) return `in ${Math.max(m, 1)} min`;
  const h = Math.round(m / 60);
  if (h < 48) return `in ${h} h`;
  return `in ${Math.round(h / 24)} days`;
}
export function fmtAgo(ms, now = Date.now()) {
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 60) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  return fmtDate(ms);
}
export const shortMid = (s, a = 8, b = 6) => (s && s.length > a + b + 1 ? `${s.slice(0, a)}…${s.slice(-b)}` : s || '');

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = el('textarea', { 'aria-hidden': 'true', tabindex: '-1' });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  }
}

// ---------- toasts ----------
export function toast(message, kind = 'info') {
  const host = document.getElementById('toasts');
  const name = { ok: 'check', err: 'alert', warn: 'alert', info: 'info' }[kind] || 'info';
  const t = el(
    'div',
    { class: `toast glass ${kind}`, role: kind === 'err' ? 'alert' : 'status' },
    icon(name),
    el('span', { text: message }),
    el('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Dismiss', onClick: () => t.remove() }, icon('x'))
  );
  host.append(t);
  setTimeout(() => t.remove(), kind === 'err' ? 9000 : 5000);
}

// ---------- modal (Escape to close, focus trap, focus restore) ----------
const stack = [];
const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';

export function openModal({ title, content, actions = [], wide = false, onClose }) {
  const previous = document.activeElement;
  const titleId = `dlg-${Math.random().toString(36).slice(2, 8)}`;
  const closeBtn = el('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Close' }, icon('x'));
  const body = el('div', { class: 'dialog-body' }, content);
  const foot = actions.length ? el('div', { class: 'dialog-foot' }, actions) : null;
  const dialog = el(
    'div',
    { class: `dialog${wide ? ' wide' : ''}`, role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId, tabindex: '-1' },
    el('div', { class: 'dialog-head' }, el('h3', { id: titleId, text: title }), closeBtn),
    body,
    foot
  );
  const overlay = el('div', { class: 'overlay' }, dialog);
  const handle = { dialog, body, close };

  function onKey(e) {
    if (stack[stack.length - 1] !== handle) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      close();
    } else if (e.key === 'Tab') {
      const items = [...dialog.querySelectorAll(FOCUSABLE)].filter((n) => n.offsetParent !== null);
      if (!items.length) {
        e.preventDefault();
        dialog.focus();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      if (e.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  }

  function close() {
    const i = stack.indexOf(handle);
    if (i === -1) return;
    stack.splice(i, 1);
    document.removeEventListener('keydown', onKey, true);
    overlay.remove();
    if (!stack.length) document.body.classList.remove('modal-open');
    if (previous && document.contains(previous)) previous.focus();
    if (onClose) onClose();
  }

  closeBtn.addEventListener('click', close);
  overlay.addEventListener('mousedown', (e) => {
    if (e.target === overlay) close();
  });
  document.addEventListener('keydown', onKey, true);
  stack.push(handle);
  document.body.classList.add('modal-open');
  document.body.append(overlay);
  const first = dialog.querySelector('input,select,textarea') || foot?.querySelector('button,a') || closeBtn;
  (first || dialog).focus();
  return handle;
}

export function closeAllModals() {
  [...stack].reverse().forEach((m) => m.close());
}

// ---------- states ----------
export function skeleton(rows = 3, tall = false) {
  const box = el('div', { class: 'skeleton', role: 'status', 'aria-label': 'Loading' });
  for (let i = 0; i < rows; i += 1) box.append(el('div', { class: `sk ${tall ? 'tall' : ['w70', 'w50', 'w30'][i % 3]}` }));
  return box;
}

export function emptyState(iconName, title, text, action) {
  return el('div', { class: 'state' }, el('div', { class: 'ico-wrap' }, icon(iconName)), el('h3', { text: title }), text ? el('p', { text }) : null, action || null);
}

export function errorState(message, retry) {
  return el(
    'div',
    { class: 'state', role: 'alert' },
    el('div', { class: 'ico-wrap err' }, icon('alert')),
    el('h3', { text: 'Something went wrong' }),
    el('p', { text: message }),
    retry ? el('button', { class: 'btn', type: 'button', onClick: retry }, icon('refresh'), 'Try again') : null
  );
}

export function anchorBadge(anchor) {
  switch (anchor?.status) {
    case 'anchored':
      return el('span', { class: 'badge ok' }, icon('check'), `Anchored (block ${anchor.block})`);
    case 'pending':
      return el('span', { class: 'badge warn' }, icon('clock'), 'Pending');
    case 'failed':
      return el('span', { class: 'badge err' }, icon('alert'), 'Failed');
    default:
      return el('span', { class: 'badge' }, icon('info'), 'Not anchored');
  }
}

export function iconBtn(name, label, onClick, { disabled = false, danger = false, title } = {}) {
  return el(
    'button',
    { class: `icon-btn${danger ? ' danger' : ''}`, type: 'button', 'aria-label': label, title: title || label, disabled, onClick },
    icon(name)
  );
}

export function copyLine(text) {
  const btn = el('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Copy' }, icon('copy'));
  btn.addEventListener('click', async () => {
    toast((await copyText(text)) ? 'Copied to clipboard.' : 'Copy failed. Select the text and copy it manually.', 'info');
  });
  return el('div', { class: 'copyline' }, el('span', { class: 'mono', text }), btn);
}
