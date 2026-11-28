import { api, ApiError, hashFile, sha256Hex, hasSubtle, uploadDocument, fetchBlob } from './api.js';
import * as wallet from './wallet.js';
import {
  el, icon, hydrateIcons, toast, openModal, closeAllModals, fmtBytes, fmtDate, fmtUntil, fmtAgo,
  shortMid, skeleton, emptyState, errorState, anchorBadge, iconBtn, copyLine
} from './ui.js';

const root = document.getElementById('app');
const state = { user: null, config: null, query: '', onSearch: null, focusSearch: false };
let cleanups = [];
const onCleanup = (fn) => cleanups.push(fn);
const reduceMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;

const errMsg = (e) => (e instanceof ApiError || e instanceof wallet.WalletError ? e.message : wallet.explain(e));
const go = (hash) => {
  if (location.hash === hash) render();
  else location.hash = hash;
};

function sessionExpired() {
  state.user = null;
  toast('Your session has expired. Please log in again.', 'warn');
  location.hash = '#/login';
}
/** Returns true when the error was a 401 and has been handled. */
function handle401(e) {
  if (e instanceof ApiError && e.status === 401) {
    sessionExpired();
    return true;
  }
  return false;
}

/** Shows a skeleton, loads, draws; on failure shows an error state with retry. */
async function load(container, fetcher, draw, rows = 4) {
  container.replaceChildren(skeleton(rows));
  try {
    const data = await fetcher();
    if (!container.isConnected) return;
    draw(data);
  } catch (e) {
    if (e.name === 'AbortError' || handle401(e)) return;
    if (container.isConnected) container.replaceChildren(errorState(errMsg(e), () => load(container, fetcher, draw, rows)));
  }
}

// =====================================================================================
// Boot and routing
// =====================================================================================
async function boot() {
  try {
    state.config = await api('/public/config');
  } catch {
    state.config = { storage: { enabled: false }, chain: { enabled: false }, contactEmail: null, maxFileBytes: 10 * 1024 * 1024, failed: true };
  }
  try {
    state.user = (await api('/auth/me')).user;
  } catch {
    state.user = null;
  }
  window.addEventListener('hashchange', render);
  render();
  if (state.config.failed) toast('Could not load server configuration. Some features may look unavailable.', 'warn');
}

function parseRoute() {
  const path = (location.hash.replace(/^#/, '') || '/').split('?')[0];
  const parts = path.split('/').filter(Boolean);
  if (!parts.length) return { name: 'landing' };
  if (['features', 'how', 'about', 'contact'].includes(parts[0])) return { name: 'landing', section: parts[0] };
  if (parts[0] === 'login') return { name: 'auth', mode: 'login' };
  if (parts[0] === 'signup') return { name: 'auth', mode: 'signup' };
  if (parts[0] === 'app') return { name: 'app', page: parts[1] || 'vault' };
  if (parts[0] === 's' && parts[1]) return { name: 'recipient', token: parts[1] };
  return { name: 'notfound' };
}

function render() {
  cleanups.forEach((fn) => {
    try { fn(); } catch { /* ignore */ }
  });
  cleanups = [];
  state.onSearch = null;
  closeAllModals();
  const route = parseRoute();

  if (route.name === 'app' && !state.user) return void location.replace('#/login');
  if (route.name === 'auth' && state.user) return void location.replace('#/app');

  if (!(route.name === 'landing' && route.section)) window.scrollTo(0, 0);
  switch (route.name) {
    case 'landing': return renderLanding(route.section);
    case 'auth': return renderAuth(route.mode);
    case 'app': return renderApp(route.page);
    case 'recipient': return renderRecipient(route.token);
    default:
      root.replaceChildren(el('main', { id: 'main', class: 'container' }, emptyState('search', 'Page not found', 'That address does not match any page.', el('a', { class: 'btn', href: '#/' }, 'Go home'))));
  }
}

// =====================================================================================
// Landing
// =====================================================================================
function renderLanding(section) {
  document.title = 'Credify: a secure digital identity vault';
  const frag = document.getElementById('tpl-landing').content.cloneNode(true);
  hydrateIcons(frag);
  root.replaceChildren(frag);

  root.querySelectorAll('[data-guest]').forEach((n) => { n.hidden = Boolean(state.user); });
  root.querySelectorAll('[data-member]').forEach((n) => { n.hidden = !state.user; });

  const nav = root.querySelector('#nav');
  const toggle = root.querySelector('#nav-toggle');
  toggle.addEventListener('click', () => {
    const open = nav.classList.toggle('open');
    toggle.setAttribute('aria-expanded', String(open));
  });
  nav.querySelectorAll('a').forEach((a) => a.addEventListener('click', () => {
    nav.classList.remove('open');
    toggle.setAttribute('aria-expanded', 'false');
  }));

  const form = root.querySelector('#contact-form');
  const errBox = root.querySelector('#c-err');
  const to = state.config?.contactEmail;
  if (!to) {
    form.querySelectorAll('input,textarea,button').forEach((n) => { n.disabled = true; });
    root.querySelector('#c-off').hidden = false;
  }
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const name = form.name.value.trim();
    const from = form.email.value.trim();
    const message = form.message.value.trim();
    let problem = '';
    if (!name) problem = 'Enter your name.';
    else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(from)) problem = 'Enter a valid email address.';
    else if (message.length < 5) problem = 'Write a short message.';
    errBox.replaceChildren();
    errBox.hidden = !problem;
    if (problem) {
      errBox.append(icon('alert'), problem);
      return;
    }
    const subject = encodeURIComponent(`Credify enquiry from ${name}`);
    const body = encodeURIComponent(`${message}\n\n${name} <${from}>`);
    window.location.href = `mailto:${to}?subject=${subject}&body=${body}`;
  });

  if (section) {
    requestAnimationFrame(() => document.getElementById(section)?.scrollIntoView({ behavior: reduceMotion() ? 'auto' : 'smooth', block: 'start' }));
  }
}

// =====================================================================================
// Auth
// =====================================================================================
function fieldRow(id, label, attrs) {
  const input = el('input', { class: 'input', id, name: id, ...attrs });
  const err = el('div', { class: 'field-error', id: `${id}-err`, role: 'alert', hidden: true });
  input.setAttribute('aria-describedby', err.id);
  const setError = (message) => {
    err.replaceChildren();
    err.hidden = !message;
    if (message) err.append(icon('alert'), message);
    input.setAttribute('aria-invalid', message ? 'true' : 'false');
  };
  return { node: el('div', { class: 'field' }, el('label', { for: id, text: label }), input, err), input, setError };
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function renderAuth(mode) {
  const signup = mode === 'signup';
  document.title = `${signup ? 'Create account' : 'Log in'} · Credify`;

  const name = fieldRow('displayName', 'Name (optional)', { autocomplete: 'name', maxlength: 80 });
  const email = fieldRow('email', 'Email', { type: 'email', autocomplete: 'email', required: true, maxlength: 254 });
  const password = fieldRow('password', 'Password', { type: 'password', autocomplete: signup ? 'new-password' : 'current-password', required: true, maxlength: 128 });

  const checks = {
    email: (v) => (!v.trim() ? 'Enter your email.' : EMAIL_RE.test(v.trim()) ? '' : 'Enter a valid email address.'),
    password: (v) => (!v ? 'Enter your password.' : signup && v.length < 10 ? 'Use at least 10 characters.' : '')
  };
  email.input.addEventListener('blur', () => email.setError(checks.email(email.input.value)));
  password.input.addEventListener('blur', () => password.setError(checks.password(password.input.value)));

  const banner = el('div', { class: 'notice err', role: 'alert', hidden: true });
  const showBanner = (m) => {
    banner.replaceChildren();
    banner.hidden = !m;
    if (m) banner.append(icon('alert'), el('span', { text: m }));
  };
  const submit = el('button', { class: 'btn primary lg block', type: 'submit' }, signup ? 'Create account' : 'Log in');
  const walletBtn = el('button', { class: 'btn lg block', type: 'button' }, icon('wallet'), 'Continue with wallet');

  const form = el(
    'form',
    { class: 'form', novalidate: true },
    signup ? name.node : null,
    email.node,
    password.node,
    signup ? el('p', { class: 'muted', text: 'Use at least 10 characters. Your password is stored as an argon2id hash.' }) : null,
    submit
  );

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    showBanner('');
    const e1 = checks.email(email.input.value);
    const e2 = checks.password(password.input.value);
    email.setError(e1);
    password.setError(e2);
    if (e1 || e2) return;
    submit.disabled = true;
    submit.replaceChildren(icon('spinner', 'spin'), signup ? 'Creating account…' : 'Logging in…');
    try {
      const body = { email: email.input.value.trim(), password: password.input.value };
      if (signup && name.input.value.trim()) body.displayName = name.input.value.trim();
      state.user = (await api(signup ? '/auth/register' : '/auth/login', { method: 'POST', json: body })).user;
      toast(signup ? 'Account created.' : 'Welcome back.', 'ok');
      location.hash = '#/app';
    } catch (err) {
      const fields = err.details?.fields || {};
      if (fields.email) email.setError(fields.email);
      if (fields.password) password.setError(fields.password);
      if (fields.displayName) name.setError(fields.displayName);
      if (!Object.keys(fields).length) showBanner(errMsg(err));
      submit.disabled = false;
      submit.replaceChildren(signup ? 'Create account' : 'Log in');
    }
  });

  walletBtn.addEventListener('click', async () => {
    showBanner('');
    if (!wallet.hasWallet()) {
      showBanner('No wallet found. Install the MetaMask browser extension, then reload this page.');
      return;
    }
    walletBtn.disabled = true;
    try {
      const account = await wallet.connect();
      const { message } = await api('/wallet/nonce', { method: 'POST', json: { address: account, purpose: 'login' } });
      const signature = await wallet.signMessage(message, account);
      state.user = (await api('/wallet/login', { method: 'POST', json: { message, signature } })).user;
      toast('Signed in with your wallet.', 'ok');
      location.hash = '#/app';
    } catch (err) {
      showBanner(errMsg(err));
    } finally {
      walletBtn.disabled = false;
    }
  });

  const brand = el(
    'aside',
    { class: 'auth-brand' },
    el('a', { class: 'logo', href: '#/', 'aria-label': 'Credify home' }, el('span', { class: 'logo-mark' }, icon('shield')), 'Credify'),
    el(
      'div',
      {},
      el('h2', { text: 'A vault whose claims you can check.' }),
      el('ul', {},
        el('li', {}, icon('lock'), el('span', { text: 'Files are encrypted with AES-256-GCM before they reach IPFS.' })),
        el('li', {}, icon('chain'), el('span', { text: 'Anchoring proves integrity and registration time, not authenticity.' })),
        el('li', {}, icon('link'), el('span', { text: 'Share links expire and can be revoked. Revocation cannot recall a downloaded copy.' }))
      )
    ),
    el('p', { class: 'muted', text: 'Accounts, metadata and share permissions are stored on a Credify server.' })
  );

  const panel = el(
    'main',
    { class: 'auth-form-wrap', id: 'main' },
    el(
      'div',
      { class: 'auth-form' },
      el('a', { class: 'logo', href: '#/' }, el('span', { class: 'logo-mark' }, icon('shield')), 'Credify'),
      el('div', {}, el('h1', { text: signup ? 'Create your vault' : 'Log in' }), el('p', { class: 'muted', text: signup ? 'Start storing and verifying documents.' : 'Welcome back to your vault.' })),
      banner,
      form,
      el('div', { class: 'divider', text: 'or' }),
      walletBtn,
      signup
        ? el('p', { class: 'muted', text: 'Wallet sign-in works only for accounts that already linked a wallet in Settings.' })
        : null,
      el('p', { class: 'auth-alt' }, signup ? 'Already have an account? ' : 'New to Credify? ', el('a', { href: signup ? '#/login' : '#/signup', text: signup ? 'Log in' : 'Create an account' }))
    )
  );
  root.replaceChildren(el('div', { class: 'auth' }, brand, panel));
  email.input.focus();
}

// =====================================================================================
// App shell
// =====================================================================================
const NAV = [
  ['vault', 'My Vault', 'vault', '#/app'],
  ['shared', 'Shared', 'share', '#/app/shared'],
  ['activity', 'Activity', 'activity', '#/app/activity'],
  ['settings', 'Settings', 'settings', '#/app/settings']
];

async function logout() {
  try { await api('/auth/logout', { method: 'POST' }); } catch { /* session is gone either way */ }
  state.user = null;
  state.query = '';
  toast('Logged out.', 'info');
  location.hash = '#/';
}

function buildShell(page) {
  const u = state.user;
  const shell = el('div', { class: 'shell' });

  const sidebar = el(
    'aside',
    { class: 'sidebar', id: 'sidebar' },
    el('a', { class: 'logo', href: '#/' }, el('span', { class: 'logo-mark' }, icon('shield')), 'Credify'),
    el('nav', { class: 'side-nav', 'aria-label': 'App' },
      NAV.map(([key, label, ic, href]) => el('a', { href, 'aria-current': key === page ? 'page' : null }, icon(ic), label))),
    el('p', { class: 'side-foot', text: 'Anchoring proves integrity, not authenticity.' })
  );
  const scrim = el('div', { class: 'scrim' });
  const menuBtn = el('button', { class: 'icon-btn menu-btn', type: 'button', 'aria-label': 'Open navigation', 'aria-expanded': 'false', 'aria-controls': 'sidebar' }, icon('menu'));
  const mq = window.matchMedia('(max-width: 900px)');
  const syncNav = () => {
    const open = shell.classList.contains('nav-open');
    sidebar.inert = mq.matches && !open;
    menuBtn.setAttribute('aria-expanded', String(open));
  };
  const setNav = (open) => {
    shell.classList.toggle('nav-open', open);
    syncNav();
  };
  menuBtn.addEventListener('click', () => setNav(!shell.classList.contains('nav-open')));
  scrim.addEventListener('click', () => setNav(false));
  sidebar.querySelectorAll('a').forEach((a) => a.addEventListener('click', () => setNav(false)));
  const onKey = (e) => { if (e.key === 'Escape' && shell.classList.contains('nav-open')) { setNav(false); menuBtn.focus(); } };
  document.addEventListener('keydown', onKey);
  mq.addEventListener('change', syncNav);
  onCleanup(() => { document.removeEventListener('keydown', onKey); mq.removeEventListener('change', syncNav); });
  syncNav();

  // search
  const searchInput = el('input', { class: 'input', id: 'q', type: 'search', placeholder: 'Search documents', autocomplete: 'off', value: state.query });
  const search = el('div', { class: 'search', role: 'search' }, el('label', { class: 'sr-only', for: 'q', text: 'Search documents' }), icon('search'), searchInput);
  const searchBtn = el('button', { class: 'icon-btn search-btn', type: 'button', 'aria-label': 'Search documents' }, icon('search'));
  searchBtn.addEventListener('click', () => { search.classList.toggle('show'); if (search.classList.contains('show')) searchInput.focus(); });
  searchInput.addEventListener('input', () => {
    state.query = searchInput.value;
    if (page === 'vault' && state.onSearch) state.onSearch();
    else { state.focusSearch = true; go('#/app'); }
  });
  if (state.focusSearch) {
    state.focusSearch = false;
    requestAnimationFrame(() => { searchInput.focus(); searchInput.setSelectionRange(searchInput.value.length, searchInput.value.length); search.classList.add('show'); });
  }

  // wallet chip
  const chip = u.walletAddress
    ? el('a', { class: 'chip on', href: '#/app/settings', title: u.walletAddress, 'aria-label': `Wallet linked: ${u.walletAddress}` }, icon('wallet'), el('span', { class: 'chip-text mono', text: shortMid(u.walletAddress, 6, 4) }))
    : el('a', { class: 'chip', href: '#/app/settings', 'aria-label': 'No wallet linked. Open settings to link one.' }, icon('wallet'), el('span', { class: 'chip-text', text: 'Link wallet' }));

  // profile menu
  const initials = (u.displayName || u.email).trim().slice(0, 2).toUpperCase();
  const avatar = el('button', { class: 'avatar', type: 'button', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-label': 'Account menu', text: initials });
  let menu = null;
  const closeMenu = () => {
    if (!menu) return;
    menu.remove();
    menu = null;
    avatar.setAttribute('aria-expanded', 'false');
  };
  const onDoc = (e) => { if (menu && !menu.contains(e.target) && e.target !== avatar) closeMenu(); };
  const onMenuKey = (e) => { if (e.key === 'Escape' && menu) { closeMenu(); avatar.focus(); } };
  document.addEventListener('click', onDoc);
  document.addEventListener('keydown', onMenuKey);
  onCleanup(() => { document.removeEventListener('click', onDoc); document.removeEventListener('keydown', onMenuKey); });
  avatar.addEventListener('click', () => {
    if (menu) return closeMenu();
    const logoutBtn = el('button', { type: 'button', role: 'menuitem' }, icon('logout'), 'Log out');
    logoutBtn.addEventListener('click', logout);
    menu = el('div', { class: 'menu glass', role: 'menu' },
      el('div', { class: 'menu-head' }, el('strong', { text: u.displayName || 'Account' }), el('span', { text: u.email })),
      el('a', { href: '#/app/settings', role: 'menuitem' }, icon('settings'), 'Settings'),
      logoutBtn);
    avatar.parentElement.append(menu);
    avatar.setAttribute('aria-expanded', 'true');
    menu.querySelector('a').focus();
  });

  const topbar = el('header', { class: 'topbar glass' }, menuBtn, search, el('div', { class: 'top-right' }, searchBtn, chip, el('div', { class: 'menu-wrap' }, avatar)));
  const main = el('main', { class: 'content', id: 'main' });
  shell.append(sidebar, scrim, el('div', { class: 'main-col' }, topbar, main));
  return { shell, main };
}

function renderApp(page) {
  const titles = { vault: 'My Vault', shared: 'Shared', activity: 'Activity', settings: 'Settings' };
  if (!titles[page]) return void location.replace('#/app');
  document.title = `${titles[page]} · Credify`;
  const { shell, main } = buildShell(page);
  root.replaceChildren(shell);
  ({ vault: renderVault, shared: renderShared, activity: renderActivity, settings: renderSettings })[page](main);
}

const pageHead = (title, sub, ...right) => el('div', { class: 'page-head' }, el('div', {}, el('h1', { text: title }), sub ? el('p', { text: sub }) : null), right.length ? el('div', { class: 'row' }, right) : null);
const dt = (t) => el('dt', { text: t });
const dd = (...c) => el('dd', {}, ...c);

const EXPIRY_PRESETS = [[1, '1 hour'], [6, '6 hours'], [24, '24 hours'], [72, '3 days'], [168, '7 days'], [720, '30 days']];
function expirySelect(id, selected) {
  const opts = [...EXPIRY_PRESETS];
  if (!opts.some(([h]) => h === selected)) opts.push([selected, `${selected} hours`]);
  opts.sort((a, b) => a[0] - b[0]);
  const s = el('select', { class: 'input', id, name: id });
  opts.forEach(([h, l]) => s.append(el('option', { value: h, text: l, selected: h === selected })));
  return s;
}

// =====================================================================================
// My Vault
// =====================================================================================
function renderVault(main) {
  const cfg = state.config;
  const vault = { docs: [], stats: null };
  const statsBox = el('section', { class: 'stats', 'aria-label': 'Vault statistics' });
  const uploadBox = el('section', { 'aria-label': 'Upload' });
  const docsBox = el('section', { class: 'card panel', 'aria-label': 'Documents' });
  main.append(pageHead('My Vault', 'Documents are encrypted before they reach IPFS. Your original file name stays on the Credify server.'), statsBox, uploadBox, docsBox);

  // ---- stats ----
  function drawStats() {
    const s = vault.stats;
    const card = (label, value, sub, ic) =>
      el('div', { class: 'card stat' }, el('div', { class: 'k' }, icon(ic), label), el('div', { class: 'v', text: String(value) }), el('div', { class: 's', text: sub }));
    statsBox.replaceChildren(
      card('Documents', s.total, `of ${s.maxDocuments} allowed · ${fmtBytes(s.bytes)}`, 'file'),
      card('Anchored', s.anchored, 'confirmed by the server', 'chain'),
      card('Pending', s.pending, 'awaiting confirmations', 'clock'),
      card('Active links', s.activeLinks, 'not expired or revoked', 'link')
    );
  }
  async function loadStats() {
    if (!vault.stats) statsBox.replaceChildren(...[1, 2, 3, 4].map(() => el('div', { class: 'card' }, skeleton(2))));
    try {
      vault.stats = await api('/documents/stats');
      if (statsBox.isConnected) drawStats();
    } catch (e) {
      if (handle401(e) || !statsBox.isConnected) return;
      statsBox.replaceChildren(el('div', { class: 'card' }, errorState(errMsg(e), loadStats)));
    }
  }

  // ---- upload ----
  const uploadList = el('div', { class: 'uploads', 'aria-live': 'polite' });
  function drawUpload() {
    if (!cfg.storage.enabled) {
      uploadBox.replaceChildren(
        el('div', { class: 'notice warn', role: 'status' }, icon('alert'), el('span', {}, el('strong', { text: 'Uploads are disabled. ' }), 'File storage is not configured on this server. Set PINATA_JWT and PINATA_GATEWAY in the server environment to enable it.'))
      );
      return;
    }
    const input = el('input', { type: 'file', multiple: true, accept: '.pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg', 'aria-label': 'Choose files to upload' });
    const zone = el('div', { class: 'dropzone' }, input, icon('upload'), el('strong', { text: 'Drop files here or click to choose' }), el('small', { text: `PDF, PNG or JPEG, up to ${fmtBytes(cfg.maxFileBytes)} each` }));
    ['dragenter', 'dragover'].forEach((t) => zone.addEventListener(t, (e) => { e.preventDefault(); zone.classList.add('drag'); }));
    ['dragleave', 'drop'].forEach((t) => zone.addEventListener(t, (e) => { e.preventDefault(); zone.classList.remove('drag'); }));
    zone.addEventListener('drop', (e) => handleFiles([...e.dataTransfer.files]));
    input.addEventListener('change', () => { handleFiles([...input.files]); input.value = ''; });
    uploadBox.replaceChildren(zone, uploadList);
  }

  function uploadItem(fileName) {
    const label = el('span', { class: 'upload-state' });
    const fill = el('i');
    const bar = el('div', { class: 'bar', role: 'progressbar', 'aria-label': `Upload progress for ${fileName}`, 'aria-valuemin': '0', 'aria-valuemax': '100' }, fill);
    const dismiss = iconBtn('x', 'Dismiss', () => node.remove());
    const node = el('div', { class: 'upload-item' }, el('div', { class: 'upload-top' }, el('span', { class: 'name', text: fileName }), label), bar);
    const setLabel = (cls, ic, text) => { label.className = `upload-state ${cls}`; label.replaceChildren(icon(ic, ic === 'spinner' ? 'spin' : ''), text); };
    return {
      node,
      working(text, indeterminate) { bar.classList.toggle('indet', indeterminate); if (indeterminate) bar.removeAttribute('aria-valuenow'); setLabel('', 'spinner', text); },
      progress(f) { const pct = Math.round(f * 100); fill.style.width = `${pct}%`; bar.setAttribute('aria-valuenow', String(pct)); label.lastChild.textContent = `Uploading ${pct}%`; },
      ok(text) { bar.remove(); setLabel('ok', 'check', text); setTimeout(() => node.remove(), 7000); },
      fail(text) { bar.remove(); setLabel('err', 'alert', text); node.querySelector('.upload-top').append(dismiss); }
    };
  }

  async function uploadOne(file) {
    const item = uploadItem(file.name);
    uploadList.prepend(item.node);
    try {
      if (file.size === 0) throw new Error('This file is empty.');
      if (file.size > cfg.maxFileBytes) throw new Error(`Larger than the ${fmtBytes(cfg.maxFileBytes)} limit.`);
      item.working('Hashing in your browser', true);
      const sha = await hashFile(file);
      item.working('Uploading 0%', false);
      const doc = await uploadDocument(file, sha, {
        onProgress: (f) => item.progress(f),
        onSent: () => item.working('Encrypting and pinning to IPFS (server working)', true)
      });
      item.ok(`Stored. CID ${shortMid(doc.cid, 10, 6)}`);
      vault.docs.unshift(doc);
      drawDocs();
      loadStats();
    } catch (e) {
      if (handle401(e)) return;
      item.fail(errMsg(e));
    }
  }
  async function handleFiles(files) {
    for (const f of files) await uploadOne(f); // sequential keeps memory and progress readable
  }

  // ---- documents ----
  const replaceDoc = (d) => { vault.docs = vault.docs.map((x) => (x.id === d.id ? d : x)); };

  function docRow(d) {
    const anchorable = d.anchor.status === 'none' || d.anchor.status === 'failed';
    let anchorTitle = d.anchor.status === 'failed' ? 'Retry anchoring' : 'Anchor on chain';
    let anchorDisabled = !anchorable;
    if (anchorable && !cfg.chain.enabled) { anchorDisabled = true; anchorTitle = 'Anchoring is not configured on this server'; }
    else if (anchorable && !state.user.walletAddress) { anchorTitle = 'Link a wallet in Settings to anchor'; }
    else if (!anchorable) anchorTitle = d.anchor.status === 'pending' ? 'Anchoring is pending' : 'Already anchored';

    return el('tr', {},
      el('td', { class: 'name-td' }, el('div', { class: 'name-cell' }, icon('file'), el('div', {}, el('strong', { text: d.name, title: d.name }), el('small', { text: `${d.mime} · ${fmtBytes(d.size)}` })))),
      el('td', { 'data-label': 'SHA-256' }, el('span', { class: 'mono', text: shortMid(d.sha256, 10, 6) })),
      el('td', { 'data-label': 'Status' }, anchorBadge(d.anchor)),
      el('td', { 'data-label': 'Added' }, fmtAgo(d.createdAt)),
      el('td', { class: 'actions-td' }, el('div', { class: 'actions' },
        iconBtn('eye', `Details for ${d.name}`, () => showDetails(d.id)),
        iconBtn('chain', anchorTitle, () => anchorDocument(d), { disabled: anchorDisabled }),
        iconBtn('share', `Share ${d.name}`, () => shareDialog(d)),
        iconBtn('trash', `Delete ${d.name}`, () => deleteDialog(d), { danger: true })))
    );
  }

  function drawDocs() {
    const q = state.query.trim().toLowerCase();
    const list = q ? vault.docs.filter((d) => d.name.toLowerCase().includes(q)) : vault.docs;
    const head = el('div', { class: 'panel-head' }, el('h2', { text: 'Documents' }), el('span', { class: 'muted', text: `${list.length} shown` }));
    if (!vault.docs.length) {
      docsBox.replaceChildren(head, emptyState('vault', 'Your vault is empty', cfg.storage.enabled ? 'Upload a PDF, PNG or JPEG above to get started.' : 'Uploads are disabled until file storage is configured on the server.'));
      return;
    }
    if (!list.length) {
      docsBox.replaceChildren(head, emptyState('search', 'No matching documents', `Nothing in your vault matches “${state.query.trim()}”.`));
      return;
    }
    const table = el('table', { class: 't stack' },
      el('caption', { class: 'sr-only', text: 'Your documents' }),
      el('thead', {}, el('tr', {}, ['Document', 'SHA-256', 'Status', 'Added', ''].map((h, i) => el('th', { scope: 'col', class: i === 4 ? 'sr-only-th' : null }, i === 4 ? el('span', { class: 'sr-only', text: 'Actions' }) : h)))),
      el('tbody', {}, list.map(docRow))
    );
    docsBox.replaceChildren(head, el('div', { class: 'table-wrap' }, table));
  }
  state.onSearch = drawDocs;

  async function loadDocs() {
    await load(docsBox, async () => (await api('/documents')).documents, (docs) => { vault.docs = docs; drawDocs(); schedulePoll(); }, 4);
  }

  // ---- polling pending anchors ----
  let poll = null;
  function schedulePoll() {
    if (poll || !vault.docs.some((d) => d.anchor.status === 'pending')) return;
    poll = setInterval(async () => {
      const pending = vault.docs.filter((d) => d.anchor.status === 'pending');
      if (!pending.length) { clearInterval(poll); poll = null; return; }
      for (const d of pending) {
        try {
          const { document: next } = await api(`/documents/${d.id}/anchor/check`, { method: 'POST' });
          replaceDoc(next);
          if (next.anchor.status === 'anchored') toast(`“${next.name}” is anchored in block ${next.anchor.block}.`, 'ok');
          if (next.anchor.status === 'failed') toast(`Anchoring failed for “${next.name}”: ${next.anchor.error}`, 'err');
        } catch (e) { if (handle401(e)) return; }
      }
      if (docsBox.isConnected) { drawDocs(); loadStats(); }
    }, 8000);
  }
  onCleanup(() => { if (poll) clearInterval(poll); poll = null; });

  // ---- dialogs ----
  async function showDetails(id) {
    let d;
    try { d = (await api(`/documents/${id}`)).document; } catch (e) { if (!handle401(e)) toast(errMsg(e), 'err'); return; }
    const a = d.anchor;
    const explorer = state.config.chain.explorerUrl;
    const anchorCell = el('div', { class: 'form' },
      anchorBadge(a),
      a.txHash ? (explorer ? el('a', { href: `${explorer}/tx/${a.txHash}`, target: '_blank', rel: 'noopener noreferrer', class: 'mono' }, shortMid(a.txHash, 12, 8), ' ', icon('external')) : el('span', { class: 'mono', text: a.txHash })) : null,
      a.error ? el('span', { class: 'muted', text: a.error }) : null,
      a.status === 'anchored' ? el('span', { class: 'muted', text: 'This proves the exact bytes were registered by the wallet above at that block time. It does not prove the document is genuine.' }) : null
    );
    const downloadBtn = el('button', { class: 'btn', type: 'button' }, icon('download'), 'Download');
    const previewable = d.mime === 'application/pdf' || d.mime.startsWith('image/');
    const previewBtn = previewable ? el('button', { class: 'btn', type: 'button' }, icon('eye'), 'Preview') : null;
    downloadBtn.addEventListener('click', async () => {
      if (!cfg.storage.enabled) return toast('File storage is not configured on this server.', 'err');
      downloadBtn.disabled = true;
      try {
        const { blob } = await fetchBlob(`/documents/${d.id}/file?download=1`);
        saveBlob(blob, d.name);
      } catch (e) { if (!handle401(e)) toast(errMsg(e), 'err'); } finally { downloadBtn.disabled = false; }
    });
    previewBtn?.addEventListener('click', async () => {
      if (!cfg.storage.enabled) return toast('File storage is not configured on this server.', 'err');
      previewBtn.disabled = true;
      try {
        const { blob } = await fetchBlob(`/documents/${d.id}/file`);
        const url = URL.createObjectURL(blob);
        const view = d.mime === 'application/pdf'
          ? el('iframe', { class: 'preview-frame', src: url, title: `Preview of ${d.name}` })
          : el('img', { class: 'preview-img', src: url, alt: `Preview of ${d.name}` });
        openModal({ title: d.name, content: view, wide: true, onClose: () => URL.revokeObjectURL(url) });
      } catch (e) { if (!handle401(e)) toast(errMsg(e), 'err'); } finally { previewBtn.disabled = false; }
    });
    openModal({
      title: 'Document details',
      wide: true,
      content: el('dl', { class: 'kv' },
        dt('Name'), dd(d.name), dt('Type'), dd(d.mime), dt('Size'), dd(fmtBytes(d.size)), dt('Added'), dd(fmtDate(d.createdAt)),
        dt('SHA-256'), dd(copyLine(d.sha256)), dt('CID'), dd(copyLine(d.cid)), dt('Anchoring'), dd(anchorCell),
        dt('Active links'), dd(String(d.activeLinks))),
      actions: [previewBtn, downloadBtn]
    });
  }

  function shareDialog(d) {
    const label = el('input', { class: 'input', id: 'sh-label', maxlength: 80, placeholder: 'e.g. Admissions office', autocomplete: 'off' });
    const labelErr = el('div', { class: 'field-error', role: 'alert', hidden: true });
    const expiry = expirySelect('sh-hours', state.user.defaultShareHours);
    const form = el('form', { class: 'form', novalidate: true },
      el('p', { class: 'muted' }, 'Anyone with the link can download “', d.name, '” until it expires or you revoke it.'),
      el('div', { class: 'field' }, el('label', { for: 'sh-label', text: 'Recipient label' }), label, labelErr),
      el('div', { class: 'field' }, el('label', { for: 'sh-hours', text: 'Expires after' }), expiry));
    const create = el('button', { class: 'btn primary', type: 'submit' }, icon('link'), 'Create link');
    const cancel = el('button', { class: 'btn', type: 'button' }, 'Cancel');
    const m = openModal({ title: 'Share document', content: form, actions: [cancel, create] });
    cancel.addEventListener('click', m.close);
    create.addEventListener('click', () => form.requestSubmit());
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      labelErr.hidden = true;
      if (!label.value.trim()) {
        labelErr.hidden = false;
        labelErr.replaceChildren(icon('alert'), 'Add a recipient label.');
        label.setAttribute('aria-invalid', 'true');
        return label.focus();
      }
      create.disabled = true;
      try {
        const res = await api(`/documents/${d.id}/shares`, { method: 'POST', json: { label: label.value.trim(), hours: Number(expiry.value) } });
        m.body.replaceChildren(
          el('div', { class: 'notice ok', role: 'status' }, icon('check'), el('span', {}, el('strong', { text: 'Link created. ' }), `It expires ${fmtDate(res.share.expiresAt)}.`)),
          copyLine(res.url),
          el('div', { class: 'notice warn' }, icon('alert'), el('span', { text: 'This is the only time the link is shown. Credify stores just a hash of it, so it cannot be shown again. Revoking stops future access but cannot recall a copy someone already downloaded.' }))
        );
        create.remove();
        cancel.textContent = 'Done';
        cancel.focus();
        loadStats();
      } catch (err) {
        create.disabled = false;
        if (handle401(err)) return;
        const f = err.details?.fields?.label || err.details?.fields?.hours;
        labelErr.hidden = false;
        labelErr.replaceChildren(icon('alert'), f || errMsg(err));
      }
    });
  }

  function deleteDialog(d) {
    const cancel = el('button', { class: 'btn', type: 'button' }, 'Cancel');
    const confirm = el('button', { class: 'btn danger', type: 'button' }, icon('trash'), 'Delete document');
    const err = el('div', { class: 'field-error', role: 'alert', hidden: true });
    const m = openModal({
      title: 'Delete this document?',
      content: [
        el('p', {}, 'You are about to delete “', el('strong', { text: d.name }), '”.'),
        el('ul', { class: 'muted' },
          el('li', { text: 'The file is unpinned from IPFS storage and removed from your vault.' }),
          el('li', { text: 'All of its share links are revoked immediately.' }),
          d.anchor.status === 'anchored' || d.anchor.status === 'pending' ? el('li', { text: 'Its on-chain record cannot be erased. It stays on the blockchain permanently.' }) : null,
          el('li', { text: 'Copies that someone already downloaded cannot be recalled.' })),
        err
      ],
      actions: [cancel, confirm]
    });
    cancel.addEventListener('click', m.close);
    confirm.addEventListener('click', async () => {
      confirm.disabled = true;
      try {
        await api(`/documents/${d.id}`, { method: 'DELETE' });
        vault.docs = vault.docs.filter((x) => x.id !== d.id);
        m.close();
        drawDocs();
        loadStats();
        toast(`Deleted “${d.name}”.`, 'ok');
      } catch (e) {
        confirm.disabled = false;
        if (handle401(e)) return;
        err.hidden = false;
        err.replaceChildren(icon('alert'), errMsg(e));
      }
    });
  }

  async function anchorDocument(d) {
    if (!cfg.chain.enabled) return toast('Anchoring is not configured on this server.', 'err');
    if (!state.user.walletAddress) { toast('Link a wallet in Settings before anchoring.', 'warn'); return void go('#/app/settings'); }
    if (!wallet.hasWallet()) return toast('No wallet found. Install the MetaMask browser extension, then reload.', 'err');
    const status = el('p', { 'aria-live': 'polite', text: 'Connecting to your wallet…' });
    const m = openModal({ title: 'Anchor on chain', content: [el('div', { class: 'row' }, icon('spinner', 'spin'), status), el('p', { class: 'muted', text: 'Approve the transaction in your wallet when it appears. Network fees are paid from your wallet.' })] });
    try {
      const account = await wallet.connect();
      if (!wallet.sameAddress(account, state.user.walletAddress)) {
        throw new wallet.WalletError('wrong_account', `Switch MetaMask to ${state.user.walletAddress}, the wallet linked to your account, then try again.`);
      }
      status.textContent = `Checking network (${cfg.chain.chainName})…`;
      await wallet.ensureChain(cfg.chain.chainId, cfg.chain.chainName);
      status.textContent = 'Preparing transaction…';
      const prep = await api(`/documents/${d.id}/anchor/prepare`, { method: 'POST' });
      status.textContent = 'Waiting for you to confirm in your wallet…';
      const txHash = await wallet.sendTransaction({ from: prep.from, to: prep.to, data: prep.data });
      status.textContent = 'Transaction sent. Asking the server to verify it…';
      const { document: next } = await api(`/documents/${d.id}/anchor`, { method: 'POST', json: { txHash } });
      replaceDoc(next);
      drawDocs();
      loadStats();
      schedulePoll();
      m.close();
      toast(next.anchor.status === 'anchored' ? `Anchored in block ${next.anchor.block}.` : 'Transaction submitted. It is pending until the server verifies enough confirmations.', next.anchor.status === 'anchored' ? 'ok' : 'info');
    } catch (e) {
      m.close();
      if (!handle401(e)) toast(errMsg(e), 'err');
    }
  }

  drawUpload();
  loadStats();
  loadDocs();
}

function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = el('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

// =====================================================================================
// Shared
// =====================================================================================
function renderShared(main) {
  const box = el('section', { class: 'card panel', 'aria-label': 'Share links' });
  main.append(pageHead('Shared', 'Links you have created. Revoking stops future access but cannot recall a copy already downloaded.'), box);

  function draw(shares) {
    const head = el('div', { class: 'panel-head' }, el('h2', { text: 'Share links' }), el('span', { class: 'muted', text: `${shares.filter((s) => s.status === 'active').length} active` }));
    if (!shares.length) {
      box.replaceChildren(head, emptyState('link', 'No share links yet', 'Open a document in My Vault and choose Share to create an expiring link.', el('a', { class: 'btn', href: '#/app' }, 'Go to My Vault')));
      return;
    }
    const badge = (s) => (s.status === 'active' ? el('span', { class: 'badge ok' }, icon('check'), 'Active') : s.status === 'expired' ? el('span', { class: 'badge warn' }, icon('clock'), 'Expired') : el('span', { class: 'badge' }, icon('x'), 'Revoked'));
    const rows = shares.map((s) => {
      const revoke = iconBtn('x', `Revoke link for ${s.label}`, () => revokeDialog(s), { disabled: s.status !== 'active', danger: true, title: s.status === 'active' ? 'Revoke link' : 'Already ended' });
      return el('tr', {},
        el('td', { class: 'name-td' }, el('div', { class: 'name-cell' }, icon('link'), el('div', {}, el('strong', { text: s.label }), el('small', { text: s.documentName })))),
        el('td', { 'data-label': 'Expires' }, s.status === 'active' ? `${fmtUntil(s.expiresAt)} · ${fmtDate(s.expiresAt)}` : fmtDate(s.expiresAt)),
        el('td', { 'data-label': 'Accesses' }, `${s.accessCount}${s.lastAccessAt ? ` · last ${fmtAgo(s.lastAccessAt)}` : ''}`),
        el('td', { 'data-label': 'Status' }, badge(s)),
        el('td', { class: 'actions-td' }, el('div', { class: 'actions' }, revoke)));
    });
    const table = el('table', { class: 't stack' },
      el('caption', { class: 'sr-only', text: 'Share links' }),
      el('thead', {}, el('tr', {}, ['Recipient', 'Expires', 'Accesses', 'Status'].map((h) => el('th', { scope: 'col', text: h })), el('th', { scope: 'col' }, el('span', { class: 'sr-only', text: 'Actions' })))),
      el('tbody', {}, rows));
    box.replaceChildren(head, el('div', { class: 'table-wrap' }, table));
  }

  function revokeDialog(s) {
    const cancel = el('button', { class: 'btn', type: 'button' }, 'Cancel');
    const confirm = el('button', { class: 'btn danger', type: 'button' }, icon('x'), 'Revoke link');
    const err = el('div', { class: 'field-error', role: 'alert', hidden: true });
    const m = openModal({
      title: 'Revoke this link?',
      content: [el('p', {}, 'The link for ', el('strong', { text: s.label }), ' will stop working immediately.'), el('p', { class: 'muted', text: 'This cannot recall a copy of the document that was already downloaded.' }), err],
      actions: [cancel, confirm]
    });
    cancel.addEventListener('click', m.close);
    confirm.addEventListener('click', async () => {
      confirm.disabled = true;
      try {
        await api(`/shares/${s.id}`, { method: 'DELETE' });
        m.close();
        toast('Link revoked.', 'ok');
        refresh();
      } catch (e) {
        confirm.disabled = false;
        if (handle401(e)) return;
        err.hidden = false;
        err.replaceChildren(icon('alert'), errMsg(e));
      }
    });
  }
  const refresh = () => load(box, async () => (await api('/shares')).shares, draw, 3);
  refresh();
}

// =====================================================================================
// Activity
// =====================================================================================
function renderActivity(main) {
  const box = el('section', { class: 'card panel', 'aria-label': 'Activity' });
  main.append(pageHead('Activity', 'A server-side record of what happened in your account.'), box);
  const kindOf = (t) => {
    if (t === 'anchor.confirmed') return ['check', 'ok'];
    if (t === 'anchor.failed' || t === 'share.access_failed') return ['alert', 'err'];
    if (t === 'anchor.submitted') return ['clock', 'warn'];
    if (t.startsWith('document')) return ['file', ''];
    if (t === 'share.accessed' || t === 'share.viewed') return ['eye', ''];
    if (t.startsWith('share')) return ['link', ''];
    if (t.startsWith('wallet')) return ['wallet', ''];
    return ['user', ''];
  };
  load(box, async () => (await api('/activity?limit=100')).activity, (items) => {
    const head = el('div', { class: 'panel-head' }, el('h2', { text: 'Recent activity' }), el('span', { class: 'muted', text: `${items.length} events` }));
    if (!items.length) return void box.replaceChildren(head, emptyState('activity', 'Nothing yet', 'Uploads, shares and anchoring results will appear here.'));
    box.replaceChildren(head, el('ol', { class: 'timeline' }, items.map((a) => {
      const [ic, cls] = kindOf(a.type);
      return el('li', {}, el('span', { class: `dot ${cls}` }, icon(ic)), el('span', { class: 'msg', text: a.message }), el('time', { datetime: new Date(a.createdAt).toISOString(), title: fmtDate(a.createdAt), text: fmtAgo(a.createdAt) }));
    })));
  }, 5);
}

// =====================================================================================
// Settings
// =====================================================================================
function renderSettings(main) {
  const cfg = state.config;
  const u = () => state.user;
  main.append(pageHead('Settings', 'Your profile, wallet and sharing defaults.'));
  const grid = el('div', { class: 'settings-grid' });
  main.append(grid);

  // Profile
  const nameIn = el('input', { class: 'input', id: 'st-name', maxlength: 80, value: u().displayName });
  const hours = expirySelect('st-hours', u().defaultShareHours);
  const profErr = el('div', { class: 'field-error', role: 'alert', hidden: true });
  const save = el('button', { class: 'btn primary', type: 'submit' }, 'Save changes');
  const profile = el('form', { class: 'card form', novalidate: true },
    el('h2', { text: 'Profile' }),
    el('div', { class: 'field' }, el('label', { for: 'st-name', text: 'Display name' }), nameIn),
    el('div', { class: 'field' }, el('label', { for: 'st-hours', text: 'Default share expiry' }), hours),
    profErr, el('div', { class: 'row' }, save));
  profile.addEventListener('submit', async (e) => {
    e.preventDefault();
    profErr.hidden = true;
    save.disabled = true;
    try {
      state.user = (await api('/auth/profile', { method: 'PATCH', json: { displayName: nameIn.value.trim(), defaultShareHours: Number(hours.value) } })).user;
      toast('Profile saved.', 'ok');
    } catch (err) {
      if (!handle401(err)) { profErr.hidden = false; profErr.replaceChildren(icon('alert'), errMsg(err)); }
    } finally { save.disabled = false; }
  });

  // Wallet
  const walletCard = el('section', { class: 'card form', 'aria-label': 'Wallet' });
  async function linkWallet(btn) {
    btn.disabled = true;
    try {
      const account = await wallet.connect();
      const { message } = await api('/wallet/nonce', { method: 'POST', json: { address: account, purpose: 'link' } });
      const signature = await wallet.signMessage(message, account);
      state.user = (await api('/wallet/link', { method: 'POST', json: { message, signature } })).user;
      toast('Wallet linked.', 'ok');
      go('#/app/settings');
    } catch (e) {
      btn.disabled = false;
      if (!handle401(e)) toast(errMsg(e), 'err');
    }
  }
  function unlinkDialog() {
    const cancel = el('button', { class: 'btn', type: 'button' }, 'Cancel');
    const confirm = el('button', { class: 'btn danger', type: 'button' }, icon('x'), 'Unlink wallet');
    const err = el('div', { class: 'field-error', role: 'alert', hidden: true });
    const m = openModal({ title: 'Unlink this wallet?', content: [el('p', { text: 'Wallet sign-in and new anchoring will stop working until you link a wallet again. Documents already anchored stay anchored on chain.' }), err], actions: [cancel, confirm] });
    cancel.addEventListener('click', m.close);
    confirm.addEventListener('click', async () => {
      confirm.disabled = true;
      try {
        state.user = (await api('/wallet', { method: 'DELETE' })).user;
        m.close();
        toast('Wallet unlinked.', 'ok');
        go('#/app/settings');
      } catch (e) {
        confirm.disabled = false;
        if (!handle401(e)) { err.hidden = false; err.replaceChildren(icon('alert'), errMsg(e)); }
      }
    });
  }
  const linkBtn = el('button', { class: 'btn primary', type: 'button' }, icon('wallet'), 'Link MetaMask wallet');
  linkBtn.addEventListener('click', () => linkWallet(linkBtn));
  const unlinkBtn = el('button', { class: 'btn danger', type: 'button' }, 'Unlink wallet');
  unlinkBtn.addEventListener('click', unlinkDialog);
  walletCard.append(el('h2', { text: 'Wallet' }));
  if (u().walletAddress) {
    walletCard.append(el('div', { class: 'row' }, el('span', { class: 'badge ok' }, icon('check'), 'Linked')), copyLine(u().walletAddress),
      el('p', { class: 'muted', text: 'One wallet per account, and one account per wallet. You can sign in with this wallet and anchor documents from it.' }), el('div', { class: 'row' }, unlinkBtn));
  } else {
    walletCard.append(el('p', { class: 'muted', text: 'Link a wallet by signing a one-time message. This costs no gas and sends no transaction.' }));
    if (!wallet.hasWallet()) walletCard.append(el('div', { class: 'notice warn', role: 'status' }, icon('alert'), el('span', {}, 'No wallet detected in this browser. Install the ', el('a', { href: 'https://metamask.io/download/', target: '_blank', rel: 'noopener noreferrer', text: 'MetaMask extension' }), ' and reload.')));
    walletCard.append(el('div', { class: 'row' }, linkBtn));
  }
  walletCard.append(cfg.chain.enabled
    ? el('p', { class: 'muted' }, 'Anchoring network: ', el('strong', { text: `${cfg.chain.chainName} (chain ${cfg.chain.chainId})` }), '. Your wallet will be asked to switch if it is on another network.')
    : el('div', { class: 'notice warn' }, icon('alert'), el('span', { text: 'Anchoring is disabled: the server has no RPC URL and contract address configured.' })));

  // Account
  const logoutBtn = el('button', { class: 'btn', type: 'button' }, icon('logout'), 'Log out');
  logoutBtn.addEventListener('click', logout);
  const account = el('section', { class: 'card form', 'aria-label': 'Account' }, el('h2', { text: 'Account' }), el('dl', { class: 'kv' }, dt('Email'), dd(u().email), dt('Member since'), dd(fmtDate(u().createdAt))), el('div', { class: 'row' }, logoutBtn));
  grid.append(profile, walletCard, account);
}

// =====================================================================================
// Recipient (public)
// =====================================================================================
async function renderRecipient(token) {
  document.title = 'Shared document · Credify';
  const body = el('main', { class: 'rx-main', id: 'main' }, skeleton(4));
  root.replaceChildren(el('div', { class: 'rx' }, el('header', { class: 'rx-top' }, el('div', { class: 'container' }, el('a', { class: 'logo', href: '#/' }, el('span', { class: 'logo-mark' }, icon('shield')), 'Credify'))), body));

  let data;
  try {
    data = await api(`/public/shares/${encodeURIComponent(token)}`);
  } catch (e) {
    if (!body.isConnected) return;
    if (e.status === 404) return void body.replaceChildren(emptyState('x', 'This link does not exist', 'Check that you copied the whole link. The owner can send you a new one.'));
    if (e.status === 410) return void body.replaceChildren(emptyState('clock', e.code === 'expired' ? 'This link has expired' : 'This link was revoked', e.code === 'expired' ? 'Ask the owner to send you a new link.' : 'The owner has ended access to this document.'));
    return void body.replaceChildren(errorState(errMsg(e), () => renderRecipient(token)));
  }
  if (!body.isConnected) return;

  const { document: d, share } = data;
  const results = el('ol', { class: 'checks', 'aria-live': 'polite' });
  const verifyBtn = el('button', { class: 'btn primary lg', type: 'button' }, icon('download'), 'Download and verify');
  const saveSlot = el('div', { class: 'row' });

  const row = (kind, title, detail, extra) => {
    const ic = { pass: 'check', warn: 'alert', fail: 'x', run: 'spinner' }[kind];
    const tag = { pass: ['ok', 'Pass'], warn: ['warn', 'Warning'], fail: ['err', 'Failed'] }[kind];
    return el('li', { class: `check ${kind}` }, icon(ic, kind === 'run' ? 'spin' : ''),
      el('div', {}, el('strong', {}, title, tag ? el('span', { class: `badge ${tag[0]}`, text: tag[1] }) : null), detail ? el('p', { text: detail }) : null, extra || null));
  };
  const put = (slot, node) => { if (slot.node) slot.node.replaceWith(node); else results.append(node); slot.node = node; };

  async function verify() {
    verifyBtn.disabled = true;
    results.replaceChildren();
    saveSlot.replaceChildren();
    const s1 = {}; const s2 = {}; const s3 = {}; const s4 = {};
    put(s1, row('run', 'Downloading from Credify…'));
    let blob;
    try {
      ({ blob } = await fetchBlob(`/public/shares/${encodeURIComponent(token)}/file`));
      put(s1, row('pass', 'Downloaded', `${fmtBytes(blob.size)} received. Credify re-checked its own copy before sending.`));
    } catch (e) {
      put(s1, row('fail', 'Download failed', e.code === 'integrity_check_failed' ? 'Credify refused to serve this file because its stored copy failed an integrity check. Do not rely on it.' : errMsg(e)));
      verifyBtn.disabled = false;
      return;
    }

    let local;
    put(s2, row('run', 'Computing SHA-256 in your browser…'));
    try {
      local = await sha256Hex(await blob.arrayBuffer());
      put(s2, row('pass', 'SHA-256 computed in your browser', 'This hash was calculated on your device, not by the server.', el('span', { class: 'mono', text: local })));
    } catch (e) {
      put(s2, row('fail', 'Could not compute SHA-256', errMsg(e)));
      verifyBtn.disabled = false;
      return;
    }

    const matches = local === d.sha256;
    put(s3, matches
      ? row('pass', 'Matches the hash Credify has on record', 'The file you received is byte-for-byte the file that was stored.')
      : row('fail', 'Does NOT match the hash on record', 'The file differs from what Credify recorded. Do not trust it.', el('span', { class: 'mono', text: `recorded ${d.sha256}` })));

    put(s4, row('run', 'Checking the blockchain…'));
    try {
      const c = await api(`/public/shares/${encodeURIComponent(token)}/chain?hash=${local}`);
      const explorer = c.explorerUrl;
      if (!c.configured) put(s4, row('warn', 'On-chain check unavailable', 'This Credify server has no blockchain configured, so no on-chain comparison was possible.'));
      else if (!c.record.found) put(s4, row('warn', 'No on-chain record for this exact hash', `Nothing is registered on ${c.chainName} for this file. It may simply never have been anchored.`));
      else {
        const link = explorer ? el('a', { href: `${explorer}/address/${c.record.owner}`, target: '_blank', rel: 'noopener noreferrer', class: 'mono', text: c.record.owner }) : el('span', { class: 'mono', text: c.record.owner });
        const when = fmtDate(c.record.anchoredAt * 1000);
        put(s4, c.record.revoked
          ? row('warn', 'On-chain record found, but marked revoked', `Registered ${when} on ${c.chainName}, then revoked by its registrant.`, link)
          : row('pass', 'On-chain record found', `This exact hash was registered on ${c.chainName} at ${when} by the wallet below.`, link));
      }
    } catch (e) {
      put(s4, row('warn', 'Could not check the blockchain', errMsg(e)));
    }

    if (matches) {
      const save = el('button', { class: 'btn', type: 'button' }, icon('download'), `Save ${d.name}`);
      save.addEventListener('click', () => saveBlob(blob, d.name));
      saveSlot.append(save);
    }
    verifyBtn.disabled = false;
  }
  verifyBtn.addEventListener('click', verify);

  const explorer = state.config.chain.explorerUrl;
  body.replaceChildren(
    el('div', { class: 'card form' },
      el('div', { class: 'row' }, icon('file'), el('h1', { text: d.name })),
      el('dl', { class: 'kv' },
        dt('Shared for'), dd(share.label), dt('Type'), dd(`${d.mime} · ${fmtBytes(d.size)}`), dt('Link expires'), dd(`${fmtUntil(share.expiresAt)} · ${fmtDate(share.expiresAt)}`),
        dt('Recorded status'), dd(anchorBadge(d.anchor), d.anchor.txHash && explorer ? el('span', {}, ' ', el('a', { class: 'mono', href: `${explorer}/tx/${d.anchor.txHash}`, target: '_blank', rel: 'noopener noreferrer', text: shortMid(d.anchor.txHash, 10, 6) })) : null),
        dt('SHA-256'), dd(copyLine(d.sha256)), dt('CID'), dd(copyLine(d.cid))),
      el('p', { class: 'muted', text: 'The status above is what Credify recorded. The checks below confirm it independently against the file you download and the blockchain.' }),
      el('div', { class: 'row' }, verifyBtn, saveSlot)),
    results,
    el('div', { class: 'notice' }, icon('info'), el('span', {}, el('strong', { text: 'Integrity, not authenticity. ' }), 'A match shows the file is unchanged since it was registered, and when. It does not prove the document is genuine, or that whoever registered it is a trusted issuer or the person it names. Verify the issuer through a channel you trust.'))
  );
}

boot();
