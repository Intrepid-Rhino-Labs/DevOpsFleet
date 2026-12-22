'use strict';

const machine = location.pathname.split('/')[1];
const wsBase = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/${machine}/ws`;
const T = window.fleetTerm; // src/term-mobile.js: layout helpers and the phone's key bar
const { ID_RE, leaves, replaceNode, removeFromTree, tabOf } = T;
const enc = new TextEncoder();

const workspace = document.getElementById('workspace');
const titleEl = document.getElementById('title');
const machineEl = document.getElementById('machine');
// The Mac's name as given on the dashboard, shown once the machine list arrives (its id if that fails).
let machineName = machine;
machineEl.title = machine;

function showMachineName(label) {
  machineName = label || machine;
  machineEl.textContent = machineName;
  updateHeader();
}

const panes = new Map();
const tabs = []; // one tree each: {pane: id} | {split: 'row'|'col', ratio, a, b}
let active = 0; // the open tab
let focusedId = null;
const tabsEl = document.getElementById('tabs');

// A phone shows one pane at a time, and lists every pane as a tab. It never splits.
const phoneQuery = matchMedia('(pointer: coarse) and (max-width: 820px)');
let phone = phoneQuery.matches;
document.body.classList.toggle('phone', phone);
phoneQuery.addEventListener('change', e => {
  phone = e.matches;
  document.body.classList.toggle('phone', phone);
  render();
  if (focusedId) focusPane(focusedId, false);
});

// The keys an iPhone keyboard lacks, shown above it while a terminal has focus.
const ctrl = new T.StickyCtrl(state => keyBar.showCtrl(state));
const keyBar = T.createKeyBar(document, {
  ctrl,
  send: name => {
    const p = panes.get(focusedId);
    if (p) p.sendRaw(enc.encode(T.keyData(name, p.term.modes.applicationCursorKeysMode)));
  },
  paste: async () => {
    const p = panes.get(focusedId);
    if (!p) return;
    try {
      p.term.paste(await navigator.clipboard.readText());
    } catch {
      p.showNote('Paste needs clipboard access: allow it, or long-press in the terminal');
    }
  },
});
document.body.append(keyBar.bar);
T.followKeyboard(document.documentElement);

const THEME = {
  background: '#0d1117', foreground: '#dbe2ec', cursor: '#5eead4', cursorAccent: '#0d1117',
  selectionBackground: 'rgba(94, 234, 212, 0.25)',
  black: '#1b2230', red: '#f87171', green: '#34d399', yellow: '#fbbf24', blue: '#60a5fa',
  magenta: '#c084fc', cyan: '#5eead4', white: '#dbe2ec',
  brightBlack: '#4b5667', brightRed: '#fca5a5', brightGreen: '#6ee7b7', brightYellow: '#fde68a',
  brightBlue: '#93c5fd', brightMagenta: '#d8b4fe', brightCyan: '#99f6e4', brightWhite: '#ffffff',
};

const newId = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), b => (b % 36).toString(36)).join('');
// Claude Code prefixes its title with a spinner glyph; keep it live on screen but not in saved names.
const cleanTitle = t => t.replace(/^[^\p{L}\p{N}]+/u, '').trim();

class Pane {
  // create: this pane starts a new session (the server refuses unknown ids otherwise).
  constructor(id, title = '', create = false) {
    this.create = create;
    this.id = id;
    this.title = title;
    this.retry = 0;
    this.disposed = false;

    this.el = document.createElement('section');
    this.el.className = 'pane';
    const bar = document.createElement('div');
    bar.className = 'pane-bar';
    this.titleEl = document.createElement('span');
    this.titleEl.className = 'pane-title';
    const close = document.createElement('button');
    close.className = 'pane-close';
    close.title = 'End this session';
    close.textContent = '×';
    close.addEventListener('click', e => { e.stopPropagation(); killPane(this.id); });
    bar.append(this.titleEl, close);
    this.body = document.createElement('div');
    this.body.className = 'pane-body';
    this.status = document.createElement('div');
    this.status.className = 'pane-status';
    this.body.append(this.status);
    this.el.append(bar, this.body);
    this.el.addEventListener('pointerdown', () => focusPane(this.id)); // a tap too, not only a mouse

    this.term = new Terminal({
      fontFamily: '"SF Mono", ui-monospace, Menlo, Monaco, monospace',
      fontSize: 13, lineHeight: 1.15, cursorBlink: true, theme: THEME,
      macOptionIsMeta: true, macOptionClickForcesSelection: true, scrollback: 1000,
    });
    this.fit = new FitAddon.FitAddon();
    this.term.loadAddon(this.fit);
    this.term.loadAddon(new WebLinksAddon.WebLinksAddon());
    this.term.open(this.body);
    this.term.attachCustomKeyEventHandler(e => !isAppShortcut(e));
    // Programs that do their own selection (Claude Code) copy with OSC 52; see src/osc52.js.
    this.term.parser.registerOscHandler(52, data => {
      window.fleetClipboard?.handleOsc52(data, {
        focused: this.id === focusedId && document.hasFocus(),
        fallback: text => this.offerCopy(text),
      });
      return true;
    });
    this.term.onData(d => this.sendRaw(enc.encode(ctrl.apply(d))));
    this.term.onBinary(d => this.sendRaw(Uint8Array.from(d, c => c.charCodeAt(0) & 255)));
    this.term.onResize(({ cols, rows }) => this.sendRaw(JSON.stringify({ type: 'resize', cols, rows })));
    // No capital letters or corrections from iOS in commands.
    for (const [k, v] of [['autocapitalize', 'off'], ['autocorrect', 'off'], ['spellcheck', 'false']]) this.term.textarea.setAttribute(k, v);
    this.term.textarea.addEventListener('focus', () => { focusPane(this.id, false); showKeys(); });
    this.term.textarea.addEventListener('blur', () => setTimeout(showKeys));

    new ResizeObserver(() => this.refit()).observe(this.body);
    this.renderTitle();
    this.connect();
  }

  // The browser refused a clipboard write that didn't follow a click or key press: one click copies it.
  offerCopy(text) {
    this.copyBtn?.remove();
    const btn = document.createElement('button');
    btn.className = 'pane-copy';
    btn.textContent = `Copy ${text.length} characters`;
    btn.addEventListener('click', async e => {
      e.stopPropagation();
      try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied'; } catch { btn.textContent = 'Copy failed'; }
      setTimeout(() => btn.remove(), 1200);
    });
    this.titleEl.after(btn);
    this.copyBtn = btn;
    setTimeout(() => { if (this.copyBtn === btn) btn.remove(); }, 30000);
  }

  // A short message over the pane, such as a paste that wasn't allowed.
  showNote(text) {
    this.showStatus(text);
    setTimeout(() => { if (this.status.textContent === text) this.showStatus(''); }, 3000);
  }

  refit() {
    if (!this.disposed && this.body.clientWidth > 0) this.fit.fit();
  }

  connect() {
    clearTimeout(this.timer);
    this.ws = new WebSocket(`${wsBase}?session=${this.id}${this.create ? '&create=1' : ''}`);
    this.ws.binaryType = 'arraybuffer';
    this.ws.onopen = () => {
      this.retry = 0;
      this.create = false; // the session exists now; if it ends, a reconnect must not recreate it
      this.showStatus('');
      // The server replays recent output, then the program repaints at our size.
      this.term.reset();
      this.refit();
      this.sendRaw(JSON.stringify({ type: 'resize', cols: this.term.cols, rows: this.term.rows }));
    };
    this.ws.onmessage = ev => {
      if (typeof ev.data !== 'string') return this.term.write(new Uint8Array(ev.data));
      const msg = JSON.parse(ev.data);
      if (msg.type === 'title') this.setTitle(msg.title);
    };
    this.ws.onclose = ev => {
      if (this.disposed) return;
      // 1000 means the shell exited; anything else is a dropped connection.
      if (ev.code === 1000) return removePane(this.id);
      this.reconnectLater();
    };
  }

  reconnectLater() {
    const delay = Math.min(1000 * 2 ** this.retry++, 10000);
    this.showStatus('Reconnecting…');
    this.timer = setTimeout(() => this.connect(), delay);
  }

  reconnectNow() {
    if (this.ws && this.ws.readyState > WebSocket.OPEN && !this.disposed) { this.retry = 0; this.connect(); }
  }

  sendRaw(data) {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(data);
  }

  showStatus(text) {
    this.status.textContent = text;
    this.status.classList.toggle('show', !!text);
  }

  setTitle(raw) {
    this.liveTitle = raw;
    const clean = cleanTitle(raw);
    this.renderTitle();
    if (clean !== this.title) {
      this.title = clean;
      if (!tabsEl.hidden) renderTabs();
      save();
    }
  }

  renderTitle() {
    this.titleEl.textContent = this.liveTitle || this.title || 'shell';
    if (this.id === focusedId) updateHeader();
  }

  dispose() {
    this.disposed = true;
    clearTimeout(this.timer);
    this.ws?.close();
    this.term.dispose();
    this.el.remove();
  }
}

// The page's own shortcuts. Browsers keep ⌘T and ⌘W for themselves, so a new tab is ⌃⇧T and tabs are ⌘1 to ⌘9.
function shortcut(e) {
  if (e.type !== 'keydown') return null;
  if (e.ctrlKey && e.shiftKey && !e.metaKey && e.code === 'KeyT') return { tab: 'new' };
  if (!e.metaKey || e.ctrlKey) return null;
  const k = e.key.toLowerCase();
  if (k === 'd') return { split: e.shiftKey ? 'col' : 'row' };
  if (k === '[' || k === ']') return { cycle: k === ']' ? 1 : -1 };
  if (/^Digit[1-9]$/.test(e.code) && !e.shiftKey && !e.altKey) return { tab: Number(e.code.slice(5)) - 1 };
  return null;
}
const isAppShortcut = e => shortcut(e) !== null;

window.addEventListener('keydown', e => {
  const s = shortcut(e);
  if (!s) return;
  e.preventDefault();
  e.stopPropagation();
  if (s.split) splitFocused(s.split);
  else if (s.cycle) cycleFocus(s.cycle);
  else if (s.tab === 'new') newTab();
  else if (s.tab < tabs.length) openTab(s.tab);
}, true);

// The same for touch screens, which have no ⌘.
document.getElementById('split-right').addEventListener('click', () => splitFocused('row'));
document.getElementById('split-down').addEventListener('click', () => splitFocused('col'));
document.getElementById('new-tab').addEventListener('click', () => newTab());

// The key bar shows on a phone while one of its terminals has focus.
function showKeys() {
  const ta = document.activeElement;
  keyBar.bar.hidden = !(phone && ta && [...panes.values()].some(p => p.term.textarea === ta));
}

// ---------- rendering ----------

function build(node) {
  if (node.pane) return panes.get(node.pane).el;
  const box = document.createElement('div');
  box.className = `split ${node.split}`;
  const a = build(node.a), b = build(node.b);
  const divider = document.createElement('div');
  divider.className = 'divider';
  const apply = r => { a.style.flex = `${r} 1 0`; b.style.flex = `${1 - r} 1 0`; };
  apply(node.ratio);
  divider.addEventListener('pointerdown', e => {
    e.preventDefault();
    divider.setPointerCapture(e.pointerId);
    divider.classList.add('dragging');
    const rect = box.getBoundingClientRect();
    const move = ev => {
      const r = node.split === 'row' ? (ev.clientX - rect.left) / rect.width : (ev.clientY - rect.top) / rect.height;
      node.ratio = Math.min(0.9, Math.max(0.1, r));
      apply(node.ratio);
    };
    const up = () => {
      divider.classList.remove('dragging');
      divider.removeEventListener('pointermove', move);
      divider.removeEventListener('pointerup', up);
      save();
    };
    divider.addEventListener('pointermove', move);
    divider.addEventListener('pointerup', up);
  });
  box.append(a, divider, b);
  return box;
}

function render() {
  const tree = tabs[active];
  renderTabs();
  if (!tree) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    const p = document.createElement('p');
    p.textContent = 'No open sessions on this machine.';
    const btn = document.createElement('button');
    btn.className = 'btn primary';
    btn.textContent = 'New session';
    btn.addEventListener('click', () => { addFirstPane(); });
    empty.append(p, btn);
    workspace.replaceChildren(empty);
    updateHeader();
    return;
  }
  const shown = phone ? panes.get(focusedId) || panes.get(leaves(tree)[0]) : null;
  const root = shown ? shown.el : build(tree);
  root.style.flex = '1 1 0';
  workspace.replaceChildren(root);
  requestAnimationFrame(() => panes.forEach(p => p.refit()));
}

// The tab strip: on a Mac, the tabs, once there are two; on a phone, every pane.
function renderTabs() {
  const items = phone
    ? tabs.flatMap(tree => leaves(tree)).map(id => ({ label: paneLabel(id), selected: id === focusedId, open: () => focusPane(id) }))
    : tabs.map((tree, i) => ({ label: tabLabel(tree), selected: i === active, open: () => openTab(i) }));
  const list = document.createElement('div');
  list.className = 'tab-list';
  list.setAttribute('role', 'tablist');
  list.setAttribute('aria-label', phone ? 'Sessions' : 'Tabs');
  items.forEach((t, i) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'tab';
    b.setAttribute('role', 'tab');
    b.setAttribute('aria-selected', String(t.selected));
    b.tabIndex = t.selected ? 0 : -1;
    b.textContent = t.label;
    b.title = phone ? t.label : `${t.label} (⌘${i + 1})`;
    b.addEventListener('click', t.open);
    list.append(b);
  });
  list.addEventListener('keydown', e => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const bs = [...list.children];
    const next = bs[(bs.indexOf(document.activeElement) + step + bs.length) % bs.length];
    next?.focus();
    next?.click();
  });
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'tab-close';
  close.textContent = '×';
  close.title = phone ? 'End this session' : 'Close this tab and end its sessions';
  close.setAttribute('aria-label', close.title);
  close.addEventListener('click', () => (phone ? killPane(focusedId) : closeTab(active)));
  tabsEl.replaceChildren(list, ...(items.length ? [close] : []));
  tabsEl.hidden = !phone && tabs.length < 2;
  list.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
}

const paneLabel = id => cleanTitle(panes.get(id)?.liveTitle || panes.get(id)?.title || '') || 'shell';
function tabLabel(tree) {
  const ids = leaves(tree);
  const id = ids.includes(focusedId) ? focusedId : ids[0];
  return paneLabel(id) + (ids.length > 1 ? ` +${ids.length - 1}` : '');
}

function updateHeader() {
  const p = panes.get(focusedId);
  const t = p ? (p.liveTitle || p.title || 'shell') : 'No sessions';
  titleEl.textContent = t;
  document.title = `${p ? cleanTitle(t) || 'shell' : 'fleet'} · ${machineName}`;
}

function focusPane(id, moveFocus = true) {
  if (!panes.has(id)) return;
  const tab = tabOf(tabs, id);
  const moved = tab !== active;
  if (focusedId !== id || moved) {
    focusedId = id;
    active = tab;
    lastFocus[tab] = id;
    panes.forEach(p => p.el.classList.toggle('focused', p.id === id));
    if (moved || phone) render();
    else renderTabs();
    updateHeader();
    save();
  }
  if (moveFocus) panes.get(id).term.focus();
}

// Opens a tab, at the pane last used in it.
function openTab(i) {
  const ids = leaves(tabs[i]);
  if (!ids.length) return;
  focusPane(ids.includes(lastFocus[i]) ? lastFocus[i] : ids[0]);
}
const lastFocus = [];

function cycleFocus(step) {
  const ids = leaves(tabs[active]);
  if (ids.length < 2) return;
  const i = ids.indexOf(focusedId);
  focusPane(ids[(i + step + ids.length) % ids.length]);
}

// ---------- actions ----------

// A new tab. Without an id, it starts a new session; with one, it opens that existing session.
function newTab(id) {
  const create = !id;
  id = id || newId();
  panes.set(id, new Pane(id, '', create));
  tabs.push({ pane: id });
  focusPane(id);
  render();
  save();
}
const addFirstPane = newTab;

// Splits the focused pane. A phone opens a new tab instead.
function splitFocused(dir, id) {
  if (!tabs.length || phone) return newTab(id);
  const target = focusedId || leaves(tabs[active])[0];
  const create = !id;
  id = id || newId();
  panes.set(id, new Pane(id, '', create));
  tabs[active] = replaceNode(tabs[active], target, node => ({ split: dir, ratio: 0.5, a: node, b: { pane: id } }));
  render();
  focusPane(id);
  save();
}

function removePane(id) {
  const p = panes.get(id);
  const t = tabOf(tabs, id);
  if (!p || t < 0) return;
  const order = tabs.flatMap(tree => leaves(tree));
  p.dispose();
  panes.delete(id);
  tabs[t] = removeFromTree(tabs[t], id);
  if (!tabs[t]) {
    tabs.splice(t, 1);
    lastFocus.splice(t, 1);
    if (active > t || active >= tabs.length) active = Math.max(0, active - 1);
  }
  if (focusedId === id) {
    focusedId = null;
    const near = leaves(tabs[active]);
    const prev = order.slice(0, order.indexOf(id)).reverse().find(x => near.includes(x));
    if (near.length) focusPane(prev ?? near[0]);
  }
  render();
  updateHeader();
  save();
}

// Closes a tab, ending each of its sessions, after asking.
function closeTab(i) {
  const ids = leaves(tabs[i]);
  if (!ids.length) return;
  const what = ids.length === 1 ? `"${paneLabel(ids[0])}"` : `this tab's ${ids.length} sessions`;
  if (!confirm(`End ${what}? Anything running in ${ids.length === 1 ? 'it' : 'them'} will be stopped.`)) return;
  for (const id of ids) {
    new WebSocket(`${wsBase}?session=${id}&action=kill`);
    removePane(id);
  }
}

function killPane(id) {
  const p = panes.get(id);
  if (!p || !confirm(`End "${p.title || 'shell'}"? Anything running in it will be stopped.`)) return;
  new WebSocket(`${wsBase}?session=${id}&action=kill`);
  removePane(id);
}

// ---------- persistence ----------

let saveTimer;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(async () => {
    const body = T.layoutToSave(tabs, active, focusedId, id => panes.get(id)?.title || '');
    await fetch(`/api/layout/${machine}`, {
      method: 'PUT',
      // The relay refuses a write without it: a page on another site can't send it.
      headers: { 'Content-Type': 'application/json', 'X-Fleet-Request': '1' },
      body: JSON.stringify(body),
    }).catch(() => {});
  }, 400);
}

// The dashboard links here with #new (start a session) or #s=<id> (open one, which may be
// running on the Mac without a pane in the saved layout).
function hashRequest() {
  const h = new URLSearchParams(location.hash.slice(1));
  const s = h.get('s');
  return { fresh: h.has('new'), wanted: s && ID_RE.test(s) ? s : null };
}

// Session ids running on the Mac now, or null if that can't be learned.
async function liveSessionIds() {
  try {
    const res = await fetch('/api/machines', { cache: 'no-store' });
    if (!res.ok) { showMachineName(null); return null; }
    const m = (await res.json()).find(x => x.id === machine);
    showMachineName(m && m.label);
    return m && m.online ? new Set(m.sessions.map(s => s.id)) : null;
  } catch {
    showMachineName(null);
    return null;
  }
}

async function init() {
  const { fresh, wanted } = hashRequest();
  let layout = {};
  const [, live] = await Promise.all([
    fetch(`/api/layout/${machine}`).then(async res => { if (res.ok) layout = await res.json(); }).catch(() => {}),
    liveSessionIds(),
  ]);

  // A pane whose session has ended (terminated from the dashboard, or fleet-web restarted) would start a new
  // shell under the old id on reconnect, so it's left out.
  const restored = T.readTabs(layout, live);
  if (restored.length) {
    const titles = Object.fromEntries((layout.sessions || []).map(s => [s.id, s.title]));
    for (const tree of restored) {
      tabs.push(tree);
      for (const id of leaves(tree)) panes.set(id, new Pane(id, titles[id] || ''));
    }
    active = Math.min(Number.isInteger(layout.active) ? layout.active : 0, tabs.length - 1);
    render();
    focusPane(panes.has(layout.focus) ? layout.focus : leaves(tabs[active])[0]);
    if (fresh) splitFocused('row');
    else if (wanted && !panes.has(wanted)) splitFocused('row', wanted);
    else if (wanted) focusPane(wanted);
    save();
  } else if (fresh || wanted || !live || live.size === 0) {
    newTab(fresh || !wanted ? undefined : wanted);
  } else {
    // Sessions are running but none had a pane: show them rather than starting another.
    for (const id of live) splitFocused('row', id);
  }
  history.replaceState(null, '', location.pathname);
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden) panes.forEach(p => p.reconnectNow());
});
window.addEventListener('online', () => panes.forEach(p => p.reconnectNow()));

init();
