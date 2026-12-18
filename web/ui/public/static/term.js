'use strict';

const machine = location.pathname.split('/')[1];
const wsBase = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/${machine}/ws`;
const ID_RE = /^[a-z0-9]{1,16}$/;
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
let tree = null; // {pane: id} | {split: 'row'|'col', ratio, a, b}
let focusedId = null;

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
    this.term.onData(d => this.sendRaw(enc.encode(d)));
    this.term.onBinary(d => this.sendRaw(Uint8Array.from(d, c => c.charCodeAt(0) & 255)));
    this.term.onResize(({ cols, rows }) => this.sendRaw(JSON.stringify({ type: 'resize', cols, rows })));
    this.term.textarea.addEventListener('focus', () => focusPane(this.id, false));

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
    if (clean !== this.title) { this.title = clean; save(); }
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

function isAppShortcut(e) {
  if (e.type !== 'keydown' || !e.metaKey) return false;
  const k = e.key.toLowerCase();
  return k === 'd' || k === '[' || k === ']';
}

window.addEventListener('keydown', e => {
  if (!isAppShortcut(e)) return;
  e.preventDefault();
  e.stopPropagation();
  const k = e.key.toLowerCase();
  if (k === 'd') splitFocused(e.shiftKey ? 'col' : 'row');
  else cycleFocus(k === ']' ? 1 : -1);
}, true);

// The same splits for touch screens, which have no ⌘.
document.getElementById('split-right').addEventListener('click', () => splitFocused('row'));
document.getElementById('split-down').addEventListener('click', () => splitFocused('col'));

// ---------- layout tree ----------

function leaves(node, out = []) {
  if (!node) return out;
  if (node.pane) out.push(node.pane);
  else { leaves(node.a, out); leaves(node.b, out); }
  return out;
}

function replaceNode(node, id, fn) {
  if (!node) return node;
  if (node.pane) return node.pane === id ? fn(node) : node;
  return { ...node, a: replaceNode(node.a, id, fn), b: replaceNode(node.b, id, fn) };
}

function removeFromTree(node, id) {
  if (!node || (node.pane && node.pane === id)) return null;
  if (node.pane) return node;
  const a = removeFromTree(node.a, id), b = removeFromTree(node.b, id);
  if (!a) return b;
  if (!b) return a;
  return { ...node, a, b };
}

function validTree(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 16) return false;
  if ('pane' in node) return typeof node.pane === 'string' && ID_RE.test(node.pane);
  return (node.split === 'row' || node.split === 'col') && typeof node.ratio === 'number'
    && validTree(node.a, depth + 1) && validTree(node.b, depth + 1);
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
  const root = build(tree);
  root.style.flex = '1 1 0';
  workspace.replaceChildren(root);
  requestAnimationFrame(() => panes.forEach(p => p.refit()));
}

function updateHeader() {
  const p = panes.get(focusedId);
  const t = p ? (p.liveTitle || p.title || 'shell') : 'No sessions';
  titleEl.textContent = t;
  document.title = `${p ? cleanTitle(t) || 'shell' : 'fleet'} · ${machineName}`;
}

function focusPane(id, moveFocus = true) {
  if (!panes.has(id)) return;
  if (focusedId !== id) {
    focusedId = id;
    panes.forEach(p => p.el.classList.toggle('focused', p.id === id));
    updateHeader();
    save();
  }
  if (moveFocus) panes.get(id).term.focus();
}

function cycleFocus(step) {
  const ids = leaves(tree);
  if (ids.length < 2) return;
  const i = ids.indexOf(focusedId);
  focusPane(ids[(i + step + ids.length) % ids.length]);
}

// ---------- actions ----------

// Without an id, starts a new session; with one, opens that existing session.
function addFirstPane(id) {
  const create = !id;
  id = id || newId();
  panes.set(id, new Pane(id, '', create));
  tree = { pane: id };
  render();
  focusPane(id);
  save();
}

function splitFocused(dir, id) {
  if (!tree) return addFirstPane(id);
  const target = focusedId || leaves(tree)[0];
  const create = !id;
  id = id || newId();
  panes.set(id, new Pane(id, '', create));
  tree = replaceNode(tree, target, node => ({ split: dir, ratio: 0.5, a: node, b: { pane: id } }));
  render();
  focusPane(id);
  save();
}

function removePane(id) {
  const p = panes.get(id);
  if (!p) return;
  const order = leaves(tree);
  p.dispose();
  panes.delete(id);
  tree = removeFromTree(tree, id);
  render();
  if (focusedId === id) {
    focusedId = null;
    const rest = leaves(tree);
    if (rest.length) focusPane(rest[Math.max(0, order.indexOf(id) - 1)] ?? rest[0]);
    else updateHeader();
  }
  save();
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
    const sessions = leaves(tree).map(id => ({ id, title: panes.get(id)?.title || '' }));
    await fetch(`/api/layout/${machine}`, {
      method: 'PUT',
      // The relay refuses a write without it: a page on another site can't send it.
      headers: { 'Content-Type': 'application/json', 'X-Fleet-Request': '1' },
      body: JSON.stringify({ tree, focus: focusedId, sessions, updated: Date.now() }),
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

  // A pane whose session has ended (terminated from the dashboard, or fleet-web restarted)
  // would start a new shell under the old id on reconnect, so drop it from the layout.
  let restored = validTree(layout.tree) ? layout.tree : null;
  if (restored && live) {
    for (const id of leaves(restored)) if (!live.has(id)) restored = removeFromTree(restored, id);
  }

  if (restored) {
    tree = restored;
    const titles = Object.fromEntries((layout.sessions || []).map(s => [s.id, s.title]));
    for (const id of leaves(tree)) panes.set(id, new Pane(id, titles[id] || ''));
    render();
    focusPane(panes.has(layout.focus) ? layout.focus : leaves(tree)[0]);
    if (fresh) splitFocused('row');
    else if (wanted && !panes.has(wanted)) splitFocused('row', wanted);
    else if (wanted) focusPane(wanted);
    if (restored !== layout.tree) save();
  } else if (fresh || wanted || !live || live.size === 0) {
    addFirstPane(fresh || !wanted ? undefined : wanted);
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
