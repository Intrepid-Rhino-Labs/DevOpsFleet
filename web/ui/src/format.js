// Display helpers for the fleet table. Every function returns '—' for missing data.
const DASH = '—';
const ok = v => v !== null && v !== undefined && !Number.isNaN(v);

export function bytes(n) {
  if (!ok(n)) return DASH;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)} ${units[i]}`;
}

// "21.8 / 59.6 GB": used and total, with the unit once when they share it, so the line fits under its bar.
export function usage(used, total) {
  const [u, t] = [bytes(used), bytes(total)];
  const [n, unit] = u.split(' ');
  return unit && t.endsWith(` ${unit}`) ? `${n} / ${t}` : `${u} / ${t}`;
}

export function percent(used, total) {
  if (!ok(used) || !ok(total) || total <= 0) return null;
  return Math.min(100, Math.max(0, (100 * used) / total));
}

export function pct(p) {
  return ok(p) ? `${Math.round(p)}%` : DASH;
}

export function duration(seconds) {
  if (!ok(seconds) || seconds < 0) return DASH;
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m`;
  return `${Math.floor(seconds)}s`;
}

export function ago(epochSeconds, now = Date.now() / 1000) {
  if (!ok(epochSeconds)) return DASH;
  const s = now - epochSeconds;
  return s < 45 ? 'just now' : `${duration(s)} ago`;
}

export function load(l) {
  return Array.isArray(l) && l.length === 3 ? l.map(x => x.toFixed(2)).join(' ') : DASH;
}

// Load per hardware thread for the 1, 5 and 15-minute averages: 1.0 is full capacity, above 1.0
// means work is queuing for a CPU (not capped).
export function loadRatios(l, threads) {
  return Array.isArray(l) && l.length === 3 && l.every(ok) && threads > 0 ? l.map(x => x / threads) : null;
}

// green under 0.7, amber under 1.0, red from 1.0 (more runnable threads than hardware threads)
export function loadLevel(r) {
  if (!ok(r)) return 'none';
  return r >= 1 ? 'danger' : r >= 0.7 ? 'warn' : 'ok';
}

// green under 70%, amber under 90%, red above
export function level(p) {
  if (!ok(p)) return 'none';
  return p >= 90 ? 'danger' : p >= 70 ? 'warn' : 'ok';
}

// One line about a Mac that isn't native: its VM, from the compute block its /status reports, or that it shares only its
// terminals, and to its owner whether they can be opened now.
export function computeLine(m) {
  if (m.mode === 'terminals') {
    return m.mine && m.online && !m.fterm ? 'Fleet Terminal only · turned off on the Mac' : 'Fleet Terminal only';
  }
  const what = m.mode === 'both' ? 'also runs containers' : 'runs containers';
  const c = m.compute;
  if (!m.online) return what;
  if (!c || !c.vm) return `${what} · VM not set up`;
  const parts = [what, `VM ${c.vm}`];
  if (c.cpus) parts.push(`${c.cpus} CPU`);
  if (c.memory_gib) parts.push(`${c.memory_gib} GiB`);
  if (Number.isInteger(c.boxes)) parts.push(`${c.boxes} ${c.boxes === 1 ? 'box' : 'boxes'}`);
  return parts.join(' · ');
}
