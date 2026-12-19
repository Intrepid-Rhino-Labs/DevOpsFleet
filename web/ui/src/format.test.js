import { describe, expect, it } from 'vitest';
import { ago, bytes, computeLine, duration, level, load, loadLevel, loadRatios, pct, percent, usage } from './format.js';

describe('format', () => {
  it('computeLine', () => {
    expect(computeLine({ mode: 'container', online: false })).toBe('runs containers');
    expect(computeLine({ mode: 'container', online: true, compute: null })).toBe('runs containers · VM not set up');
    expect(computeLine({ mode: 'both', online: true, compute: { vm: 'running', cpus: 4, memory_gib: 8, boxes: 1 } }))
      .toBe('also runs containers · VM running · 4 CPU · 8 GiB · 1 box');
    expect(computeLine({ mode: 'container', online: true, compute: { vm: 'stopped', boxes: 0 } })).toBe('runs containers · VM stopped · 0 boxes');
  });

  it('usage names a shared unit once', () => {
    expect(usage(8e9, 16e9)).toBe('7.5 / 14.9 GB');
    expect(usage(5e8, 16e9)).toBe('477 MB / 14.9 GB');
    expect(usage(undefined, undefined)).toBe('— / —');
    expect(usage(0, 16e9)).toBe('0 B / 14.9 GB');
  });

  it('bytes', () => {
    expect(bytes(512)).toBe('512 B');
    expect(bytes(1536)).toBe('1.5 KB');
    expect(bytes(17179869184)).toBe('16.0 GB');
    expect(bytes(494332366848)).toBe('460 GB');
    expect(bytes(null)).toBe('—');
  });
  it('percent and pct', () => {
    expect(percent(25, 100)).toBe(25);
    expect(percent(150, 100)).toBe(100);
    expect(percent(1, 0)).toBeNull();
    expect(percent(undefined, 10)).toBeNull();
    expect(pct(33.6)).toBe('34%');
    expect(pct(null)).toBe('—');
  });
  it('duration', () => {
    expect(duration(42)).toBe('42s');
    expect(duration(125)).toBe('2m');
    expect(duration(3 * 3600 + 120)).toBe('3h 2m');
    expect(duration(3 * 86400 + 5 * 3600)).toBe('3d 5h');
    expect(duration(-1)).toBe('—');
    expect(duration(undefined)).toBe('—');
  });
  it('ago', () => {
    expect(ago(1000, 1010)).toBe('just now');
    expect(ago(1000, 1000 + 7200)).toBe('2h 0m ago');
    expect(ago(null)).toBe('—');
  });
  it('load ratio per hardware thread, not capped', () => {
    loadRatios([1.2, 6, 18], 12).forEach((x, i) => expect(x).toBeCloseTo([0.1, 0.5, 1.5][i]));
    expect(loadRatios(null, 12)).toBeNull();
    expect(loadRatios([1, 1], 12)).toBeNull();
    expect(loadRatios([1, null, 1], 12)).toBeNull();
    expect(loadRatios([1, 1, 1], 0)).toBeNull();
    expect(loadRatios([1, 1, 1], undefined)).toBeNull();
    expect([loadLevel(0.5), loadLevel(0.7), loadLevel(1), loadLevel(1.5), loadLevel(null)])
      .toEqual(['ok', 'warn', 'danger', 'danger', 'none']);
  });

  it('load and level', () => {
    expect(load([1, 0.5, 0.25])).toBe('1.00 0.50 0.25');
    expect(load(null)).toBe('—');
    expect([level(10), level(75), level(95), level(null)]).toEqual(['ok', 'warn', 'danger', 'none']);
  });
});
