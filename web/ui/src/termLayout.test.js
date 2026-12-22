import { describe, expect, it } from 'vitest';
import { layoutToSave, leaves, readTabs, tabOf } from './termLayout.js';

const split = (a, b) => ({ split: 'row', ratio: 0.5, a, b });
const p = id => ({ pane: id });

describe('readTabs', () => {
  it('reads a layout saved before tabs as one tab', () => {
    expect(readTabs({ tree: split(p('a1'), p('b2')) })).toEqual([split(p('a1'), p('b2'))]);
  });
  it('reads tabs', () => {
    expect(readTabs({ tabs: [p('a1'), split(p('b2'), p('c3'))], tree: p('zz') })).toEqual([p('a1'), split(p('b2'), p('c3'))]);
  });
  it('has no tabs for nothing saved, or something broken', () => {
    expect(readTabs({})).toEqual([]);
    expect(readTabs(null)).toEqual([]);
    expect(readTabs({ tabs: [p('a1'), { pane: '../x' }] })).toEqual([]);
    expect(readTabs({ tabs: 'x', tree: { split: 'up' } })).toEqual([]);
  });
  it('leaves out ended sessions, and tabs left empty', () => {
    const tabs = readTabs({ tabs: [p('a1'), split(p('b2'), p('c3'))] }, new Set(['c3']));
    expect(tabs).toEqual([p('c3')]);
  });
  it('keeps a pane only in its first place', () => {
    expect(readTabs({ tabs: [p('a1'), split(p('a1'), p('b2'))] })).toEqual([p('a1'), p('b2')]);
  });
});

describe('tabOf and layoutToSave', () => {
  const tabs = [p('a1'), split(p('b2'), p('c3'))];
  it('finds the tab that holds a pane', () => {
    expect([tabOf(tabs, 'a1'), tabOf(tabs, 'c3'), tabOf(tabs, 'zz')]).toEqual([0, 1, -1]);
  });
  it('saves every tab, and the open one as tree for older pages', () => {
    const saved = layoutToSave(tabs, 1, 'c3', id => `t-${id}`);
    expect(saved.tabs).toBe(tabs);
    expect(saved.tree).toBe(tabs[1]);
    expect(saved.active).toBe(1);
    expect(saved.sessions).toEqual(['a1', 'b2', 'c3'].map(id => ({ id, title: `t-${id}` })));
    expect(leaves(saved.tree)).toEqual(['b2', 'c3']);
  });
  it('saves no tree when there are no tabs', () => {
    expect(layoutToSave([], 0, null, () => '').tree).toBeNull();
  });
});
