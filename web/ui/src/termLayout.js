// The terminal page's saved layout: a list of tabs, each a tree of split panes.
// A tree is {pane: id} or {split: 'row'|'col', ratio, a, b}.

export const ID_RE = /^[a-z0-9]{1,16}$/;

export function leaves(node, out = []) {
  if (!node) return out;
  if (node.pane) out.push(node.pane);
  else { leaves(node.a, out); leaves(node.b, out); }
  return out;
}

export function replaceNode(node, id, fn) {
  if (!node) return node;
  if (node.pane) return node.pane === id ? fn(node) : node;
  return { ...node, a: replaceNode(node.a, id, fn), b: replaceNode(node.b, id, fn) };
}

export function removeFromTree(node, id) {
  if (!node || (node.pane && node.pane === id)) return null;
  if (node.pane) return node;
  const a = removeFromTree(node.a, id), b = removeFromTree(node.b, id);
  if (!a) return b;
  if (!b) return a;
  return { ...node, a, b };
}

export function validTree(node, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 16) return false;
  if ('pane' in node) return typeof node.pane === 'string' && ID_RE.test(node.pane);
  return (node.split === 'row' || node.split === 'col') && typeof node.ratio === 'number'
    && validTree(node.a, depth + 1) && validTree(node.b, depth + 1);
}

// The tabs in a saved layout. A layout saved before tabs has one tree, which becomes one tab. With live (the
// session ids running on the Mac), panes whose session has ended are left out, and so are tabs left empty.
// A pane that shows up twice keeps only its first place.
export function readTabs(layout, live = null) {
  let trees = [];
  if (Array.isArray(layout?.tabs) && layout.tabs.length <= 64 && layout.tabs.every(t => validTree(t))) trees = layout.tabs;
  else if (validTree(layout?.tree)) trees = [layout.tree];
  const seen = new Set();
  return trees
    .map(tree => leaves(tree).reduce((node, id) => {
      const drop = (live && !live.has(id)) || seen.has(id);
      seen.add(id);
      return drop ? removeFromTree(node, id) : node;
    }, tree))
    .filter(Boolean);
}

// Which tab holds a pane, or -1.
export function tabOf(tabs, id) {
  return tabs.findIndex(tree => leaves(tree).includes(id));
}

// The layout to save. tree is the open tab's tree, for a terminal page from before tabs.
export function layoutToSave(tabs, active, focus, titles) {
  const ids = tabs.flatMap(tree => leaves(tree));
  return {
    tabs,
    active,
    tree: tabs[active] || null,
    focus,
    sessions: ids.map(id => ({ id, title: titles(id) })),
    updated: Date.now(),
  };
}
