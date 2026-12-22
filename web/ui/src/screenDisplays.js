// Where each of a Mac's displays sits in the picture its screen share sends.
//
// The agent's /display lists each active display's place and size in points, in macOS's shared coordinates,
// and its size in pixels. Screen Sharing sends one picture of all of them; how it lays them out isn't
// documented. Each rule below is one way it could, and a rule counts only if it gives exactly the picture's
// size. If no rule does, or two that do disagree about where the displays are, there's no layout: the page
// shows no display bar, and zoom and pan still work.
//
// Seen on 2026-12-22, a Retina laptop (1512 x 982 points, 3024 x 1964 pixels) as the main display, with a
// 2560 x 1440 display at 1 pixel per point:
//   to its right, at (1512, 0):        a 5584 x 1964 picture
//   to its left, at (-2560, -247):     a 5584 x 2211 picture
// Both fit pixelsFromMain: each display at its own pixel size, its offset from the main display's nearest
// edge counted in its own pixels.

const SLACK = 2; // pixels, for rounding

const scaleOf = d => (d.pixel_width > 0 && d.width > 0 ? d.pixel_width / d.width : null);

// Every display drawn at k pixels per point.
const uniform = k => ds => ds.map(d => ({ d, x: d.x * k, y: d.y * k, w: d.width * k, h: d.height * k }));

// Along one axis: where a display starting at p (size n points, s pixels per point) begins, in pixels, when
// the main display runs from m0 to m1 in points and is mPx pixels long.
function edgeOffset(p, n, s, m0, m1, mPx) {
  if (p >= m1) return mPx + (p - m1) * s; // past the main display's far edge
  if (p + n <= m0) return -(m0 - p) * s; // before its near edge
  return (p - m0) * s; // alongside it
}

function pixelsFromMain(ds) {
  const m = ds.find(d => d.main) || ds[0];
  return ds.map(d => {
    const s = scaleOf(d);
    return {
      d, w: d.pixel_width, h: d.pixel_height,
      x: d === m ? 0 : edgeOffset(d.x, d.width, s, m.x, m.x + m.width, m.pixel_width),
      y: d === m ? 0 : edgeOffset(d.y, d.height, s, m.y, m.y + m.height, m.pixel_height),
    };
  });
}

// Scales are whole steps (1 or 2 pixels per point, or a display's own), never one fitted to the picture: a
// fitted scale always matches the width, and nearly matches the height of the wrong layout.
function rules(ds) {
  const scales = new Set([1, 2]);
  const out = [];
  if (ds.every(d => scaleOf(d))) {
    for (const d of ds) scales.add(scaleOf(d));
    out.push(pixelsFromMain);
  }
  return [...[...scales].map(uniform), ...out];
}

// The rects moved so the picture's top left is 0,0, if they fill exactly fbW x fbH.
function fit(rects, fbW, fbH) {
  const left = Math.min(...rects.map(r => r.x));
  const top = Math.min(...rects.map(r => r.y));
  const w = Math.max(...rects.map(r => r.x + r.w)) - left;
  const h = Math.max(...rects.map(r => r.y + r.h)) - top;
  if (Math.abs(w - fbW) > SLACK || Math.abs(h - fbH) > SLACK) return null;
  return rects.map(r => ({ ...r, x: r.x - left, y: r.y - top }));
}

const same = (a, b) => a.every((r, i) => ['x', 'y', 'w', 'h'].every(k => Math.abs(r[k] - b[i][k]) <= SLACK));

// displays: [{id, x, y, width, height, pixel_width, pixel_height, main}]. fbW, fbH: the picture's size.
// Returns [{n, id, main, x, y, w, h}] in the picture's pixels, numbered left to right, or null.
export function layoutDisplays(displays, fbW, fbH) {
  if (!Array.isArray(displays) || !displays.length || !(fbW > 0) || !(fbH > 0)) return null;
  if (!displays.every(d => d.width > 0 && d.height > 0)) return null;
  const ds = [...displays].sort((a, b) => a.x - b.x || a.y - b.y);
  const fits = rules(ds).map(r => fit(r(ds), fbW, fbH)).filter(Boolean);
  if (!fits.length || !fits.every(f => same(f, fits[0]))) return null;
  return fits[0].map((r, i) => ({ n: i + 1, id: r.d.id, main: !!r.d.main, x: r.x, y: r.y, w: r.w, h: r.h }));
}

// The zoom and scroll that fill a view (viewW × viewH) with one display, given the whole picture (fbW × fbH)
// fits the view at zoom 1 and sits centred in the zoomed box (noVNC centres its canvas).
export function focusOn(rect, viewW, viewH, fbW, fbH, maxZoom) {
  const fit = Math.min(viewW / fbW, viewH / fbH);
  const zoom = Math.max(1, Math.min(maxZoom, viewW / (rect.w * fit), viewH / (rect.h * fit)));
  const s = fit * zoom; // CSS pixels per picture pixel
  const boxW = Math.max(viewW, fbW * s);
  const boxH = Math.max(viewH, fbH * s);
  const offX = (boxW - fbW * s) / 2;
  const offY = (boxH - fbH * s) / 2;
  return {
    zoom,
    scrollLeft: Math.max(0, offX + rect.x * s - (viewW - rect.w * s) / 2),
    scrollTop: Math.max(0, offY + rect.y * s - (viewH - rect.h * s) / 2),
  };
}
