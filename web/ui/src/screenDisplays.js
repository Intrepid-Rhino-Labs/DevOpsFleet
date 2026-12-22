// Where each of a Mac's displays sits in the picture its screen share sends.
//
// The agent's /display lists each active display's place and size in points, in macOS's shared coordinates.
// Screen Sharing sends one picture of all of them. Whether it draws that picture at 1 pixel per point, 2, or
// something else isn't documented, so this checks: if one scale turns the displays' combined span into the
// picture's size, in both directions, the layout is that span at that scale. If not, it returns null and the
// page shows no display bar; zoom and pan still work.

const TOLERANCE = 0.01; // 1%, for rounding

// displays: [{id, x, y, width, height, main}]. fbW, fbH: the picture's size in pixels.
// Returns [{n, id, main, x, y, w, h}] in the picture's pixels, numbered left to right, or null.
export function layoutDisplays(displays, fbW, fbH) {
  if (!Array.isArray(displays) || !displays.length || !(fbW > 0) || !(fbH > 0)) return null;
  const left = Math.min(...displays.map(d => d.x));
  const top = Math.min(...displays.map(d => d.y));
  const spanW = Math.max(...displays.map(d => d.x + d.width)) - left;
  const spanH = Math.max(...displays.map(d => d.y + d.height)) - top;
  if (!(spanW > 0) || !(spanH > 0)) return null;
  const sx = fbW / spanW;
  const sy = fbH / spanH;
  if (Math.abs(sx - sy) > TOLERANCE * Math.max(sx, sy)) return null;
  return [...displays]
    .sort((a, b) => a.x - b.x || a.y - b.y)
    .map((d, i) => ({
      n: i + 1, id: d.id, main: !!d.main,
      x: (d.x - left) * sx, y: (d.y - top) * sy, w: d.width * sx, h: d.height * sy,
    }));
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
