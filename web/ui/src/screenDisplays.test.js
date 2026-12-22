import { describe, expect, it } from 'vitest';
import { focusOn, layoutDisplays } from './screenDisplays.js';

// Juddson's Mac, as its agent reported it on 2026-12-22: a Dell either side of a Retina laptop.
const THREE = [
  { id: 1, x: 0, y: 0, width: 1512, height: 982, main: true },
  { id: 2, x: -2560, y: -247, width: 2560, height: 1440 },
  { id: 3, x: 1512, y: -259, width: 2560, height: 1440 },
];

describe('layoutDisplays', () => {
  it('places the displays when the picture is their span at 1 pixel per point', () => {
    // span: 6632 wide (-2560 to 4072), 1452 high (-259 to 1193)
    expect(layoutDisplays(THREE, 6632, 1452)).toEqual([
      { n: 1, id: 2, main: false, x: 0, y: 12, w: 2560, h: 1440 },
      { n: 2, id: 1, main: true, x: 2560, y: 259, w: 1512, h: 982 },
      { n: 3, id: 3, main: false, x: 4072, y: 0, w: 2560, h: 1440 },
    ]);
  });

  it('and at 2 pixels per point', () => {
    const l = layoutDisplays(THREE, 13264, 2904);
    expect(l.map(d => [d.n, d.x, d.y, d.w, d.h])).toEqual([[1, 0, 24, 5120, 2880], [2, 5120, 518, 3024, 1964], [3, 8144, 0, 5120, 2880]]);
  });

  it("gives up when no single scale fits, so the page shows no bar", () => {
    expect(layoutDisplays(THREE, 6632, 2000)).toBeNull();
    expect(layoutDisplays(THREE, 1512, 982)).toBeNull(); // only the main display
    expect(layoutDisplays([], 100, 100)).toBeNull();
    expect(layoutDisplays(undefined, 100, 100)).toBeNull();
    expect(layoutDisplays(THREE, 0, 0)).toBeNull();
  });

  it('allows for rounding', () => {
    expect(layoutDisplays(THREE, 6633, 1452)).not.toBeNull();
  });

  it('handles one display', () => {
    expect(layoutDisplays([THREE[0]], 3024, 1964)).toEqual([{ n: 1, id: 1, main: true, x: 0, y: 0, w: 3024, h: 1964 }]);
  });
});

describe('focusOn', () => {
  it('fills a phone with one display and centres it', () => {
    const [left, laptop] = layoutDisplays(THREE, 6632, 1452);
    // a 390 × 600 view: the whole picture fits 390 wide, so 1 CSS pixel is 17 picture pixels
    const f = focusOn(left, 390, 600, 6632, 1452, 8);
    const s = (390 / 6632) * f.zoom;
    expect(f.zoom).toBeCloseTo(6632 / 2560, 5); // width-bound
    expect(left.w * s).toBeCloseTo(390, 5);
    expect(f.scrollLeft).toBeCloseTo(0, 5);
    // the display's middle lands in the view's middle, vertically
    const boxH = Math.max(600, 1452 * s);
    expect((boxH - 1452 * s) / 2 + (left.y + left.h / 2) * s - f.scrollTop).toBeCloseTo(300, 5);

    const g = focusOn(laptop, 390, 600, 6632, 1452, 8);
    expect(g.zoom).toBeCloseTo(6632 / 1512, 5);
    expect(g.scrollLeft).toBeCloseTo(2560 * (390 / 1512), 5);
  });

  it('stops at the zoom limit, and never zooms out past the whole picture', () => {
    expect(focusOn({ x: 0, y: 0, w: 10, h: 10 }, 390, 600, 6632, 1452, 8).zoom).toBe(8);
    expect(focusOn({ x: 0, y: 0, w: 6632, h: 1452 }, 390, 600, 6632, 1452, 8)).toEqual({ zoom: 1, scrollLeft: 0, scrollTop: 0 });
  });
});
