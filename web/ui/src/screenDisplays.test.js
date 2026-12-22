import { describe, expect, it } from 'vitest';
import { focusOn, layoutDisplays } from './screenDisplays.js';

// Juddson's Mac, as its agent reported it on 2026-12-22: a Dell either side of a Retina laptop.
const LAPTOP = { id: 1, x: 0, y: 0, width: 1512, height: 982, pixel_width: 3024, pixel_height: 1964, main: true };
const THREE = [
  LAPTOP,
  { id: 2, x: -2560, y: -247, width: 2560, height: 1440, pixel_width: 2560, pixel_height: 1440 },
  { id: 3, x: 1512, y: -259, width: 2560, height: 1440, pixel_width: 2560, pixel_height: 1440 },
];
// A 2560 x 1440 virtual display beside the laptop, as macOS sent it on 2026-12-22.
const fake = (x, y) => ({ id: 5, x, y, width: 2560, height: 1440, pixel_width: 2560, pixel_height: 1440 });
const SEEN = [LAPTOP, fake(1512, 0)]; // a 5584 x 1964 picture

describe('layoutDisplays', () => {
  it('places a Retina laptop and a plain display the way macOS sent them', () => {
    expect(layoutDisplays(SEEN, 5584, 1964)).toEqual([
      { n: 1, id: 1, main: true, x: 0, y: 0, w: 3024, h: 1964 },
      { n: 2, id: 5, main: false, x: 3024, y: 0, w: 2560, h: 1440 },
    ]);
  });

  it('and to its left, a little higher', () => {
    // a 5584 x 2211 picture
    expect(layoutDisplays([LAPTOP, fake(-2560, -247)], 5584, 2211)).toEqual([
      { n: 1, id: 5, main: false, x: 0, y: 0, w: 2560, h: 1440 },
      { n: 2, id: 1, main: true, x: 2560, y: 247, w: 3024, h: 1964 },
    ]);
  });

  it('predicts the three displays with their real pixels: 8144 x 2223', () => {
    const real = THREE;
    expect(layoutDisplays(real, 8144, 2223).map(d => [d.n, d.x, d.y, d.w, d.h])).toEqual([
      [1, 0, 12, 2560, 1440], [2, 2560, 259, 3024, 1964], [3, 5584, 0, 2560, 1440],
    ]);
  });

  it("doesn't take a near-fit for a fit", () => {
    // one scale of 1.371 turns the 4072 x 1440 points into 5584 x 1975: 11 pixels off, so no
    expect(layoutDisplays(SEEN.map(({ pixel_width, pixel_height, ...d }) => d), 5584, 1964)).toBeNull();
  });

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

  it('allows 2 pixels for rounding, and no more', () => {
    expect(layoutDisplays(THREE, 6633, 1452)).not.toBeNull();
    expect(layoutDisplays(THREE, 6640, 1452)).toBeNull();
  });

  it('places a display below the main one, counting its offsets in its own pixels', () => {
    // predicted, not yet seen: 3524 x 3404
    expect(layoutDisplays([LAPTOP, fake(-500, 982)], 3524, 3404)).toEqual([
      { n: 1, id: 5, main: false, x: 0, y: 1964, w: 2560, h: 1440 },
      { n: 2, id: 1, main: true, x: 500, y: 0, w: 3024, h: 1964 },
    ]);
  });

  it('handles one display, at points or pixels', () => {
    expect(layoutDisplays([LAPTOP], 3024, 1964)).toEqual([{ n: 1, id: 1, main: true, x: 0, y: 0, w: 3024, h: 1964 }]);
    expect(layoutDisplays([LAPTOP], 1512, 982)).toEqual([{ n: 1, id: 1, main: true, x: 0, y: 0, w: 1512, h: 982 }]);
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
