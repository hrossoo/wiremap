/// Reading the map by its pixels.
///
/// The thing these tests have to catch is a map that is not there, or is there but framed
/// for an area it is not in. Neither shows up in the page's text: the inspector happily
/// lists three devices while the canvas is a black rectangle, which is exactly how an
/// earlier check of this passed while the map was blank.
///
/// Counting painted pixels does not work either. The renderer fills the whole canvas with
/// the background colour before it draws anything, so "how much of it is painted" is
/// always all of it. What tells a drawn map from a blank one is pixels that *differ* from
/// that background, and the box those pixels occupy is what says whether the map is framed
/// sensibly for the space it has.

import type { Page } from '@playwright/test'

export interface Drawn {
  /// How much of the canvas is drawing rather than background, 0 to 1.
  coverage: number
  /// Where the drawing sits, as fractions of the canvas, so the numbers mean the same
  /// thing whatever the device pixel ratio is.
  box: { x: number; y: number; w: number; h: number }
  /// The canvas backing store, in device pixels. A canvas of 300×150 is the giveaway that
  /// the renderer never got told how big it should be.
  canvas: { w: number; h: number }
  empty: boolean
}

/// One reading of the canvas. Prefer `settledDrawn` in tests: the opening fit animates.
export async function readDrawn(page: Page): Promise<Drawn> {
  return await page.evaluate(() => {
    const canvas = document.querySelector('main canvas') as HTMLCanvasElement | null
    if (!canvas) throw new Error('there is no map canvas on the page')
    const ctx = canvas.getContext('2d')
    if (!ctx) throw new Error('the map canvas has no 2d context to read')
    const w = canvas.width
    const h = canvas.height
    const blank = { coverage: 0, box: { x: 0, y: 0, w: 0, h: 0 }, canvas: { w, h }, empty: true }
    if (w < 2 || h < 2) return blank

    const { data } = ctx.getImageData(0, 0, w, h)
    const bg = [10, 12, 17] // #0a0c11, the colour the renderer clears to
    // The translucent boxes around each part of the network are 4.5% alpha, which lands
    // within about 3 of the background. Their outlines, the links and the devices are far
    // brighter than that. 8 keeps everything that reads as drawing and ignores the wash.
    const enough = 8
    let x0 = w
    let y0 = h
    let x1 = -1
    let y1 = -1
    let count = 0
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const i = (y * w + x) * 4
        const d = Math.max(
          Math.abs(data[i] - bg[0]),
          Math.abs(data[i + 1] - bg[1]),
          Math.abs(data[i + 2] - bg[2]),
        )
        if (d <= enough) continue
        count++
        if (x < x0) x0 = x
        if (x > x1) x1 = x
        if (y < y0) y0 = y
        if (y > y1) y1 = y
      }
    }
    if (x1 < 0) return blank
    return {
      coverage: count / (w * h),
      box: { x: x0 / w, y: y0 / h, w: (x1 - x0 + 1) / w, h: (y1 - y0 + 1) / h },
      canvas: { w, h },
      empty: false,
    }
  })
}

/// Whether two readings frame the drawing in the same place.
export function sameBox(a: Drawn, b: Drawn, tolerance = 0.02): boolean {
  return (
    Math.abs(a.box.x - b.box.x) <= tolerance &&
    Math.abs(a.box.y - b.box.y) <= tolerance &&
    Math.abs(a.box.w - b.box.w) <= tolerance &&
    Math.abs(a.box.h - b.box.h) <= tolerance
  )
}

/// Reads the canvas until it stops changing.
///
/// The first fit is animated and the window's measured size settles on a short delay, so a
/// single reading can easily catch the map mid-move and compare two different moments.
/// Two readings that agree is the signal that it has come to rest.
export async function settledDrawn(page: Page, timeout = 15_000): Promise<Drawn> {
  const deadline = Date.now() + timeout
  let last = await readDrawn(page)
  while (Date.now() < deadline) {
    await page.waitForTimeout(200)
    const next = await readDrawn(page)
    // An empty canvas is not "settled": it is the failure this suite was written for, so
    // it is given the whole timeout to turn into a map before being reported as empty.
    if (!next.empty && !last.empty && sameBox(last, next, 0.004)) return next
    last = next
  }
  return last
}
