/// The map is either there or it is not, and only pixels can say which.
///
/// Every check in this file stands for a bug that shipped past a green unit suite:
///
///  - the canvas that stayed black until the session was reloaded, on two machines
///  - the map framed for an area it was not in, because the saved pane sizes arrived
///    after the map had already decided how to frame itself
///  - the map squeezed to nothing by pane sizes saved on a larger screen, which made it
///    stop drawing altogether — the black rectangle again, this time saved to disk

import { expect, test } from './engine'
import { addCapture, createSession, openSession } from './flows'
import { sameBox, settledDrawn } from './pixels'

test('a capture added to an open session draws the map without a reload', async ({ page, engine }) => {
  await page.goto(engine.url)
  await createSession(page, 'black screen')
  await addCapture(page, 'basic-lan.pcap')

  const drawn = await settledDrawn(page)

  // 300×150 is the size a canvas has when nothing ever told it how big to be, which is
  // what happened when the renderer was built before its element existed.
  expect(drawn.canvas.w, 'the canvas never got measured').toBeGreaterThan(500)
  expect(
    drawn.empty,
    'the canvas is nothing but background colour — this is the black screen that a reload used to fix',
  ).toBe(false)
  // Something the size of a network, not a stray pixel.
  expect(drawn.box.w).toBeGreaterThan(0.2)
  expect(drawn.box.h).toBeGreaterThan(0.1)
})

test('reopening a session frames the map for the area it is actually in', async ({ page, engine }) => {
  await page.goto(engine.url)
  await createSession(page, 'framing')
  await addCapture(page, 'mixed-devices.pcap')

  // This session is given pane sizes far from the built-in ones, because without them
  // there is nothing here to get wrong: a session with no sizes of its own opens at the
  // sizes the map is already framed for. The bug this guards against is the map being
  // framed before the saved sizes have arrived, and then never refitted.
  for (const label of ['the details panel', 'the traffic strip']) {
    const divider = page.getByRole('separator', { name: label })
    await divider.focus()
    const grow = label === 'the details panel' ? 'Shift+ArrowLeft' : 'Shift+ArrowUp'
    for (let i = 0; i < 9; i++) await divider.press(grow)
    const stored = page.waitForResponse(
      (r) =>
        /\/sessions\/[^/]+\/layout$/.test(new URL(r.url()).pathname) && r.request().method() === 'PUT',
    )
    await divider.press(grow)
    await stored
  }
  const widened = await page
    .getByRole('separator', { name: 'the details panel' })
    .getAttribute('aria-valuenow')

  // The sizes are fetched as the session opens. Holding that answer back turns a race
  // that is microseconds wide on this machine into one that is reliably visible — which
  // is what it already is over a network.
  await page.route(/\/api\/sessions\/[^/]+\/layout$/, async (route) => {
    if (route.request().method() !== 'GET') return route.continue()
    await new Promise((r) => setTimeout(r, 800))
    await route.continue()
  })

  // Reloading is what makes this a test of opening at all: the window comes back knowing
  // no sizes, so they have to arrive from the engine.
  await page.reload()
  await openSession(page, 'framing')

  // Nothing is measured until those sizes have landed and the map's area is the one it
  // is going to keep.
  await expect(page.getByRole('separator', { name: 'the details panel' })).toHaveAttribute(
    'aria-valuenow',
    widened!,
  )

  const onOpen = await settledDrawn(page)
  expect(onOpen.empty).toBe(false)
  // Framed for the wrong area looks like a drawing crushed into a corner of the canvas,
  // so the absolute span is asserted as well as the agreement below: Fit runs the same
  // code, and two framings being equally wrong would otherwise pass.
  expect(onOpen.box.w, 'the map is crushed into part of the canvas').toBeGreaterThan(0.3)
  expect(onOpen.box.h).toBeGreaterThan(0.15)

  await page.locator('button[title="Fit the whole map in view"]').click()
  const afterFit = await settledDrawn(page)

  expect(
    sameBox(onOpen, afterFit, 0.05),
    `open: box=${JSON.stringify(onOpen.box)} canvas=${JSON.stringify(onOpen.canvas)} | fit: box=${JSON.stringify(afterFit.box)} canvas=${JSON.stringify(afterFit.canvas)}`,
  ).toBe(true)
})

test('pane sizes saved on a big window still leave the map room on a small one', async ({
  page,
  engine,
}) => {
  await page.goto(engine.url)
  await createSession(page, 'squeeze')
  await addCapture(page, 'basic-lan.pcap')

  // Push every divider as far towards the map as it will go. These are real controls, so
  // the keyboard does it: 48px a step, and more steps than any limit allows.
  for (const label of ['the details panel', 'the traffic strip']) {
    const divider = page.getByRole('separator', { name: label })
    await divider.focus()
    const grow = label === 'the details panel' ? 'Shift+ArrowLeft' : 'Shift+ArrowUp'
    for (let i = 0; i < 30; i++) await divider.press(grow)
  }

  // Now open the same session in a window far smaller than the one those sizes were
  // chosen in. The sizes are stored per session, so they come back.
  await page.setViewportSize({ width: 820, height: 600 })
  await page.goto(engine.url)
  await openSession(page, 'squeeze')

  const area = await page.locator('main').boundingBox()
  expect(area, 'the map area is not on the page at all').not.toBeNull()
  expect(area!.width, 'the map has been squeezed below its floor').toBeGreaterThanOrEqual(320)
  expect(area!.height, 'the map has been squeezed below its floor').toBeGreaterThanOrEqual(200)

  const drawn = await settledDrawn(page)
  expect(drawn.empty, 'the map has room but stopped drawing itself').toBe(false)
})
