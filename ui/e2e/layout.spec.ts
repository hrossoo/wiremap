/// Arranging the window, and whether the arrangement survives.
///
/// Dragging a session to a new place looked like it worked and saved nothing. The reason
/// was that a captured pointer is released the moment the element holding it is moved in
/// the document, which is precisely what a reorder does — so the drag never ended and the
/// request that writes the order never went out. Nothing short of a real pointer in a real
/// browser can see that, which is why this is here rather than in a unit test.

import { expect, test } from './engine'
import { backToSessions, createSession, openSession, sessionOrder, waitForSessionList } from './flows'

test('a session dragged to a new place is still there after a reload', async ({ page, engine }) => {
  await page.goto(engine.url)
  for (const name of ['alpha', 'bravo', 'charlie']) {
    await createSession(page, name)
    await backToSessions(page)
  }

  await waitForSessionList(page, 3)
  const before = await sessionOrder(page)

  const handles = page.locator('button[aria-label^="Move "]')
  const from = await handles.nth(0).boundingBox()
  const to = await handles.nth(2).boundingBox()
  expect(from).not.toBeNull()
  expect(to).not.toBeNull()

  // The new order is written to the engine when the drag ends; the reload below must not
  // get there first.
  const stored = page
    .waitForResponse(
      (r) => new URL(r.url()).pathname.endsWith('/session-order') && r.request().method() === 'PUT',
      { timeout: 10_000 },
    )
    .catch(() => {
      // This is the shape the original bug had, so it is worth naming rather than
      // leaving as a bare timeout: the pointer was captured by a card, the card was
      // moved, the capture was silently lost, the drag never ended and nothing was sent.
      throw new Error('the drag rearranged the list on screen but never told the engine about it')
    })

  const midX = from!.x + from!.width / 2
  await page.mouse.move(midX, from!.y + from!.height / 2)
  await page.mouse.down()
  // Moved in steps: one jump is not a drag, and the slots are worked out as the pointer
  // travels.
  const steps = 8
  for (let i = 1; i <= steps; i++) {
    const y = from!.y + from!.height / 2 + ((to!.y - from!.y) * i) / steps
    await page.mouse.move(midX, y)
  }
  // Let go away from the handle, over the body of the card. A person dragging by a
  // 44-pixel grip drifts off it, and it matters here: released with the pointer still
  // over the handle, the handle hears the release by plain hit-testing whether or not it
  // still holds the pointer — so a drag that had quietly lost its grip would look fine.
  // Which place the card lands in is decided by distance to the centre of a slot, and
  // the centre is to the left of the handle, so this does not change where it goes.
  const endY = from!.y + from!.height / 2 + (to!.y - from!.y)
  await page.mouse.move(midX - 150, endY)
  await page.mouse.up()

  await stored

  const moved = await sessionOrder(page)
  expect(moved, 'dragging the first session down changed nothing on screen').not.toEqual(before)
  expect(moved, 'the dragged session did not end up last').toEqual([before[1], before[2], before[0]])

  // The part that was broken: the order was on screen but never written down.
  await page.reload()
  await waitForSessionList(page, 3)
  expect(await sessionOrder(page), 'the new order was shown but never saved').toEqual(moved)
})

test('a pane dragged to a new size is still that size after a reload', async ({ page, engine }) => {
  await page.goto(engine.url)
  await createSession(page, 'panes')

  const divider = page.getByRole('separator', { name: 'the details panel' })
  await divider.focus()
  const started = Number(await divider.getAttribute('aria-valuenow'))
  for (let i = 0; i < 3; i++) await divider.press('Shift+ArrowLeft')
  // The size is applied at once and written to the engine in the background, so the last
  // change has to be seen landing before the page is thrown away. Reloading over the top
  // of it tests nothing but the race.
  const stored = page
    .waitForResponse(
      (r) =>
        /\/sessions\/[^/]+\/layout$/.test(new URL(r.url()).pathname) && r.request().method() === 'PUT',
      { timeout: 10_000 },
    )
    .catch(() => {
      throw new Error('the panel was resized on screen but the new size was never sent to the engine')
    })
  await divider.press('Shift+ArrowLeft')
  await stored

  const widened = Number(await divider.getAttribute('aria-valuenow'))
  expect(widened, 'the arrow keys did not resize the panel').toBeGreaterThan(started)

  // A reload comes back to the session list, so the session is opened again: the sizes
  // are stored per session and travel with it, not with the window.
  await page.reload()
  await openSession(page, 'panes')
  await expect(page.getByRole('separator', { name: 'the details panel' })).toBeVisible()
  expect(
    Number(await page.getByRole('separator', { name: 'the details panel' }).getAttribute('aria-valuenow')),
    'the size was applied but never saved',
  ).toBe(widened)
})
