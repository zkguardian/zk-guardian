import asyncio
from playwright.async_api import async_playwright
URL='file:///home/claude/zkg-app/dist/index.html#pilot'
async def main():
    async with async_playwright() as p:
        cam = await p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox','--use-fake-ui-for-media-stream','--use-fake-device-for-media-stream','--use-file-for-fake-video-capture=/tmp/jc2.y4m'])
        c = await cam.new_context(viewport={'width': 320, 'height': 760}, device_scale_factor=2, permissions=['camera'])
        o = await c.new_page(); await o.goto(URL); await o.wait_for_selector('body[data-store]', state='attached')
        await o.click('button[data-p="role-owner"]')
        await o.locator('#join0').scroll_into_view_if_needed()
        await o.evaluate("(() => { const g = CanvasRenderingContext2D.prototype.getImageData; const t0 = Date.now(); CanvasRenderingContext2D.prototype.getImageData = function(...a) { const d = g.apply(this, a); if (Date.now() - t0 < 4000) d.data.fill(128); return d; }; })()")
        await o.click('button[data-scan="join0"]')
        await o.wait_for_timeout(1500); await o.screenshot(path='/home/claude/vid/shots/o_scanning.png'); print('captured', await o.evaluate("({s: !!document.querySelector('.scanner'), v: document.querySelector('#join0').value.slice(0,10), e: document.querySelector('.err')?.innerText})"))
        for t in range(0):
            await o.wait_for_timeout(120)
            on = await o.evaluate("(() => { const v = document.querySelector('.scanner video'); return v ? v.currentTime : -1 })()")
            if on > 2.7:
                await o.screenshot(path='/home/claude/vid/shots/o_scanning.png'); print('captured at', on); break
        await cam.close()
asyncio.run(main())
