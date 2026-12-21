import asyncio, subprocess
from playwright.async_api import async_playwright
URL = 'file:///home/claude/zkg-app/dist/index.html'
S = '/home/claude/vid/shots/'
CH = '/usr/bin/google-chrome'

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path=CH, args=['--no-sandbox'])
        async def phone(br=b, perms=None):
            c = await br.new_context(viewport={'width': 390, 'height': 844}, device_scale_factor=2, permissions=perms or [])
            pg = await c.new_page(); await pg.goto(URL + '#pilot'); await pg.wait_for_selector('body[data-store]', state='attached')
            return pg
        names = ['Mom', 'Dad', 'Sam', 'Ana', 'Leo']
        gs = []
        for n in names:
            g = await phone(); await g.click('button[data-p="role-guardian"]'); await g.fill('#gname', n); await g.click('button[data-p="g-create"]'); gs.append(g)
        # Shot: Mom's guardian screen with her join QR showing.
        await gs[0].click('button[data-qr="jc"]')
        await gs[0].locator('#jc-qr').scroll_into_view_if_needed(); await gs[0].evaluate('window.scrollBy(0, 120)')
        await gs[0].screenshot(path=S + 'g_qr.png')
        await gs[0].locator('#jc-qr').screenshot(path='/tmp/jc_qr.png')
        joins = [await g.input_value('#jc') for g in gs]
        # Owner on a camera phone: setup screen, then the scanner, then the filled box.
        subprocess.run(['ffmpeg', '-loglevel', 'error', '-y', '-loop', '1', '-i', '/tmp/jc_qr.png', '-t', '4', '-r', '10', '-vf',
                        'scale=600:600:force_original_aspect_ratio=decrease,pad=1280:720:(ow-iw)/2:(oh-ih)/2:0xe8e4dc,format=yuv420p', '/tmp/jc.y4m'], check=True)
        cam = await p.chromium.launch(executable_path=CH, args=['--no-sandbox', '--use-fake-ui-for-media-stream', '--use-fake-device-for-media-stream',
                                                                 '--use-file-for-fake-video-capture=/tmp/jc.y4m'])
        o2 = await phone(cam, ['camera'])
        await o2.click('button[data-p="role-owner"]'); await o2.fill('#olabel', 'Maya')
        await o2.screenshot(path=S + 'o_setup.png')
        await o2.locator('#join0').scroll_into_view_if_needed(); await o2.evaluate('window.scrollBy(0, 200)')
        await o2.click('button[data-scan="join0"]'); await o2.wait_for_timeout(600)
        await o2.screenshot(path=S + 'o_scanning.png')
        await o2.wait_for_function("document.querySelector('#join0').value.startsWith('ZKG1-')", timeout=20000)
        await o2.wait_for_timeout(300); await o2.evaluate('window.scrollTo(0, 0)')
        await o2.locator('#join0').scroll_into_view_if_needed(); await o2.evaluate('window.scrollBy(0, 150)')
        await o2.screenshot(path=S + 'o_scanned.png')
        await cam.close()
        # Full setup and recovery on the main browser (codes pasted).
        o = await phone(); await o.click('button[data-p="role-owner"]'); await o.fill('#olabel', 'Maya')
        for i, j in enumerate(joins): await o.fill(f'#join{i}', j)
        await o.uncheck('#odelay'); await o.click('button[data-p="owner-create"]'); await o.wait_for_selector('.pp')
        await o.fill('#ppcheck', (await o.inner_text('.pp')).strip()); await o.click('button[data-p="owner-confirm"]'); await o.wait_for_selector('#inv0')
        await o.screenshot(path=S + 'o_done.png')
        phrase = (await o.inner_text('.pp')).strip()
        for i, g in enumerate(gs):
            await g.fill('#inv', await o.input_value(f'#inv{i}')); await g.click('button[data-p="g-accept"]')
        ph = await phone(); await ph.click('button[data-p="role-phone"]'); await ph.click('button[data-p="p-start"]')
        for k in (0, 2, 4):
            g = gs[k]
            await g.click('button[data-p="g-chal"][data-i="0"]'); ch = await g.input_value('#ch0')
            await ph.fill('#chal', ch); await ph.fill('#pph', phrase); await ph.click('button[data-p="p-chal"]'); await ph.wait_for_selector('#pr', timeout=20000)
            await g.fill('#proof', await ph.input_value('#pr')); await g.click('button[data-p="g-proof"]'); await g.wait_for_selector('#sh', timeout=20000)
            if k == 0:
                await g.locator('#sh').scroll_into_view_if_needed(); await g.evaluate('window.scrollBy(0, 160)')
                await g.screenshot(path=S + 'g_release.png')
            await ph.fill('#share', await g.input_value('#sh')); await ph.click('button[data-p="p-share"]')
        await ph.click('button[data-p="p-rebuild"]'); await ph.wait_for_selector('.result', timeout=20000)
        await ph.locator('.result').scroll_into_view_if_needed(); await ph.evaluate('window.scrollBy(0, 200)')
        await ph.screenshot(path=S + 'p_recovered.png')
        print('ok', (await ph.inner_text('.result'))[:60])
        await b.close()
asyncio.run(main())
