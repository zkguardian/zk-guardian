# pilot_ui.py - 7 separate browser profiles (owner, 5 guardians, new phone)
# run the real-phones pilot end to end by copying codes between them.
import asyncio
from playwright.async_api import async_playwright
URL = 'file://' + __import__('os').path.abspath(__import__('os').path.join(__import__('os').path.dirname(__file__), '..', 'dist', 'index.html')) + '#pilot'
OLD = 'file://' + __import__('os').path.abspath(__import__('os').path.join(__import__('os').path.dirname(__file__), 'old_v07.html')) + '#pilot'
async def page(b):
    ctx = await b.new_context(viewport={'width': 390, 'height': 844}, device_scale_factor=3)
    pg = await ctx.new_page()
    errs = []
    pg.on('pageerror', lambda e: errs.append(str(e)))
    await pg.goto(URL); await pg.wait_for_selector('button[data-p="role-owner"]')
    await pg.wait_for_selector('body[data-store]', state='attached')
    return pg, errs
async def code(pg, sel): return await pg.input_value(sel)
async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox'])
        owner, oe = await page(b)
        gs = [await page(b) for _ in range(5)]
        names = ['Mom', 'Best friend', 'Sister', 'Lawyer', 'Brother']
        joins = []
        for (g, _), n in zip(gs, names):
            await g.click('button[data-p="role-guardian"]'); await g.fill('#gname', n); await g.click('button[data-p="g-create"]')
            joins.append(await code(g, '#jc'))
        await owner.click('button[data-p="role-owner"]'); await owner.fill('#olabel', 'Maya')
        await owner.uncheck('#odelay')
        for i, j in enumerate(joins): await owner.fill(f'#join{i}', j)
        await owner.click('button[data-p="owner-create"]'); await owner.wait_for_selector('.pp', timeout=20000)
        # Typing the words back is required before the invites appear.
        inv_hidden = await owner.locator('#inv0').count() == 0
        await owner.fill('#ppcheck', 'abandon ability able about above absent'); await owner.click('button[data-p="owner-confirm"]')
        wrong_refused = await owner.locator('#inv0').count() == 0 and "don't match" in await owner.inner_text('.err')
        await owner.fill('#ppcheck', (await owner.inner_text('.pp')).strip().upper()); await owner.click('button[data-p="owner-confirm"]')
        await owner.wait_for_selector('#inv0')
        print('confirm step: invites hidden until typed back:', inv_hidden, '| wrong words refused:', wrong_refused)
        phrase = (await owner.inner_text('.pp')).strip()
        addrs = await owner.eval_on_selector_all('.accts .mono', 'els => els.map(e => e.title)')
        invites = [await code(owner, f'#inv{i}') for i in range(5)]
        for (g, _), inv in zip(gs, invites):
            await g.fill('#inv', inv); await g.click('button[data-p="g-accept"]')
        held = [await g.locator('text=Maya\'s wallet').count() for g, _ in gs]
        await owner.screenshot(path='/tmp/pilot_owner.png', full_page=True)
        # QR: show the largest code (an INVITE) and film it for the scanner test below.
        await owner.click('button[data-qr="inv0"]')
        await owner.locator('#inv0-qr').screenshot(path='/tmp/qr_inv0.png')
        phone, pe = await page(b)
        await phone.click('button[data-p="role-phone"]'); await phone.click('button[data-p="p-start"]')
        for k in (0, 2, 4):
            g = gs[k][0]
            await g.click('button[data-p="g-chal"][data-i="0"]')
            ch = await code(g, '#ch0')
            await phone.fill('#chal', ch); await phone.fill('#pph', phrase.upper())
            await phone.click('button[data-p="p-chal"]'); await phone.wait_for_selector('#pr', timeout=20000)
            pr = await code(phone, '#pr')
            await g.fill('#proof', pr); await g.click('button[data-p="g-proof"]'); await g.wait_for_selector('#sh', timeout=20000)
            sh = await code(g, '#sh')
            await phone.fill('#share', sh); await phone.click('button[data-p="p-share"]')
        await phone.click('button[data-p="p-rebuild"]'); await phone.wait_for_selector('.result', timeout=20000)
        txt = await phone.inner_text('.result')
        got = await phone.eval_on_selector_all('.accts .mono', 'els => els.map(e => e.title)')
        await phone.screenshot(path='/tmp/pilot_phone.png', full_page=True)
        await gs[0][0].screenshot(path='/tmp/pilot_guardian.png', full_page=True)
        # Reload the guardian page: the piece must survive (localStorage).
        await gs[1][0].reload(); await gs[1][0].click('button[data-p="role-guardian"]')
        await gs[1][0].wait_for_timeout(800)
        survives = await gs[1][0].locator("text=Maya's wallet").count()
        raw = await gs[1][0].evaluate("localStorage.getItem('zkg.pilot.guardian.v1')")
        enc = raw.startswith('ZKGE1:') and 'Maya' not in raw
        mode = await gs[1][0].evaluate('document.body.dataset.store')
        # Migration: a guardian made with the old (plain-storage) build opens in
        # the new build, keeps its piece, and is re-saved encrypted.
        old = await (await b.new_context()).new_page()
        await old.goto(OLD); await old.wait_for_selector('button[data-p="role-owner"]')
        await old.click('button[data-p="role-guardian"]'); await old.fill('#gname', 'Legacy'); await old.click('button[data-p="g-create"]')
        before = await old.evaluate("localStorage.getItem('zkg.pilot.guardian.v1')")
        await old.goto(URL); await old.wait_for_selector('body[data-store]', state='attached'); await old.click('button[data-p="role-guardian"]')
        after = await old.evaluate("localStorage.getItem('zkg.pilot.guardian.v1')")
        migrated = before is not None and not before.startswith('ZKGE1:') and after.startswith('ZKGE1:') and await old.locator('text=Legacy').count() > 0
        w = await phone.evaluate('document.documentElement.scrollWidth')
        print('held', held, '| recovered:', 'Recovered' in txt, txt[-30:].strip(), '| addresses match:', got == addrs and len(got) == 3,
              '| guardian survives reload:', survives > 0, '| stored encrypted:', enc, mode, '| plain migrated:', migrated, '| phone width', w,
              '| errors', oe + pe + sum([e for _, e in gs], []))
        await b.close()
        # Scan that QR with the camera, using a fake camera that shows the screenshot.
        import subprocess
        subprocess.run(['ffmpeg', '-loglevel', 'error', '-y', '-loop', '1', '-i', '/tmp/qr_inv0.png', '-t', '3', '-r', '10',
                        '-vf', 'scale=720:720:force_original_aspect_ratio=decrease,pad=960:720:(ow-iw)/2:(oh-ih)/2:white,format=yuv420p', '/tmp/qr_inv0.y4m'], check=True)
        cam = await p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox', '--use-fake-ui-for-media-stream',
              '--use-fake-device-for-media-stream', '--use-file-for-fake-video-capture=/tmp/qr_inv0.y4m'])
        cx = await cam.new_context(viewport={'width': 390, 'height': 844}, permissions=['camera'])
        sp = await cx.new_page(); await sp.goto(URL); await sp.wait_for_selector('body[data-store]', state='attached')
        await sp.click('button[data-p="role-guardian"]'); await sp.fill('#gname', 'Scanner'); await sp.click('button[data-p="g-create"]')
        await sp.click('button[data-scan="inv"]')
        await sp.wait_for_function("document.querySelector('#inv').value.startsWith('ZKG1-')", timeout=20000)
        scanned = await sp.input_value('#inv')
        print('QR scan of INVITE (%d chars) matches:' % len(invites[0]), scanned == invites[0])
        await cam.close()
asyncio.run(main())
