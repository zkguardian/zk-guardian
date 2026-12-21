# Human-factor features in the browser: practice, check-ins, guardian backup and restore.
import asyncio, os
from playwright.async_api import async_playwright
HERE = os.path.dirname(os.path.abspath(__file__))
URL = 'file://' + os.path.join(HERE, '..', 'dist', 'index.html') + '#pilot'

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox'])
        errs = []
        async def phone():
            c = await b.new_context(viewport={'width': 390, 'height': 844}, accept_downloads=True)
            pg = await c.new_page(); pg.on('pageerror', lambda e: errs.append(str(e)))
            await pg.goto(URL); await pg.wait_for_selector('body[data-store]', state='attached')
            return pg
        gs = []
        for n in ['Mom', 'Dad', 'Sam', 'Ana', 'Leo']:
            g = await phone(); await g.click('button[data-p="role-guardian"]'); await g.fill('#gname', n); await g.click('button[data-p="g-create"]'); gs.append(g)
        o = await phone(); await o.click('button[data-p="role-owner"]'); await o.fill('#olabel', 'Maya')
        for i, g in enumerate(gs): await o.fill(f'#join{i}', await g.input_value('#jc'))
        await o.uncheck('#odelay'); await o.click('button[data-p="owner-create"]'); await o.wait_for_selector('.pp')
        phrase = (await o.inner_text('.pp')).strip()
        await o.fill('#ppcheck', phrase); await o.click('button[data-p="owner-confirm"]'); await o.wait_for_selector('#inv0')
        for i, g in enumerate(gs): await g.fill('#inv', await o.input_value(f'#inv{i}')); await g.click('button[data-p="g-accept"]')
        await o.click('button[data-p="owner-finish"]')
        # Owner practice
        ready0 = 'Recovery readiness: 0 of 3' in await o.inner_text('body')
        await o.fill('#practice', phrase); await o.click('button[data-p="owner-practice"]')
        prac_ok = 'Correct.' in await o.inner_text('body')
        ready1 = 'Recovery readiness: 1 of 3' in await o.inner_text('body')
        await o.fill('#practice', 'abandon ability able about above absent'); await o.click('button[data-p="owner-practice"]')
        prac_bad = 'do not match' in await o.inner_text('body')
        # Check-in from Ana
        await gs[3].click('button[data-p="g-alive"][data-i="0"]'); alive = await gs[3].input_value('#al0')
        await o.fill('#alive', alive); await o.click('button[data-p="owner-alive"]')
        checked = 'checked in' in await o.locator('.cklist').nth(1).inner_text()
        # Practice from a fresh phone with Sam's challenge
        ph = await phone(); await ph.click('button[data-p="role-phone"]')
        await gs[2].click('button[data-p="g-chal"][data-i="0"]'); ch = await gs[2].input_value('#ch0')
        await ph.fill('#pchal', ch); await ph.fill('#ppr', phrase); await ph.click('button[data-p="p-practice"]')
        await ph.wait_for_selector('.result', timeout=20000)
        phone_prac = "match Maya's wallet" in await ph.inner_text('.result')
        # Guardian backup, then restore on a brand-new phone
        async with gs[0].expect_download() as dl: await gs[0].click('button[data-p="g-backup"]')
        d = await dl.value; path = '/tmp/zkg_backup_test.json'; await d.save_as(path)
        code = (await gs[0].locator('.result .pp').inner_text()).strip()
        newp = await phone(); await newp.click('button[data-p="role-guardian"]')
        await newp.set_input_files('#gfile', path); await newp.fill('#gcode', code); await newp.click('button[data-p="g-restore"]')
        await newp.wait_for_selector("text=Maya's wallet", timeout=20000)
        restored = await newp.locator("text=Maya's wallet").count() > 0
        print('readiness 0 then 1 of 3:', ready0, ready1, '| owner practice ok/bad:', prac_ok, prac_bad, '| check-in recorded:', checked, '| phone practice:', phone_prac,
              '| backup restored on new phone:', restored, '| errors', errs)
        await b.close()
asyncio.run(main())
