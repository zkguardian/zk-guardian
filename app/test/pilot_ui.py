# pilot_ui.py - 7 separate browser profiles (owner, 5 guardians, new phone)
# run the real-phones pilot end to end by copying codes between them.
import asyncio
from playwright.async_api import async_playwright
URL = 'file:///home/claude/zkg-app/dist/index.html#pilot'
async def page(b):
    ctx = await b.new_context(viewport={'width': 390, 'height': 844})
    pg = await ctx.new_page()
    errs = []
    pg.on('pageerror', lambda e: errs.append(str(e)))
    await pg.goto(URL); await pg.wait_for_selector('button[data-p="role-owner"]')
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
        phrase = (await owner.inner_text('.pp')).strip()
        addrs = await owner.eval_on_selector_all('.accts .mono', 'els => els.map(e => e.title)')
        invites = [await code(owner, f'#inv{i}') for i in range(5)]
        for (g, _), inv in zip(gs, invites):
            await g.fill('#inv', inv); await g.click('button[data-p="g-accept"]')
        held = [await g.locator('text=Maya\'s wallet').count() for g, _ in gs]
        await owner.screenshot(path='/tmp/pilot_owner.png', full_page=True)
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
        survives = await gs[1][0].locator("text=Maya's wallet").count()
        w = await phone.evaluate('document.documentElement.scrollWidth')
        print('held', held, '| recovered:', 'Recovered' in txt, txt[-30:].strip(), '| addresses match:', got == addrs and len(got) == 3,
              '| guardian survives reload:', survives > 0, '| phone width', w,
              '| errors', oe + pe + sum([e for _, e in gs], []))
        await b.close()
asyncio.run(main())
