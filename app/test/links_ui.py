# Invite-by-link flow: guardians send join links, the owner taps them, invites go back as links.
import asyncio, os
from playwright.async_api import async_playwright
HERE = os.path.dirname(os.path.abspath(__file__))
URL = 'file://' + os.path.join(HERE, '..', 'dist', 'index.html')

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox'])
        async def phone():
            c = await b.new_context(viewport={'width': 390, 'height': 844})
            pg = await c.new_page(); errs = []
            pg.on('pageerror', lambda e: errs.append(str(e)))
            return pg, errs
        async def open_link(pg, link):
            await pg.goto('about:blank'); await pg.goto(link)
            await pg.wait_for_selector('body[data-store]', state='attached'); await pg.wait_for_timeout(300)
        gs = []
        for i in range(5):
            pg, errs = await phone()
            await open_link(pg, URL + '#pilot/guardian')
            await pg.fill('#gname', f'G{i+1}'); await pg.click('button[data-p="g-create"]')
            gs.append((pg, errs))
        owner, oerrs = await phone()
        await open_link(owner, URL + '#pilot/owner')
        guardian_btn = await owner.locator('button[data-sharelink="guardian"]').count()
        for i, (pg, _) in enumerate(gs):
            code = await pg.input_value('#jc')
            await open_link(owner, URL + '#pilot/code/' + code)
        filled = [bool(await owner.input_value(f'#join{i}')) for i in range(5)]
        note = await owner.locator('.result').first.inner_text()
        clean_url = owner.url.endswith('#pilot')
        await owner.fill('#olabel', 'Maya'); await owner.click('button[data-p="owner-create"]')
        await owner.fill('#ppcheck', (await owner.inner_text('.pp')).strip()); await owner.click('button[data-p="owner-confirm"]')
        invites = [await owner.input_value(f'#inv{i}') for i in range(5)]
        accepted = 0
        for i, (pg, _) in enumerate(gs):
            await open_link(pg, URL + '#pilot/code/' + invites[i])
            pre = await pg.input_value('#inv')
            await pg.click('button[data-p="g-accept"]')
            accepted += (pre == invites[i]) and await pg.locator("text=Maya's wallet").count() > 0
        draft_cleared = await owner.evaluate("localStorage.getItem('zkg.pilot.draft.v1')") is None
        errors = oerrs + [e for _, es in gs for e in es]
        print('guardian link button:', guardian_btn == 1, '| join boxes filled by links:', filled, '|', note,
              '| url cleaned:', clean_url, '| invites accepted via links:', accepted, '/ 5 | draft cleared:', draft_cleared, '| errors', errors)
        await b.close()
asyncio.run(main())
