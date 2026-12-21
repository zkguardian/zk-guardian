# Family mode end to end in the browser: the heir makes their own words, the owner
# names them, the owner goes silent (guardian clocks shifted forward), the heir
# recovers through the 72-hour wait, and an "I'm still here" code closes the path.
import asyncio, os
from playwright.async_api import async_playwright
HERE = os.path.dirname(os.path.abspath(__file__))
URL = 'file://' + os.path.join(HERE, '..', 'dist', 'index.html') + '#pilot'
CLOCK = "(() => { const real = Date.now.bind(Date); Date.now = () => real() + (window.__dt || 0) * 1000; })()"
DAY = 86400

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox'])
        errs = []
        async def phone():
            c = await b.new_context(viewport={'width': 390, 'height': 844})
            await c.add_init_script(CLOCK)
            pg = await c.new_page(); pg.on('pageerror', lambda e: errs.append(str(e)))
            await pg.goto(URL); await pg.wait_for_selector('body[data-store]', state='attached')
            return pg
        async def shift(pg, days): await pg.evaluate(f'window.__dt = {int(days * DAY)}')
        # The heir makes their own words on their own phone.
        heir = await phone(); await heir.click('button[data-p="role-phone"]')
        await heir.fill('#hname', 'Kid'); await heir.click('button[data-p="h-setup"]')
        heir_words = (await heir.locator('.result .pp').inner_text()).strip()
        heir_code = await heir.input_value('#hc')
        gs = []
        for n in ['Mom', 'Dad', 'Sam', 'Ana', 'Leo']:
            g = await phone(); await g.click('button[data-p="role-guardian"]'); await g.fill('#gname', n); await g.click('button[data-p="g-create"]'); gs.append(g)
        o = await phone(); await o.click('button[data-p="role-owner"]'); await o.fill('#olabel', 'Maya')
        for i, g in enumerate(gs): await o.fill(f'#join{i}', await g.input_value('#jc'))
        await o.click('details.codebox summary'); await o.fill('#heir', heir_code); await o.select_option('#hwait', '90')
        await o.uncheck('#odelay'); await o.click('button[data-p="owner-create"]'); await o.wait_for_selector('.pp')
        await o.fill('#ppcheck', (await o.inner_text('.pp')).strip()); await o.click('button[data-p="owner-confirm"]'); await o.wait_for_selector('#inv0')
        for i, g in enumerate(gs): await g.fill('#inv', await o.input_value(f'#inv{i}')); await g.click('button[data-p="g-accept"]')
        await o.click('button[data-p="owner-finish"]')
        family_panel = 'Kid is your heir' in await o.inner_text('body')
        guardian_sees = 'heir: Kid' in await gs[0].inner_text('body')
        # Extras: drill reminder, heir letter, guardian card (no secrets on either), larger text.
        drill_due = "haven't practiced yet" in await o.inner_text('body')
        owner_words = None
        await o.click('button[data-p="owner-letter"]'); await o.wait_for_timeout(300)
        letter = await o.evaluate("document.querySelector('iframe') ? document.querySelector('iframe').srcdoc : ''")
        await gs[0].click('button[data-p="g-card"][data-i="0"]'); await gs[0].wait_for_timeout(300)
        card = await gs[0].evaluate("document.querySelector('iframe') ? document.querySelector('iframe').srcdoc : ''")
        letter_ok = 'For Kid' in letter and 'Mom' in letter and heir_words not in letter and '90 days' in letter
        card_ok = "Maya's wallet" in card and 'Held by <b>Mom</b>' in card and 'ZKG1-' not in card
        await o.click('#bigtext'); big = await o.evaluate("document.body.classList.contains('big')")
        # Too early: the heir path is closed.
        await gs[0].click('button[data-p="g-hchal"][data-i="0"]')
        early_refused = 'active recently' in await gs[0].inner_text('.err')
        # The owner goes silent for 100 days (guardian clocks move forward).
        for g in gs: await shift(g, 100)
        await shift(heir, 100)
        await heir.click('button[data-p="p-start"]')
        for k in (0, 2, 4):
            g = gs[k]
            await g.click('button[data-p="g-hchal"][data-i="0"]'); ch = await g.input_value('#hch0')
            await heir.fill('#chal', ch); await heir.fill('#pph', heir_words); await heir.click('button[data-p="p-chal"]')
            await heir.wait_for_selector('#pr', timeout=20000)
            await g.fill('#proof', await heir.input_value('#pr')); await g.click('button[data-p="g-proof"]')
        flagged = 'HEIR recovery requested (Kid)' in await gs[0].inner_text('body')
        # 7 days later, the guardians release.
        for k in (0, 2, 4):
            g = gs[k]; await shift(g, 108); await g.click('button[data-p="role-guardian"]')
            await g.click('button[data-p="g-release"]'); await g.wait_for_selector('#sh', timeout=20000)
            await heir.fill('#share', await g.input_value('#sh')); await heir.click('button[data-p="p-share"]')
        await heir.click('button[data-p="p-rebuild"]'); await heir.wait_for_selector('.result .ok', timeout=20000)
        recovered = 'Recovered' in await heir.inner_text('body')
        # The owner's "I'm still here" code closes the heir path again.
        await shift(o, 100); await o.click('button[data-p="owner-pulse"]'); pulse = await o.input_value('#pulse')
        await shift(gs[1], 100); await gs[1].fill('#pulse', pulse); await gs[1].click('button[data-p="g-pulse"]')
        await gs[1].click('button[data-p="g-hchal"][data-i="0"]')
        closed = 'active recently' in await gs[1].inner_text('.err')
        print('family panel:', family_panel, '| guardian sees heir:', guardian_sees, '| early refused:', early_refused,
              '| heir request flagged:', flagged, '| heir recovered:', recovered, '| pulse closes path:', closed, '| drill reminder:', drill_due, '| heir letter ok:', letter_ok, '| guardian card ok:', card_ok, '| larger text:', big, '| errors', errs)
        await b.close()
asyncio.run(main())
