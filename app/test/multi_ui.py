# One person guarding several wallets, in the browser: summary, stale-backup warning,
# and the refusal to let an owner's own phone guard their own wallet.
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
        async def guardian(n):
            g = await phone(); await g.click('button[data-p="role-guardian"]'); await g.fill('#gname', n); await g.click('button[data-p="g-create"]'); return g
        async def make_wallet(owner, label, gs):
            codes = [await g.input_value('#jc') for g in gs]
            await owner.click('button[data-p="role-owner"]'); await owner.fill('#olabel', label)
            for i, c in enumerate(codes): await owner.fill(f'#join{i}', c)
            await owner.uncheck('#odelay'); await owner.click('button[data-p="owner-create"]')
        ana = await guardian('Ana')
        # Ana's own phone tries to use its own guardian code in its own wallet: refused.
        self_others = [await guardian(n) for n in ['B1', 'B2', 'B3', 'B4']]
        await make_wallet(ana, 'Ana', [ana] + self_others)
        refused_self = "this phone's own guardian code" in await ana.inner_text('body')
        await ana.click('button[data-p="role-guardian"]')
        # Wallet 1 (Dad): Ana is a guardian.
        gs1 = [ana] + [await guardian(n) for n in ['C1', 'C2', 'C3', 'C4']]
        dad = await phone(); await make_wallet(dad, 'Dad', gs1); await dad.wait_for_selector('.pp')
        await dad.fill('#ppcheck', (await dad.inner_text('.pp')).strip()); await dad.click('button[data-p="owner-confirm"]'); await dad.wait_for_selector('#inv0')
        await ana.fill('#inv', await dad.input_value('#inv0')); await ana.click('button[data-p="g-accept"]')
        never = 'No backup yet' in await ana.inner_text('body')
        await ana.click('button[data-p="g-backup"]'); await ana.wait_for_selector('.result .pp')
        current = 'covering all 1 piece' in await ana.inner_text('body')
        # Wallet 2 (Aunt): Ana again.
        gs2 = [ana] + [await guardian(n) for n in ['D1', 'D2', 'D3', 'D4']]
        aunt = await phone(); await make_wallet(aunt, 'Aunt', gs2); await aunt.wait_for_selector('.pp')
        await aunt.fill('#ppcheck', (await aunt.inner_text('.pp')).strip()); await aunt.click('button[data-p="owner-confirm"]'); await aunt.wait_for_selector('#inv0')
        await ana.fill('#inv', await aunt.input_value('#inv0')); await ana.click('button[data-p="g-accept"]')
        body = await ana.inner_text('body')
        summary = 'You protect 2 wallets' in body and 'Dad, Aunt' in body
        stale = 'Your backup is out of date' in body and 'missing 1 piece' in body
        await ana.click('button[data-p="g-backup"]'); await ana.wait_for_timeout(300)
        fixed = 'covering all 2 pieces' in await ana.inner_text('body')
        width = await ana.evaluate('document.documentElement.scrollWidth')
        print('own phone refused:', refused_self, '| no-backup warning:', never, '| backup current:', current,
              '| 2-wallet summary:', summary, '| stale warning:', stale, '| new backup covers both:', fixed, '| phone width', width, '| errors', errs)
        await b.close()
asyncio.run(main())
