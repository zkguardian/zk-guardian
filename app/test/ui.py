import asyncio, sys
from playwright.async_api import async_playwright
async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path='/usr/bin/google-chrome', args=['--no-sandbox'])
        errs = []
        for w, name in [(1280, 'desk'), (390, 'phone')]:
            pg = await b.new_page(viewport={'width': w, 'height': 900})
            pg.on('pageerror', lambda e: errs.append(str(e)))
            pg.on('console', lambda m: m.type == 'error' and errs.append(m.text))
            await pg.goto('file://' + __import__('os').path.abspath(__import__('os').path.join(__import__('os').path.dirname(__file__), '..', 'dist', 'index.html')))
            await pg.wait_for_selector('#create', timeout=15000)
            if name == 'desk':
                await pg.click('#auto')
                await pg.wait_for_selector('.real', timeout=60000)
                await pg.screenshot(path='/tmp/ui_end.png', full_page=False)
                await pg.click('button[data-s="recover"]')
                await pg.screenshot(path='/tmp/ui_recover.png', full_page=False)
                await pg.click('button[data-s="attacks"]')
                await pg.screenshot(path='/tmp/ui_attacks.png', full_page=True)
                txt = await pg.inner_text('#view')
                print('blocked count', txt.count('Blocked'), 'NOT blocked', txt.count('NOT blocked'))
                await pg.click('button[data-s="recover"]')
                rec = await pg.inner_text('#view')
                print('same address', rec.count('same address'), 'verified', rec.count('verified'))
            else:
                await pg.click('#create'); await pg.click('button[data-go="guardians"]'); await pg.click('#enroll')
                await pg.screenshot(path='/tmp/ui_phone.png', full_page=True)
                sw = await pg.evaluate('document.documentElement.scrollWidth')
                print('phone scrollWidth', sw)
        print('errors', errs)
        await b.close()
asyncio.run(main())
