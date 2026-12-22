# Browser test: the v2 preview on the About screen (per-guardian contexts, wrong words, a lying guardian, too few guardians).
import os
from playwright.sync_api import sync_playwright
url = 'file://' + os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'dist', 'index.html'))
errs, res = [], {}
with sync_playwright() as p:
    b = p.chromium.launch(); pg = b.new_page(viewport={'width': 390, 'height': 860})
    pg.on('pageerror', lambda e: errs.append(str(e)))
    pg.goto(url); pg.click('#aboutbtn')
    for kind, expect in [('run', 'Recovered'), ('wrong', 'Wrong words'), ('liar', 'failed its proof check'), ('two', 'Refused')]:
        pg.click(f'button[data-a="v2-{kind}"]')
        pg.wait_for_function("() => !document.querySelector('button[data-a=\"v2-run\"]').disabled", timeout=60000)
        txt = pg.inner_text('body'); res[kind] = expect in txt
        if kind == 'liar': res['liar_still_recovers'] = 'Recovered' in txt
    b.close()
print(' | '.join(f'{k}: {v}' for k, v in res.items()))
print('errors', errs)
raise SystemExit(0 if all(res.values()) and not errs else 1)
