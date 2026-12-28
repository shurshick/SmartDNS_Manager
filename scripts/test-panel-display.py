"""Exercise the dashboard display modes in the actual panel HTML, JS and CSS."""
import argparse
from datetime import datetime
import json
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright
from project_version import VERSION

root = Path(__file__).resolve().parents[1]
web = root / 'manager/web'
config = json.loads((root / 'manager/default.json').read_text(encoding='utf-8'))
status = {'version': VERSION, 'platform': 'Keenetic / Netcraze',
          'dns_ok': True, 'dns_running': True, 'state': {'sources': {}},
          'domains': 0, 'wildcards': 0, 'dot_priority': 'active', 'applied_hosts_enabled': False}
runtime = {'now': '2026-12-24T12:00:00Z', 'total': 36869, 'paths': {'cache': 15000},
           'ready_cache': 9500, 'shared_replies': 5500, 'cache_entries': 214, 'errors': 2,
           'buckets': [], 'mean_ms': 63.2, 'upstreams': [], 'uptime_seconds': 3600}


def serve(route):
    path = urlsplit(route.request.url).path
    if path.startswith('/api/'):
        endpoints = {'config': config, 'status': status, 'runtime': runtime, 'backups': [],
                     'dns-priority': {'enabled': True}, 'dns-isolation': {'supported': False},
                     'manager-update/status': {'current': status['version'], 'router_time': '15:00'}}
        return route.fulfill(json=endpoints.get(path[5:], {}))
    file = web / (path.lstrip('/') or 'index.html')
    if file.is_file():
        return route.fulfill(path=file)
    route.abort()


parser = argparse.ArgumentParser()
parser.add_argument('--screenshots', type=Path)
args = parser.parse_args()
with sync_playwright() as pw:
    browser = pw.chromium.launch()
    page = browser.new_page(color_scheme='dark', reduced_motion='no-preference')
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.route('**/*', serve)
    page.clock.set_fixed_time(datetime(2026, 12, 24, 12))
    page.goto('http://127.0.0.1/#home')
    world = page.locator('.overview-metrics .world-map')
    point = page.locator('.packets').first
    world.wait_for()
    assert page.locator('.product-name').is_visible()
    assert page.locator('.season-mark').is_visible()
    lamp = page.locator('.garland i').first
    ball = page.locator('.garland b').first
    assert lamp.is_visible() and ball.is_visible()
    assert lamp.evaluate('e=>getComputedStyle(e).animationName') == 'lamp'
    assert ball.evaluate('e=>getComputedStyle(e).animationName') == 'sway'
    assert page.locator('.wordmark svg:first-child').get_attribute('viewBox') == '0 0 142 44'
    assert page.locator('.flow-root use').get_attribute('href') == '#sdm-mark'
    assert page.locator('.wordmark use').get_attribute('href') == '#sdm-mark'
    assert page.locator('.flow-root use').evaluate('el=>el.getBBox().width>35')
    assert page.locator('.winter-tree,.snow-cap,.entry-snow').count() == 0
    assert point.evaluate('el => getComputedStyle(el).animationName') == 'resolve'
    assert page.locator('.traffic-flow').evaluate("el => getComputedStyle(el,'::before').backgroundImage") == 'none'
    flash = world.locator('.map-surface i').first
    assert flash.evaluate('el => getComputedStyle(el).animationName') == 'world-map-flash'
    assert world.locator('.map-surface').evaluate('el => getComputedStyle(el,"::before").backgroundImage.includes("world-map.webp")')
    assert page.locator('.traffic-flow .route-line').count() == 2
    for width, height in ((1920,1080),(1080,768),(1024,1700),(980,1800),(700,800),(390,844),(320,720)):
        page.set_viewport_size({'width':width,'height':height})
        assert world.is_visible()
        assert page.evaluate('document.documentElement.scrollWidth === innerWidth'), width
        if args.screenshots:
            args.screenshots.mkdir(parents=True,exist_ok=True)
            page.screenshot(path=args.screenshots / f'overview-{width}.png')
    page.goto('http://127.0.0.1/#settings')
    simple = page.locator('#simple-view')
    simple.wait_for(state='attached')
    assert page.locator('#winter-view').count() == 0
    for width in (1440, 390, 320):
        page.set_viewport_size(dict(width=width, height=920))
        assert page.evaluate('''() => {
            const box = s => document.querySelector(s).getBoundingClientRect();
            const top = box('#manager-updater').top;
            return box('#manager-updater h2').top - top >= 16 &&
                box('[data-manager-update=check]').top - top >= 16 &&
                box('#restore-form + .muted').top - box('#restore-form button').bottom >= 12 &&
                document.documentElement.scrollWidth <= innerWidth;
        }'''), width
    assert not lamp.is_visible()
    assert page.locator('.season-mark').is_visible()
    simple.check()
    assert page.locator('.season-mark').is_visible()
    page.goto('http://127.0.0.1/#home')
    page.reload()
    world.wait_for()
    assert page.evaluate("document.documentElement.hasAttribute('data-simple')")
    assert flash.evaluate('el => getComputedStyle(el).animationName') == 'none'
    assert point.evaluate('el => getComputedStyle(el).animationName') == 'none'
    assert not page.locator('.packets').first.is_visible()
    assert page.locator('.route-line').first.is_visible()
    assert lamp.is_visible()
    assert not page.evaluate('document.getAnimations().length')
    page.locator('#theme').click()
    assert world.is_visible()
    page.goto('http://127.0.0.1/#settings')
    simple.uncheck()
    page.goto('http://127.0.0.1/#home')
    world.wait_for()
    assert point.evaluate('el => getComputedStyle(el).animationName') == 'resolve'
    assert flash.evaluate('el => getComputedStyle(el).animationName') == 'world-map-flash'
    page.emulate_media(reduced_motion='reduce')
    assert flash.evaluate('el => getComputedStyle(el).animationName') == 'none'
    assert point.evaluate('el => getComputedStyle(el).animationName') == 'none'
    assert lamp.evaluate('e=>getComputedStyle(e).animationName') == 'none'
    assert ball.evaluate('e=>getComputedStyle(e).animationName') == 'none'
    page.clock.set_fixed_time(datetime(2027, 1, 15, 12))
    page.reload()
    world.wait_for()
    assert not page.locator('.season-mark').is_visible()
    assert page.locator('.garland').count() == 0
    assert not errors, errors
    browser.close()
print('Dashboard logo, distribution, map, responsive layout and RDP preference passed')
