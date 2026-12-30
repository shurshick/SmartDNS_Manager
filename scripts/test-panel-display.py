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
    assert page.locator('.season-mark use[href="#fir-present"]').count() == 2
    lamp = page.locator('.garland i').first
    ball = page.locator('.garland b').first
    assert lamp.is_visible() and ball.is_visible()
    assert lamp.evaluate('e=>getComputedStyle(e).animationName') == 'lamp'
    assert ball.evaluate('e=>getComputedStyle(e).animationName') == 'sway'
    assert page.locator('.wordmark svg:first-child').get_attribute('viewBox') == '-1 0 147 47'
    assert page.locator('#sdm-mark use[href="#sdm-body"]').evaluate('e=>e.getBBox().width>35')
    assert page.locator('#sdm-mark use[href="#sdm-arrow"]').evaluate('e=>e.getBBox().width>19')
    assert page.locator('.glass-wifi use').first.evaluate('e=>e.getBBox().width>50')
    fibers = page.locator('.fiber-dot')
    assert fibers.count() == 5
    assert fibers.evaluate_all('''dots=>{
        const animations=dots.map(e=>e.getAnimations()[0]);
        const sample=t=>{
            animations.forEach(a=>{a.pause();a.currentTime=t});
            return dots.map(e=>parseFloat(getComputedStyle(e).strokeDashoffset));
        };
        const mid=sample(920), end=sample(1590);
        animations.forEach(a=>{a.currentTime=0;a.play()});
        return new Set(mid).size===5 && mid.every(x=>x<0 && x>-90) &&
            end.every(x=>x<-98 && x>=-100);
    }''')
    crossing = page.locator('.glass-pulse.through')
    assert crossing.evaluate('e=>getComputedStyle(e).animationName') == 'glass-flight'
    for selector in ('#glass-d', '.wordmark use[href="#sdm-mark"]'):
        assert page.locator(selector).evaluate("e=>e.getAttribute('href')==='#sdm-mark' && e.getBBox().width>35")
    assert page.locator('.wordmark use[href="#sdm-letters"]').last.evaluate('e=>e.getBBox().width>140')
    assert page.locator('.flow-root .crystal').evaluate('el=>el.getBBox().width>240')
    assert page.locator('.winter-tree,.snow-cap,.entry-snow').count() == 0
    assert point.evaluate('el => getComputedStyle(el).animationName') == 'resolve'
    # A minute into the animation, a rate or density update must not reset phase.
    for width in (1440,390):
        page.set_viewport_size({'width':width,'height':860})
        lane = page.locator('.lane-0 .packets:visible')
        lane.evaluate('''el=>{const a=el.getAnimations()[0];a.currentTime=60000;window.flight=a}''')
        runtime['paths']['cache'] = 23000 if width==1440 else 15000
        page.evaluate('()=>dashboard()')
        assert lane.evaluate('''el=>el.getAnimations()[0]===flight &&
            flight.currentTime>=59999 && flight.effect.getTiming().duration===9000 &&
            Math.abs(flight.playbackRate-Number(el.dataset.rate))>.1''')
        page.wait_for_function('''()=>Math.abs(flight.playbackRate-
            Number(flight.effect.target.dataset.rate))<.001''',timeout=3000)
        assert lane.evaluate('el=>el.getAttribute("stroke-dasharray").split(" ").length') == (12 if width==1440 else 8)
    page.set_viewport_size({'width':1280,'height':720})
    assert page.locator('.traffic-flow').evaluate("el => getComputedStyle(el,'::before').backgroundImage") == 'none'
    dots = world.locator('.map-surface i')
    flash = dots.first
    assert set(dots.evaluate_all("els=>els.map(e=>getComputedStyle(e).width)")) == {'2px', '3px'}
    assert dots.evaluate_all('''els=>new Set(els.map(e=>getComputedStyle(e).animationDelay)).size>1 &&
        els.every(e=>getComputedStyle(e).boxShadow!=='none' &&
        e.getAnimations()[0].effect.getKeyframes().some(k=>k.offset<1 && k.offset>=.4 && k.opacity==='0'))''')
    assert flash.evaluate('el => getComputedStyle(el).animationName') == 'world-map-flash'
    assert world.locator('.map-surface').evaluate('el => getComputedStyle(el,"::before").backgroundImage.includes("world-map.webp")')
    assert page.locator('.wires svg:first-child .route-line').count() == 2
    assert page.locator('.flow-labels a').evaluate_all('''rows=>rows.every(row=>
        getComputedStyle(row.querySelector('b')).color===getComputedStyle(row.querySelector('small')).color)''')
    for width, height in ((1920,1080),(1080,768),(1024,1700),(980,1800),(701,800),(700,800),(520,800),(519,800),(390,844),(320,720)):
        page.set_viewport_size({'width':width,'height':height})
        assert world.is_visible()
        assert page.locator('.season-mark').evaluate('''tree=>
            tree.getBoundingClientRect().right <= document.querySelector('.top-actions').getBoundingClientRect().left
        '''), width
        if width <= 700:
            assert page.evaluate('''() => {
                const rect=s=>document.querySelector(s).getBoundingClientRect();
                const bar=rect('.spectrum');
                const count=rect('.overview-metrics .card:nth-child(2) .value');
                const labels=rect('.flow-labels');
                const rays=document.querySelectorAll('.wires svg+svg .lane');
                const segments=[...document.querySelectorAll('.spectrum span')];
                const map=rect('.world-map'),flow=rect('.traffic-flow');
                const points=[...document.querySelectorAll('.map-surface i')].map(e=>e.getBoundingClientRect());
                return ['left','right','top','bottom'].every(k=>Math.abs(map[k]-flow[k])<1) &&
                    points.some(p=>p.left>=labels.left && p.right<=labels.right && p.top>=labels.top && p.bottom<=labels.bottom) &&
                    !rect('.flow-house').width && count.right<rect('#glass-d').left &&
                    segments.length===rays.length && rays.length===document.querySelectorAll('.flow-labels a').length &&
                    Math.abs(segments[0].getBoundingClientRect().width/bar.width-15000/36869)<.001 &&
                    (innerWidth<520 ? labels.top>=bar.bottom : labels.left>=bar.right);
            }'''),width
        if 700 < width < 1080:
            assert page.locator('.overview-metrics .card:nth-child(6) .metric-copy').evaluate('''el=>{
                const centers=[...el.children].map(child=>{
                    const rect=child.getBoundingClientRect();
                    return rect.top+rect.height/2;
                });
                return Math.max(...centers)-Math.min(...centers)<1;
            }'''), width
        assert page.locator('.overview-metrics .card:nth-child(2) .metric-copy').evaluate('''el=>{
            const value=el.querySelector('.value'), saved=value.textContent, digits=el.dataset.digits;
            for (const n of [4,5,6,7,8,9,10]) {
                el.dataset.digits=String(n);
                value.textContent=Number('8'.repeat(n)).toLocaleString('ru-RU');
                const style=getComputedStyle(value);
                if(value.scrollWidth>el.clientWidth+1 || value.offsetHeight>parseFloat(style.lineHeight)+1 ||
                   parseFloat(style.fontWeight)<700) return false;
            }
            el.dataset.digits=digits;
            value.textContent=saved;
            return true;
        }'''), width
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
    total = page.locator('.overview-metrics .card:nth-child(2) .value')
    viewport = page.viewport_size
    for width in (1800, 390):
        page.set_viewport_size(dict(width=width, height=920))
        page.mouse.move(1, 1)
        total.scroll_into_view_if_needed()
        before = total.bounding_box()
        total.hover()
        assert total.bounding_box() == before, f'Total moved on hover at {width}px'
    page.set_viewport_size(viewport)
    assert flash.evaluate('el => getComputedStyle(el).animationName') == 'none'
    assert crossing.evaluate('e=>!e.getAnimations().length')
    assert fibers.evaluate_all('dots=>dots.every(e=>!e.getAnimations().length)')
    assert point.evaluate('el => getComputedStyle(el).animationName') == 'none'
    assert not page.locator('.packets').first.is_visible()
    assert page.locator('.route-line:visible').count() == 2
    assert not page.locator(".overview-metrics").evaluate("el=>el.getAnimations({subtree:true}).length")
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
    assert crossing.evaluate('e=>!e.getAnimations().length')
    assert fibers.evaluate_all('dots=>dots.every(e=>!e.getAnimations().length)')
    assert point.evaluate('el => getComputedStyle(el).animationName') == 'none'
    assert lamp.evaluate('e=>getComputedStyle(e).animationName') == 'none'
    assert ball.evaluate('e=>getComputedStyle(e).animationName') == 'none'
    page.clock.set_fixed_time(datetime(2027, 1, 14, 12))
    page.reload()
    world.wait_for()
    assert page.locator('.season-mark').is_visible()
    page.clock.set_fixed_time(datetime(2027, 1, 15, 12))
    page.reload()
    world.wait_for()
    assert not page.locator('.season-mark').is_visible()
    assert page.locator('.garland').count() == 0
    assert not errors, errors
    browser.close()
print('Dashboard logo, distribution, map, responsive layout and RDP preference passed')
