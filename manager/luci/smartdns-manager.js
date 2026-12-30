'use strict';
'require view';
'require fs';
'require poll';

function execute(action) {
    return fs.exec('/usr/sbin/smartdns-manager', ['luci', action]).then(function(reply) {
        if (reply.code !== 0)
            throw new Error(reply.stderr || _('Команда не выполнена'));
        return reply.stdout;
    });
}

return view.extend({
    handleSaveApply: null,
    handleSave: null,
    handleReset: null,

    render: function() {
        var readOnly = !L.hasViewPermission(), running = null, busy = false, revision = 0;
        var state = E('strong', { 'role': 'status' }, _('Проверка…'));
        var message = E('div', { 'role': 'status' });
        var toggle = button(_('Запустить'), function() { run(running ? 'stop' : 'start'); });
        var restart = button(_('Перезапустить'), function() { run('restart'); });
        var clear = button(_('Очистить кэш'), function() { run('flush'); });
        var labels = [_('Всего запросов'), _('В текущую минуту'), _('Средний ответ'),
                      _('Ответов из кэша'), _('Записей в кэше'), _('Ошибки DNS')];
        var values = labels.map(function() {
            return E('strong', { 'style': 'display:block;font-size:1.45em;font-variant-numeric:tabular-nums' }, '—');
        });
        var numbers = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 1 });

        function button(label, click) {
            return E('button', { 'class': 'btn', 'type': 'button', 'style': 'min-height:44px;white-space:normal', 'click': click, 'disabled': true }, label);
        }
        function controls() {
            toggle.disabled = readOnly || busy || running === null;
            restart.disabled = clear.disabled = readOnly || busy || !running;
            toggle.textContent = running ? _('Остановить') : _('Запустить');
            toggle.className = running ? 'btn cbi-button-negative' : 'btn cbi-button-positive';
        }
        function draw(data) {
            running = data === undefined ? null : !!data;
            state.textContent = running === null ? _('Состояние неизвестно') :
                running ? _('DNS работает') : _('DNS остановлен');
            state.className = running ? 'label success' : 'label';
            var fields = data && [numbers.format(data.total), numbers.format(data.minute),
                data.total ? numbers.format(data.mean_ms) + ' мс' : '—',
                numbers.format(data.cache) + (data.total ? ' · ' + numbers.format(100 * data.cache / data.total) + '%' : ''),
                numbers.format(data.cache_entries), numbers.format(data.errors)];
            values.forEach(function(el, i) { el.textContent = fields ? fields[i] : '—'; });
            controls();
        }
        function refresh() {
            if (busy || document.hidden) return;
            var id = ++revision;
            return execute('status').then(function(text) {
                if (revision === id) draw(JSON.parse(text));
            }).catch(function() {
                if (revision === id) draw(undefined);
            });
        }
        function run(action) {
            if (readOnly || busy) return;
            var questions = {
                stop: _('Остановить DNS? Разрешение имён через SDM прекратится. Веб-панель останется доступна.'),
                restart: _('Перезапустить DNS? Журнал и статистика в памяти будут сброшены.'),
                flush: _('Очистить кэш SDM? Кэш роутера и браузера останется без изменений.')
            };
            if (questions[action] && !window.confirm(questions[action])) return;
            busy = true;
            ++revision;
            controls();
            message.textContent = _('Выполняется…');
            execute(action).then(async function() {
                if (action === 'flush') {
                    message.textContent = _('Кэш SDM очищен');
                    return;
                }
                for (var i = 0; i < 10; i++) {
                    await new Promise(function(resolve) { setTimeout(resolve, 500); });
                    var data = JSON.parse(await execute('status'));
                    if (!!data === (action !== 'stop')) {
                        draw(data);
                        message.textContent = action === 'restart' ? _('DNS перезапущен') : '';
                        return;
                    }
                }
                throw new Error(_('Служба не подтвердила смену состояния.'));
            }).catch(function(err) {
                message.textContent = err.message;
            }).finally(function() {
                busy = false;
                controls();
                refresh();
            });
        }

        var retry = button(_('Повторить подключение'), checkPanel);
        var notice = E('div', { 'role': 'status', 'class': 'alert-message warning' },
            _('Веб-панель недоступна. Управление DNS работает через LuCI.'));
        var page = E('div', {}, [
            E('h2', {}, 'SmartDNS Manager'), notice,
            E('div', { 'class': 'cbi-section' }, [
                E('h3', {}, state),
                E('div', { 'style': 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,max(10em,22%)),1fr));gap:.65em;padding:.6em 0' },
                    [toggle, restart, clear, retry]),
                message
            ]),
            E('div', { 'class': 'cbi-section' }, [
                E('h3', {}, _('Статистика DNS с запуска службы')),
                E('div', { 'style': 'display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,max(10em,30%)),1fr));gap:1.2em;padding:.8em 0;line-height:1.55;overflow-wrap:anywhere' },
                    labels.map(function(label, i) { return E('div', {}, [E('span', {}, label), values[i]]); }))
            ])
        ]);
        var base = L.url('admin', 'services', 'sdm-panel') + '/';
        var loading = E('p', { 'class': 'spinning', 'role': 'status' }, _('Открываем SmartDNS Manager…'));
        var root = E('div', {}, [loading]);
        var frame, checking = false, failures = 0;
        function fallback() {
            window.removeEventListener('resize', fit);
            frame = null;
            if (page.parentNode !== root) {
                root.replaceChildren(page);
                refresh();
            }
        }
        function fit() {
            if (!frame || !frame.isConnected) return;
            var top = frame.getBoundingClientRect().top + window.scrollY;
            frame.style.height = Math.max(180, window.innerHeight - Math.max(0, top) - 8) + 'px';
        }
        function openPanel() {
            frame = E('iframe', {
                'title': 'SmartDNS Manager',
                'style': 'display:block;width:100%;border:0;height:75vh;color-scheme:normal',
                'src': base + 'index.html'
            });
            var current = frame;
            current.addEventListener('load', function() {
                if (frame !== current) return;
                if (!current.contentDocument || !current.contentDocument.getElementById('main')) {
                    fallback();
                    return;
                }
                fit();
            });
            root.replaceChildren(current);
            requestAnimationFrame(fit);
            window.addEventListener('resize', fit);
        }
        async function checkPanel() {
            if (checking || busy || document.hidden) return;
            checking = true;
            retry.disabled = true;
            var abort = new AbortController();
            var timer = setTimeout(function() { abort.abort(); }, 6000);
            try {
                var response = await fetch(base + 'api/status?summary=1',
                    { cache: 'no-store', signal: abort.signal });
                if (response.status === 403) {
                    notice.textContent = _('Полная панель доступна администратору LuCI.');
                    fallback();
                    return;
                }
                if (!response.ok || !(await response.json()).version) throw Error();
                failures = 0;
                if (!frame) openPanel();
            } catch (e) {
                if (!frame || ++failures >= 2) fallback();
            } finally {
                clearTimeout(timer);
                checking = false;
                retry.disabled = false;
            }
        }
        poll.add(function() {
            if (page.isConnected) refresh();
            return checkPanel();
        }, 5);
        checkPanel();
        return root;
    }
});
