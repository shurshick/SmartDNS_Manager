'use strict';
const selectionModes=[['ordered','По порядку'],['fastest','Авто по задержке']];
const dnsTransportNames={doh3:'DoH3',doh:'DoH',doq:'DoQ',dot:'DoT'};
const serverTestResults=new Map();
function rowTest(server){
 return ob('Проверить','test-server','aria-label="Проверить '+esc(server)+'" data-url="'+esc(server)+'"','small')+
  '<output aria-live="polite" class="muted">'+esc(serverTestResults.get(server)||'')+'</output>';
}
function probeFailure(s){
 if(!s.last_probe_tls_error)return '';
 return `<div class="tls-detail"><div class="muted">${s.probe_tls_failed?'Ошибка последней фоновой проверки':'Предыдущая ошибка TLS'} · ${date(s.last_probe_tls_at)}</div>
  <code>${esc(s.last_probe_tls_error)}</code></div>`;
}
function dnssecDetails(s){
 if(!s.dnssec || s.dnssec==='local')return '';
 if(s.dnssec==='local_validation')return '<div>DNSSEC проверяет ядро на роутере. Результат каждого запроса виден в журнале.</div>';
 const tests=s.dnssec_tests;
 const values=Object.values(tests||{});
 const labels={valid:'подтверждено',no_ad:'неверная подпись отклонена, нет AD',bogus:'неверная подпись принята',
  timeout:'тайм-аут',pending:'нет результата',inconclusive:'нет подтверждения'};
 const status=s.dnssec==='rejected'?'неверная подпись принята':
  s.dnssec==='validating'?'проверка пройдена':
  values.includes('timeout')?'превышено время проверки':
  values.length===3 && values.every(v=>v==='valid'||v==='no_ad') && values.includes('no_ad')?'неверные подписи отклонены, нет подтверждения AD':
  s.dnssec==='pending' || (tests && values.every(v=>v==='pending'))?'ожидается проверка':'проверка не дала подтверждения';
 return `<div${s.dnssec==='rejected'?' class="error-text"':''}>DNSSEC: ${status}</div>`+
  (s.dnssec==='rejected'||s.dnssec==='unknown'?'<div>Только A и AAAA для зон, где проверенный DNS подтвердил отсутствие подписи.</div>':'')+
  (tests?`<div>Последняя проверка DNSSEC${s.dnssec_extended?' · расширенная':''}</div>`+
   ['ECDSA P-256','ECDSA P-384','Ed25519'].map((name,i)=>`<div>${name} · ${esc(labels[tests[13+i]]||labels.pending)}</div>`).join(''):'');
}
function upstreamExchangeDetails(s){
 if(s.timeouts===undefined)return '';
 return `<div>Успехов ${num(s.successes)} · тайм-аутов ${num(s.timeouts)}</div>
  ${s.probe_http_version?'<div>Фоновая проверка · '+esc(s.probe_http_version)+'</div>':''}
  <div>${['udp','tcp'].includes(s.transport)?'Без шифрования':s.tls_verified?'TLS подтверждён':'TLS без подтверждения'}</div>
  ${s.quic_family?'<div>Последний обмен QUIC · '+esc(s.quic_family)+'</div>':''}
  ${dnssecDetails(s)}
  <div>${s.connected?'Соединение было открыто после обмена':'Открытое соединение не зафиксировано'}${s.reused?' · повторное использование':''}</div>
  ${s.connect_ms?`<div>Установка соединения ${ms(s.connect_ms)}</div>`:''}${probeFailure(s)}`;
}
function serverLatency(s){
 return s.state==='up' && Number.isFinite(s.latency_ms) && s.latency_ms>=0?s.latency_ms:Infinity;
}
function serverRow(s){
 const reason={order:'по порядку',latency:'быстрее по проверкам',failure:'после сбоя',dnssec:'по проверке DNSSEC'};
 const pool=s.gateway?'Gateway':s.pool==='group'?'Группы':s.pool==='reserve'?'Резерв':'Основной';
 const [tone,state]=s.state==='up'?['ok','Доступен']:s.state==='down'?['error','Недоступен']:['warn','Не проверен'];
 const proto=dnsTransportNames[s.transport]||s.transport?.toUpperCase()||'';
 const latency=serverLatency(s);
 const checked=date(s.checked);
 const shortTime=checked==='Ещё не было'?'—':new Date(s.checked).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'});
 const count=`<b class="${s.failures?'srv-warn':''}">${num(s.failures)}</b> / ${num(s.checks)}`;
 const name=s.server.replace(/^(?:quic|tls|https|h3|udp|tcp):\/\//i,'').replace(/\/dns-query$/,'');
 const key=esc(JSON.stringify([s.pool,s.server,s.gateway]));
 return `<li data-server="${key}" class="srv-item${pool==='Основной'?' srv-primary':''}">
  <div class="srv-grid">
   <button type="button" class="srv-name" title="${esc(s.server)}" aria-expanded="false">
    <strong>${esc(name)}</strong>${proto?`<span class="srv-proto" data-proto="${esc(proto)}">${esc(proto)}</span>`:''}
    <span class="srv-pool">${pool}${s.preferred_reason?' · Выбран':''}<span class="srv-compact"> · Ошибок ${count}</span></span>
   </button>
   <div class="srv-meter" aria-label="Последний отклик"><span aria-hidden="true"><i style="width:${latency===Infinity?0:Math.min(100,latency/3)}%"></i></span><strong>${latency===Infinity?'—':ms(latency)}</strong></div>
   <div class="srv-count">${count}</div>
   <time title="${checked}">${shortTime}</time>
   <div class="srv-action"><span class="srv-state srv-${tone}">${state}</span>${rowTest(s.server)}</div>
   <button type="button" class="srv-expand" aria-expanded="false" aria-label="Подробности ${esc(s.server)}"></button>
  </div>
  <div class="error-text">${esc(s.last_error||'')}</div>
  <div class="srv-details" hidden>
   <div><small>Адрес</small><code>${esc(s.server)}</code></div>
   <div><small>Последняя проверка</small>${checked}</div>
   <div><small>Последний успех</small>${date(s.last_success)}</div>
   <div><small>Последний отказ</small>${date(s.last_failure)}</div>
   <div class="srv-extra">${s.preferred_reason?`<div>Выбран · ${reason[s.preferred_reason]||'автоматически'}</div>`:''}${upstreamExchangeDetails(s)}</div>
  </div>
 </li>`;
}
function statusFilter(){
 return new URLSearchParams(location.hash.split('?')[1]).get('profile')||'';
}
function setServerOpen(row,open){
 row.querySelector('.srv-details').hidden=!open;
 row.querySelectorAll('[aria-expanded]').forEach(b=>b.setAttribute('aria-expanded',String(open)));
}
function renderServers(container,data,stamp){
 const key=statusFilter(),main=key==='main';
 let servers=data.upstreams||[],error=data.error;
 if(key&&!error){
  const profile=main?dnsDraft:namedProfile(key.slice(8));
  if(!profile)error='Профиль не найден';
  else{
   const addresses=new Set([...profile.upstreams,...profile.fallbacks]);
   servers=servers.filter(s=>main?s.pool!=='group':s.pool==='group'&&addresses.has(s.server));
  }
 }
 const bad=servers.filter(s=>s.state==='down'||s.failures>0);
 const rows=container.querySelector('input').checked?bad:servers.slice();
 const sort=container.querySelector('[name=status_order]').value;
 if(sort==='fast')rows.sort((a,b)=>serverLatency(a)-serverLatency(b));
 if(sort==='errors')rows.sort((a,b)=>(b.failures||0)-(a.failures||0));
 const up=servers.filter(s=>s.state==='up').length;
 const summary=container.querySelector('.srv-summary');
 summary.textContent=error?'':`Доступны ${up} из ${servers.length}`;
 summary.classList.toggle('srv-ok',up===servers.length&&up>0);
 container.querySelector('.srv-badge').textContent=error?'—':bad.length;
 container.querySelector('.srv-snapshot').textContent=error?'':'Снимок '+stamp;
 container.querySelector('.srv-empty').textContent=error||(!servers.length?(key?'Нет активных серверов. Проверьте назначение групп и применение изменений.':'Здесь пока ничего нет'):!rows.length?'Проблемных серверов нет':'');
 container.querySelector('.srv-total').textContent=error?'':`Показано ${rows.length} из ${servers.length}`;
 const list=container.querySelector('ul');
 const template=document.createElement('template');
 template.innerHTML=error?'':rows.map(serverRow).join('');
 // При сортировке фокус, подробности и результат проверки принадлежат серверу.
 const old=new Map([...list.children].map(row=>[row.dataset.server,row]));
 const focus=document.activeElement;
 for(const [index,next] of [...template.content.children].entries()){
  const row=old.get(next.dataset.server);
  if(row){
   old.delete(next.dataset.server);
   if(!row.querySelector('.srv-details').hidden)setServerOpen(next,true);
   patchLiveNode(row,next);
  }
  if(!row||row!==list.children[index])list.insertBefore(row||next,list.children[index]||null);
 }
 old.forEach(row=>row.remove());
 if(list.contains(focus)&&focus!==document.activeElement)focus.focus({preventScroll:true});
}
async function refreshUpstreamStatus(){
 const container=$('#dns-server-status');
 if(!container)return;
 let data;
 try{data=await api('upstreams')}catch(e){data={error:e.message}}
 if(page==='dns'&&container.isConnected)container.dispatchEvent(new CustomEvent('snapshot',{detail:data}));
}
const dnsCatalogStates={confirmed:'Геообход проверен',experimental:'Экспериментальный',unavailable:'Временно недоступен'};
let dnsCatalog,dnsSubscriptionStatuses={},dnsCatalogSubscription;
function dnsCatalogPanel(){return `<section class="panel" id="dns-catalog">
 <div class="panel-head"><h2>Каталог Smart DNS</h2><div class="actions">${ob('Обновить каталог','dns-catalog-refresh')}${ob('Добавить DNS-подписку','dns-subscription-edit','','primary')}</div></div>
 <p class="muted" id="dns-catalog-meta">Загружаем каталог…</p>
 <div class="field-grid" id="dns-catalog-filters"></div><div id="dns-catalog-results"></div>
 <form id="manual-catalog-form" hidden><label>Адреса для ротации DNS-AI<textarea name="urls" rows="5" placeholder="По одному адресу https://, tls://, quic:// или h3:// на строку">${esc((cfg.manual_smart_dns||[]).join('\n'))}</textarea></label><button class="primary">Сохранить ручные записи</button></form>
 <h3>Внешние DNS-подписки</h3>
 <p class="muted">Укажите HTTPS-ссылку на TXT или JSON. Чтобы задействовать адрес, выберите его и сохраните профиль DNS.</p>
 <div id="dns-subscriptions"></div></section>`}
async function refreshCatalogPanel(){
 const panel=$('#dns-catalog');if(!panel)return;
 const [catalog,subscriptions]=await Promise.all([api('dns-catalog'),api('dns-subscriptions')]);
 if(!panel.isConnected)return;
 dnsCatalog=catalog;dnsSubscriptionStatuses=subscriptions;
 renderCatalogFilters();renderDnsSubscriptions();
 await renderCatalogAddresses();
}
const catalogHealth={reachable:'Доступен из GitHub Actions',unreachable:'Отказ из GitHub Actions',untested:'Без проверки GitHub Actions'};
function visibleCatalogProviders(){
 return (dnsCatalog?.catalog?.providers||[]).map(p=>{
  const endpoints=p.endpoints||[{url:p.url,protocol:catalogProtocol(p.url),status:p.status}];
  return {...p,endpoints:endpoints.filter(e=>e.status!=='retired')};
 }).filter(p=>p.endpoints.length);
}
function renderCatalogFilters(){
 const el=$('#dns-catalog-filters'),meta=$('#dns-catalog-meta');
 if(!el||!meta)return;
 const sources=cfg.dns_subscriptions||[],providers=visibleCatalogProviders();
 const old=Object.fromEntries([...el.querySelectorAll('select')].map(field=>[field.name,field.value]));
 const origin=old.origin==='@manual'?'@manual':sources.some(s=>s.id===old.origin)?old.origin:'@catalog';
 meta.textContent=[dnsCatalog?.builtin?'Встроенный каталог':'Каталог GitHub',dnsCatalog?.updated&&'Проверен '+date(dnsCatalog.updated),dnsCatalog?.error].filter(Boolean).join(' · ');
 el.innerHTML=select('origin','Источник',[['@catalog','Каталог Smart DNS'],['@manual','Ручные записи'],...sources.map(s=>[s.id,s.name])],origin)+
  select('provider','Поставщик',[['','Все'],...providers.map(p=>[p.id,p.name])],old.provider||'')+
  select('protocol','Протокол',[['','Все'],...Object.entries(dnsTransportNames)],old.protocol||'')+
  select('health','Доступность',[['','Любая'],...Object.entries(catalogHealth)],old.health||'')+
  select('service','Геообход',[['','Любой'],['chatgpt','ChatGPT'],['claude','Claude'],['gemini','Gemini'],['grok','Grok'],['openrouter','OpenRouter']],old.service||'');
}
function catalogProtocol(url){
 return {'h3':'doh3','https':'doh','quic':'doq','tls':'dot'}[url.split(':')[0]];
}
async function renderCatalogAddresses(){
 const container=$('#dns-catalog-results'),el=$('#dns-catalog-filters');
 if(!container||!el||!el.querySelector('select'))return;
 const [origin,provider,protocol,health,service]=[...el.querySelectorAll('select')].map(f=>f.value);
 const manual=origin==='@manual';
 $('#manual-catalog-form').hidden=!manual;
 for(const name of ['health','service'])el.querySelector('[name='+name+']').disabled=manual;
 el.querySelector('[name=provider]').disabled=origin!=='@catalog';
 let rows=[];
 if(origin==='@catalog'){
  for(const p of visibleCatalogProviders()){
   if(provider&&p.id!==provider)continue;
   for(const e of p.endpoints)rows.push({...e,name:p.name,enabled:p.enabled!==false});
  }
 }else if(origin==='@manual'){
  rows=(cfg.manual_smart_dns||[]).map(url=>({url,protocol:catalogProtocol(url),name:'Ручная запись',enabled:true}));
 }else{
  if(dnsCatalogSubscription?.id!==origin){
   const data=await api('dns-subscriptions?id='+encodeURIComponent(origin));
   if(!container.isConnected||el.querySelector('[name=origin]').value!==origin)return;
   dnsCatalogSubscription={id:origin,data};return renderCatalogAddresses();
  }
  const name=(cfg.dns_subscriptions||[]).find(s=>s.id===origin)?.name||origin;
  rows=(dnsCatalogSubscription.data.endpoints||[]).map(url=>({url,protocol:catalogProtocol(url),name,enabled:true}));
 }
 rows=rows.filter(r=>(!protocol||r.protocol===protocol)&&(manual||!health||(r.reachability||'untested')===health)&&(manual||!service||r.services?.includes(service)));
 container.innerHTML=rows.length?table(['Поставщик / адрес','Протокол','Проверка',''],rows.map(r=>`<tr>
  <td>${esc(r.name)}<div class="mono server-name">${esc(r.url)}</div></td><td>${esc(dnsTransportNames[r.protocol]||r.protocol)}</td>
  <td>${esc(r.enabled?dnsCatalogStates[r.status]||'Без проверки геообхода':'Отключён')}<div class="muted">${esc(catalogHealth[r.reachability]||catalogHealth.untested)}</div></td>
  <td>${r.enabled?ob('Выбрать','dns-catalog-use',`data-url="${esc(r.url)}"`,'small'):''}</td></tr>`).join('')):'<p class="muted">Нет адресов для выбранных фильтров.</p>';
}
function renderDnsSubscriptions(){
 const container=$('#dns-subscriptions');if(!container)return;
 const rows=(cfg.dns_subscriptions||[]).map(s=>{
  const st=dnsSubscriptionStatuses[s.id]||{};
  return `<tr><td><strong>${esc(s.name)}</strong><div class="muted mono server-name">${esc(s.url)}</div><div class="muted">${s.enabled?'Автопроверка каждые '+num(s.interval_minutes)+' мин':'Автопроверка выключена'}</div></td>
   <td>${num(st.received||0)} / ${num(st.valid||0)} / ${num(st.duplicates||0)}</td>
   <td>${st.updated?date(st.updated):'Ещё не загружено'}${st.error?`<div class="error-text">${esc(st.error)}</div>`:''}</td>
   <td><div class="actions">${ob('Изменить','dns-subscription-edit',`data-id="${esc(s.id)}"`,'small')}${ob('Проверить','dns-subscription-refresh',`data-id="${esc(s.id)}"`,'small')}${ob('Удалить','dns-subscription-delete',`data-id="${esc(s.id)}"`,'small danger')}</div></td></tr>`;
 });
 container.innerHTML=rows.length?table(['Подписка','Получено / корректных / дублей','Последний успех','Действия'],rows.join('')):'<p class="muted">Подписок пока нет.</p>';
}
function dnsSubscriptionForm(id){
 const s=(cfg.dns_subscriptions||[]).find(s=>s.id===id)||{name:'',url:'',interval_minutes:360,enabled:true};
 modal(id?'Изменить DNS-подписку':'Новая DNS-подписка',`<form id="dns-subscription-form" data-id="${esc(id)}">${field('name','Название',s.name,'text','required maxlength="120"')}${field('url','HTTPS URL',s.url,'url','required maxlength="2047" placeholder="https://example.com/dns.txt"')}${field('interval_minutes','Интервал, минут',s.interval_minutes,'number','required min="10" max="1440"')}${toggle('enabled','Проверять автоматически',s.enabled)}<button class="primary">Сохранить</button></form>`);
}
async function saveDnsSubscriptions(next){
 const previous=cfg.dns_subscriptions;
 cfg.dns_subscriptions=next;
 try{await busy(()=>api('config',{method:'PUT',body:JSON.stringify(cfg)}))}
 catch(error){cfg.dns_subscriptions=previous;throw error}
 dnsCatalogSubscription=null;await refreshCatalogPanel();
}
async function catalogPage(){
 const p=await pageRead('dns-profile');
 if(page!=='dns-catalog')return;
 dnsDraft=p;
 $('#content').innerHTML=profileTabs()+dnsCatalogPanel();
 await refreshCatalogPanel();
}
function profileOptions(){
 return namedProfiles().map(p=>['profile:'+p.id,p.name]);
}
function stageCatalogAddress(url){
 const options=[...profileOptions(),['new','＋ Новый профиль']];
 if(dnsDraft.mode!=='gateway')options.unshift(['main','Основной DNS']);
 modal('Добавить сервер',`<p class="mono">${esc(url)}</p>
  <div id="catalog-target">${select('target','Профиль',options,options[0][0])}
  ${select('pool','Список',[['upstreams','Основные'],['fallbacks','Резервные']],options[0][0]==='main'?'fallbacks':'upstreams')}
  <button type="button" class="primary">Открыть профиль</button></div>`);
 const box=$('#catalog-target');
 box.querySelector('button').onclick=()=>{
  const target=box.querySelector('[name=target]').value,pool=box.querySelector('[name=pool]').value;
  $('#modal').close();
  if(target==='main')editProfile();
  else profileForm(target==='new'?'':target.slice(8));
  const fields=$('#modal-body form').elements;
  const existing=['upstreams','fallbacks'].find(key=>fields[key].value.split(/\s+/).includes(url));
  if(!existing)fields[pool].value=[fields[pool].value.trim(),url].filter(Boolean).join('\n');
  fields[existing||pool].focus();
  if(existing)observeError('Адрес уже есть в этом профиле.');
 };
}
let dnsDraft=null;
function poolEditor(name,title,urls){
 return `<label>${title}<textarea name="${name}" rows="4" spellcheck="false">${esc(urls.join('\n'))}</textarea></label>
  <div class="actions">${['up','down'].map((dir,i)=>`<button type="button" class="small" data-move-pool="${name}" data-dir="${dir}">${i?'↓ Ниже':'↑ Выше'}</button>`).join('')}</div>`;
}
function showProfileFields(form){
 const gateway=form.elements.mode.value==='gateway';
 form.querySelector('[data-gateway-fields]').hidden=!gateway;
 form.querySelector('[data-normal-fields]').hidden=gateway&&!form.elements.allow_fallback.checked;
}
function editProfile(){
 const p=dnsDraft;
 modal('Основной DNS',`<form id="dns-profile-form">
  ${select('mode','Профиль',[['normal','Обычный DNS'],['gateway','Cloudflare Gateway']],p.mode)}
  <div data-gateway-fields>${select('gateway_selection','Выбор сервера Gateway',selectionModes,p.gateway_selection||'ordered')}
   ${poolEditor('gateway_endpoints','Персональные адреса Gateway (DoH или DoT)',p.gateway_endpoints||(p.endpoint?[p.endpoint]:[]))}
   <p class="muted">По одному адресу на строку. В режиме «По порядку» первым используется верхний адрес.</p>
   ${toggle('local','Сохранять локальные HOSTS в Gateway',p.local)}
   <p class="muted">Домены с отдельным DNS группы идут напрямую на её сервер. Политики Gateway действуют для остальных внешних запросов.</p>
   ${toggle('allow_fallback','При отказе разрешить обход фильтрации Gateway',p.allow_fallback)}
   ${status.platform==='OpenWrt'?'<p class="muted">Разрешение также включает переход на штатный DNS OpenWrt при остановке службы или отказе всех серверов. Без разрешения в этих случаях DNS будет недоступен.</p>':''}</div>
  <div data-normal-fields>${dnssecField(p)}
   ${select('server_selection','Выбор сервера',selectionModes,p.server_selection||'ordered')}
   <p class="muted">В режиме «По порядку» серверы используются сверху вниз. Чтобы переместить адрес, выберите строку. Резерв используется при отказе основных.</p>
   ${poolEditor('upstreams','Основные серверы',p.upstreams)}${poolEditor('fallbacks','Резервные серверы',p.fallbacks)}
  </div><button class="primary">Применить профиль и перезапустить DNS</button></form>`);
 showProfileFields($('#dns-profile-form'));
}
async function dnsPage(){
 const hash=location.hash;
 const [p,live]=await Promise.all([pageRead('dns-profile'),pageRead('upstreams').catch(e=>({error:e.message}))]);
 if(page!=='dns'||location.hash!==hash)return;
 dnsDraft=p;
 $('#content').innerHTML=profileTabs()+`<section class="panel" id="dns-server-status">
  <h2>Состояние серверов</h2>
  <div class="srv-info"><span class="srv-summary"></span><span class="srv-snapshot"></span></div>
  <div class="srv-controls">
   <label class="srv-filter"><input type="checkbox" role="switch">Только проблемные <span class="srv-badge"></span></label>
   <span class="srv-hint">Недоступны сейчас или были ошибки за период</span>
   ${select('status_profile','',[['','Все серверы'],['main','Основной DNS'],...profileOptions()],statusFilter())}
   ${select('status_order','',[['','По списку'],['fast','Сначала быстрые'],['errors','Сначала с ошибками']],'')}
  </div>
  <div class="srv-grid srv-head"><span>Сервер / список</span><span>Последний отклик · 0–300 мс</span><span>Ошибок / обменов</span><span>Проверка</span><span>Доступность</span></div>
  <p class="srv-empty" role="status"></p><ul aria-label="DNS-серверы"></ul><div class="srv-total"></div>
  </section>
  <details class="panel"><summary>Проверка DNS-службы</summary><div class="actions">${btn('Состояние DNS-службы','engine-status')}${btn('Проверить HOSTS','engine-hosts-check')}${link('Скачать активный HOSTS','hosts')}</div>
  <form id="upstream-form">${field('url','Проверить другой сервер','','text','required placeholder="tls://dns.example.com"')}<button>Проверить</button></form>
  <output id="engine-output" aria-live="polite"></output></details>`;
 const container=$('#dns-server-status');
 const profile=container.querySelector('[name=status_profile]');
 profile.setAttribute('aria-label','Профиль DNS');
 container.querySelector('[name=status_order]').setAttribute('aria-label','Сортировка');
 let snapshot=live,stamp=date(new Date());
 const draw=()=>renderServers(container,snapshot,stamp);
 container.addEventListener('snapshot',e=>{
  snapshot=e.detail;
  stamp=date(new Date());
  draw();
 });
 container.onchange=e=>{
  if(e.target===profile)location.hash=profile.value?'dns?profile='+encodeURIComponent(profile.value):'dns';
  else draw();
 };
 container.onclick=e=>{
  const button=e.target.closest('.srv-name,.srv-expand');
  if(button)setServerOpen(button.closest('li'),button.getAttribute('aria-expanded')!=='true');
 };
 draw();
}
