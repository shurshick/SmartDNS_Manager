'use strict';
const namedProfiles=()=>cfg.dns_profiles||[];
const namedProfile=id=>namedProfiles().find(p=>p.id===id);
const profileUsers=id=>(cfg.groups||[]).filter(g=>g.dns_profile_id===id);
const profileTitle=g=>'Профиль · '+(namedProfile(g.dns_profile_id)?.name||'не найден')+
 (namedProfile(g.dns_profile_id)?.enabled===false?' · выключен в настройках':'');
function profileTabs(){
 const tabs=[['profiles','Профили'],['dns','Состояние серверов'],['dns-catalog','Каталог Smart DNS']];
 return `<div class="profile-bar"><div class="profile-tabs" role="group" aria-label="Разделы DNS-профилей">${tabs.map(([key,label])=>
  `<a href="#${key}" ${page===key?'aria-current="page"':''}>${label}</a>`).join('')}</div>
  ${ob('＋ Создать профиль','profile-new','','primary')}</div>`;
}
function mainProfile(p){
 if(p.mode!=='gateway')return p;
 return {mode:p.mode,server_selection:p.gateway_selection,
  upstreams:p.gateway_endpoints?.length?p.gateway_endpoints:(p.endpoint?[p.endpoint]:[]),
  fallbacks:p.allow_fallback?[...p.upstreams,...p.fallbacks]:[]};
}
let profileState={};
function profileCard(p,main=false){
 const gateway=p.mode==='gateway',attr=main?'':'data-id="'+esc(p.id)+'"';
 const users=main?(cfg.groups||[]).filter(g=>groupDnsMode(g)==='default'):profileUsers(p.id);
 const applied=profileState.active_profiles?.[p.id],desired=p.enabled!==false;
 const pending=!main && (applied!==desired || users.some(g=>profileState.changed?.[g.id]));
 const statusLink='#dns?profile='+encodeURIComponent(main?'main':'profile:'+p.id);
 const count=(n,label)=>`<span><strong>${n}</strong>${label}</span>`;
 return `<section class="panel named-profile${main?' main-profile':''}">
  <div class="panel-head"><h2 class="group-heading">${icon(main?'globe':'layers')}${main?'Основной DNS':esc(p.name)}</h2>
   ${main?'<span class="chip">По умолчанию</span>':`<input type="checkbox" data-profile-toggle="${esc(p.id)}" aria-label="Включить профиль ${esc(p.name)}" ${p.enabled===false?'':'checked'}>`}</div>
  <a class="profile-counts" href="${statusLink}" aria-label="Состояние серверов: ${main?'Основной DNS':esc(p.name)}, основных ${p.upstreams.length}, резервных ${p.fallbacks.length}">${count(p.upstreams.length,'Основные')}${count(p.fallbacks.length,'Резервные')}<span class="counts-arrow" aria-hidden="true">→</span></a>
  <div class="profile-server"><b>${gateway?'Cloudflare Gateway':esc(p.upstreams[0]||'Нет серверов')}</b>
   <span class="muted">${p.server_selection==='fastest'?'Авто по задержке':'По порядку'}</span></div>
  ${!gateway?'<p class="muted">DNSSEC · '+dnssecModes.find(([key])=>key===dnssecValue(p))[1]+'</p>' :''}
  ${pending?`<p class="muted">Ожидает применения. ${applied===undefined?'Профиль ещё не подтверждён.':applied?'Действующий профиль включён.':'Действующий профиль выключен.'}</p>${btn('Применить сохранённые изменения','apply-rules','small')}`:p.enabled===false?'<p class="muted">Профиль выключен. Группы используют основной DNS.</p>':''}
  <div class="profile-users">${main?'Для всех доменов без отдельного DNS':''}${users.map(g=>ob(esc(g.name),'edit-group','data-id="'+esc(g.id)+'"','chip')).join('')||(main?'':'Пока не назначен')}</div>
  <div class="actions">${main?btn('Изменить','edit-profile','small'):ob('Изменить','profile-edit',attr,'small')}
   ${gateway?'':ob('Копировать',main?'copy-main':'profile-copy',attr,'small')}
   ${main?'':ob('Удалить','profile-delete',attr+(users.length?' disabled title="Сначала переназначьте группы"':''),'small danger')}</div>
 </section>`;
}
function routerBadge(){
 const layer=(y,metal,glass,arrow,stroke='none',width=0)=>`
  <g transform="translate(0 ${y}) matrix(.51 -.236 .535 .24 86 44) translate(-71 -22)" fill="${metal}" stroke="${stroke}" stroke-width="${width}" stroke-linejoin="round">
   <use href="#sdm-s"/><use href="#sdm-body" fill="${glass}"/><use href="#sdm-arrow" fill="${arrow}"/><use href="#sdm-m"/>
  </g>`;
 return `<defs>
  <linearGradient id="badge-silver" x1="0%" y1="0%" x2="24%" y2="100%"><stop offset="0" stop-color="#ffffff"/><stop offset="0.25" stop-color="#d2e8f4"/><stop offset="0.5" stop-color="#fff"/><stop offset="0.75" stop-color="#a4bdcd"/><stop offset="1" stop-color="#f0ffff"/></linearGradient>
  <linearGradient id="badge-aquaD" x1="0%" y1="0%" x2="24%" y2="100%"><stop offset="0" stop-color="#affff4"/><stop offset="0.25" stop-color="#45f6d2"/><stop offset="0.5" stop-color="#00b9a2"/><stop offset="0.75" stop-color="#36efd2"/><stop offset="1" stop-color="#aaffef"/></linearGradient>
  <linearGradient id="badge-blueArrow" x1="0%" y1="0%" x2="24%" y2="100%"><stop offset="0" stop-color="#d3faff"/><stop offset="0.5" stop-color="#67c4ff"/><stop offset="1" stop-color="#1978de"/></linearGradient>
  <g id="badge-side">${layer(0,'#637f94','#00695f','#134c82')}</g>
 </defs>
 ${layer(2.4,'#071721','#071721','#071721','#081820',1.8)}
 ${Array.from({length:8},(_,i)=>`<use href="#badge-side" y="${(8-i)*.235}"/>`).join('')}
 ${layer(0,'url(#badge-silver)','url(#badge-aquaD)','url(#badge-blueArrow)','#e2ffff',.48)}`;
}

function routeOptics(entries, running){
 const rays=entries.map(({tone,active},i)=>{
  const y=150*(i+.5)/entries.length;
  const path=`M0 75 C100 75 54 ${y} 158 ${y}`;
  return `<g class="ray ${tone}">
   <path d="${path}" vector-effect="non-scaling-stroke" stroke-width="1.8" ${active?'':'stroke-dasharray="1 6"'} stroke-linecap="round"/>
   ${active?`<path d="${path}" pathLength="100" class="optic-pulse"/>`:''}
  </g>`;
 }).join('');
 return `<div class="route-art" aria-hidden="true">
  <svg class="optic" viewBox="0 0 160 150" preserveAspectRatio="none" fill="none">${rays}</svg>
  <svg class="router-chip${running?' running':''}" viewBox="0 0 172 122" fill="none">
   <defs>
    <linearGradient id="router-case"><stop stop-color="#637988"/><stop offset=".08" stop-color="#243544"/><stop offset=".38" stop-color="#12222e"/><stop offset=".45" stop-color="#395361"/><stop offset=".55" stop-color="#0d1923"/><stop offset="1" stop-color="#395162"/></linearGradient>
    <linearGradient id="router-top" x2="1" y2="1"><stop stop-color="#526d80"/><stop offset=".5" stop-color="#203442"/><stop offset="1" stop-color="#101c29"/></linearGradient>
   </defs>
   <path d="M7 51V78Q7 84 15 88L60 110Q71 116 84 110L157 76Q165 72 165 65V39Z" fill="url(#router-case)" stroke="#526d80"/>
   <path d="M12 46L90 10Q99 6 110 11L159 32Q172 39 158 45L83 81Q72 86 60 81L12 59Q2 53 12 46Z" fill="url(#router-top)" stroke="#7ea2b4" stroke-width="2"/>
   <path d="M12 54L61 76Q72 81 83 76L159 40" stroke="#61ecd6" stroke-width="2"/>
   <path d="M100 90L148 68" stroke="#071018" stroke-width="12" stroke-dasharray="4 3"/>
   ${routerBadge()}
   <path class="router-led" d="M24 77l.1 .05m10 5l.1 .05m10 5l.1 .05" stroke-linecap="round" stroke-width="5"/>
  </svg>
 </div>`;
}

const routeProviders={'dns.adguard-dns.com':'AdGuard','dns.nextdns.io':'NextDNS','p0.freedns.controld.com':'Control D','dns.comss.one':'Comss.one','router.comss.one':'Comss.one','dns.alidns.com':'AliDNS','dns.magicdns.ru':'MagicDNS','doq.ffmuc.net':'Freifunk München'};
function routeSymbol(name){
 if(name==='Google')return '<svg class="svg-icon" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke-width="4"><path stroke="#4285f4" d="M12 12H21A9 9 0 0 1 18 19"/><path stroke="#34a853" d="M18 19A9 9 0 0 1 4 16"/><path stroke="#fbbc05" d="M4 16A9 9 0 0 1 4 8"/><path stroke="#ea4335" d="M4 8A9 9 0 0 1 18 5"/></svg>';
 if(name==='Cloudflare')return '<svg class="svg-icon" viewBox="0 0 32 24" aria-hidden="true"><path fill="#fa8b23" d="M1 18a5 5 0 0 1 6-6 9 9 0 0 1 18-1 6 6 0 0 1 6 7Z"/><path fill="#ffbf51" d="M1 18h19l4-7a6 6 0 0 1 7 7Z"/></svg>';
 if(name==='AdGuard')return '<svg class="svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path fill="#42966a" stroke="none" d="M2 4Q12-1 22 4Q22 17 12 23Q2 17 2 4"/><path d="M6 11l5 4 7-9" fill="none" stroke="white"/></svg>';
 if(name==='NextDNS')return '<svg class="svg-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2L22 7V17L12 22 2 17V7Z" stroke="#429cff" fill="none" stroke-width="3"/></svg>';
 return icon(name==='Quad9'?'shield':'server');
}

function routeDiagram(p,live){
 const rows=live?.upstreams||[],up=rows.filter(s=>s.state==='up').length;
 const primary=p.upstreams||[],reserve=p.fallbacks||[];

 const device=status.platform?.split(' / ')[0]||'Роутер';
 const priority=status.dns_registration && status.dns_registration!=='present'?registrationLabel(status):status.dot_priority==='fallback'?'используется штатный DNS':
  status.dot_priority==='active' && device==='OpenWrt'?'приоритет через dnsmasq':'';
 const dot=status.dot_address && status.dot_priority!=='off';
 const dotLabel=status.dot_priority==='active'?'Приоритет DoT':
  status.dot_priority==='mixed'?'DoT вместе с другими DNS':
  status.dot_priority==='fallback'?'DoT не используется':'DoT · статус неизвестен';
 // Health probes can keep a standby connection open. Only a recent client
 // answer indicates traffic, never a cache hit, watchdog or manual probe.
 const last=live?.logging!==false && live?.rows?.find(r=>{
  const age=Date.parse(live.now)-Date.parse(r.time);
  return age>=0 && age<30000 && !r.cached && !r.watchdog && !r.diagnostic &&
   ['NOERROR','NXDOMAIN'].includes(r.rcode) &&
   (p.mode==='gateway'?['gateway','gateway_fallback']:['upstream','fallback']).includes(r.path);
 });
 const running=status.dns_running && status.dns_ok;
 const shown=[...primary,...reserve].map((url,i)=>({url,main:i<primary.length}));
 const recent=running && last?shown.findIndex(({url,main})=>last.upstream===url && last.path.endsWith('fallback')!==main):-1;
 if(recent>=3)shown[2]=shown[recent];
 const entries=shown.slice(0,3).map(({url,main},i)=>{
  const item=rows.find(s=>s.server===url && s.pool!=='group' &&
   (p.mode==='gateway'?!!s.gateway===main:(s.pool!=='reserve')===main));
  const ok=item?.state==='up',down=item?.state==='down';
  const active=ok && i===Math.min(recent,2);
  const tone=down?'lost':!ok?'unknown':active?'online':i===2?'iris':i===1?'blue':'ready';
  return {url,main,item,active,tone};
 });
 const nodes=entries.map(({url,main,item,tone})=>{
  const label=serverLabel(url,item?.transport);
  if(Object.hasOwn(routeProviders,label.name))label.name=routeProviders[label.name];
  let port='';
  try { port=new URL(url).port; } catch {}
  const suffix=port?':'+port:'';
  const state=item?.state==='up'?'Доступен':item?.state==='down'?'Недоступен':'Нет данных';
  const role=main?'Основной':'Резерв';
  const timing=item?.state==='up' && Number.isFinite(item.latency_ms) && item.latency_ms>=0?ms(item.latency_ms):'—';
  const caption=`${label.name}${suffix} · ${role} · ${label.protocol} · ${state} · ${timing}`;
  return `<button type="button" class="route-node ${tone}" data-observe="route-address" data-url="${esc(url)}" title="${esc(url)} · ${state}" aria-label="${caption}">
   <span class="route-symbol">${routeSymbol(label.name)}</span><i class="route-dot ${item?.state==='up'?'up':item?.state==='down'?'down':''}"></i>
   <b><span>${label.name}</span>${suffix}</b><span class="route-meta"><span>${role}</span><span>${label.protocol}</span></span>
   <strong>${item?.state==='down'?'Сбой':timing}</strong></button>`;
 }).join('');
 const time=live?.now?new Date(live.now).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit',second:'2-digit'}):'';
 return `<section class="route-diagram">
  <div class="route-head"><h2>Маршрут DNS</h2>
   <a href="#dns" class="${rows.length&&up===rows.length?'route-up':''}" title="Состояние всех серверов">${rows.length?'● '+up+' из '+rows.length:'Состояние серверов →'}</a>
   ${priority?`<p class="route-alert">${priority}</p>`:''}</div>
  ${entries.length?`<div class="route-flow">
    ${routeOptics(entries,running)}
    <div class="branches">${nodes}</div>
   </div>`:'<p>Серверы не настроены</p>'}
  <details class="route-info">
   <summary>Сведения</summary>
   <div>Основной профиль · ${p.mode==='gateway'?'Cloudflare Gateway':'обычный DNS'} · ${time?'Снимок в '+time:'Нет данных проверки'}</div>
   <div>Основные · ${primary.length} &nbsp; Резервные · ${reserve.length} · ${live?.total!=null?'Запросов · '+num(live.total):'Нет статистики'}</div>
   <div>SmartDNS · ${esc(device)} · Служба · ${esc(status.dns_address||'Адрес неизвестен')}
    ${dot?`<span class="route-priority"> · ${dotLabel} · ${esc(status.dot_address)}</span>`:''}</div>
   <div>Импульсы показывают последний ответ основного профиля среди восьми последних записей журнала за 30 секунд.</div>
  </details>
  <a class="route-all" href="#dns?profile=main">${shown.length?'Все серверы ('+(primary.length+reserve.length)+')':'Настроить серверы'} →</a>
 </section>`;
}
async function refreshRoute(){
 const current=$('.route-diagram');
 if(!current)return;
 // A non-summary runtime request also counts top domains across the whole journal.
 const [live,journal]=await Promise.all([
  pageRead('runtime?limit=1&summary=1').catch(()=>null),
  pageRead('journal-page?limit=8').catch(()=>null)
 ]);
 if(live)live.rows=journal?.rows;
 if(!current.isConnected || page!=='profiles')return;
 const template=document.createElement('template');
 template.innerHTML=routeDiagram(mainProfile(dnsDraft),live);
 patchLiveNode(current,template.content.firstElementChild);
}
function renderProfiles(){
 $('#content').innerHTML=profileTabs()+routeDiagram(mainProfile(dnsDraft))+'<div class="profile-grid">'+
  profileCard(mainProfile(dnsDraft),true)+namedProfiles().map(p=>profileCard(p)).join('')+'</div>';
}
async function profilesPage(){
 const [p,state]=await Promise.all([pageRead('dns-profile'),pageRead('group-changes')]);
 if(page!=='profiles')return;
 profileState=state;
 dnsDraft=p;
 renderProfiles();
 await refreshRoute();
}
const dnssecModes=[['local','На роутере'],['server','На DNS-сервере'],['off','Отключена в SDM']];
function dnssecValue(p){return p.dnssec==='server'?'server':p.dnssec===false?'off':'local'}
function dnssecSetting(f){
 const value=f.elements.dnssec.value;
 return value==='server'?'server':value==='local';
}
function dnssecField(p){
 return select('dnssec','Проверка DNSSEC',dnssecModes,dnssecValue(p))+
  '<p class="muted">По умолчанию подписи проверяет роутер. В режиме «На DNS-сервере» SDM доверяет выбранному серверу. Если отключить проверку в SDM, сервер всё равно может отклонять ответы. Режим DNSSEC не меняет способ передачи запросов.</p>';
}
function profileForm(id,copy=false,source){
 const p=source||namedProfile(id)||{name:'',server_selection:'ordered',upstreams:[],fallbacks:[]};
 const edit=id&&!copy,users=edit?profileUsers(id):[];
 modal(edit?'Изменить DNS-профиль':'Создать DNS-профиль',`<form id="named-profile-form" data-id="${edit?esc(id):''}">
  ${users.length?`<p class="note">После применения изменится DNS в группах «${users.map(g=>esc(g.name)).join('», «')}».</p>`:''}
  ${field('name','Название профиля',copy?p.name.slice(0,55)+' — копия':p.name,'text','required maxlength="64" placeholder="Например, Медиа"')}
  ${select('server_selection','Выбор сервера',selectionModes,p.server_selection)}
  ${dnssecField(p)}
  <p class="muted">Укажите по одному адресу на строку. С шифрованием — https://, h3://, tls:// и quic://. Чтобы переместить адрес, выберите строку.</p>
  <p class="muted">Без шифрования — IP, udp:// или tcp://. Например, 8.8.8.8 или tcp://[2001:4860:4860::8888]:53. По умолчанию используется UDP на порту 53.</p>
  ${poolEditor('upstreams','Основные серверы',p.upstreams)}${poolEditor('fallbacks','Резервные серверы',p.fallbacks)}
  <p class="muted">Резерв необязателен. Если все серверы недоступны, группа не переключится на общий DNS.</p>
  <button class="primary">Сохранить профиль</button></form>`);
 $('#named-profile-form').elements.upstreams.required=true;
}
async function saveProfile(f,v){
 const profiles=namedProfiles(),id=f.dataset.id||'dns-'+Date.now().toString(36);
 const name=v.name.trim(),list=text=>text.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
 if(name.toLowerCase()==='основной dns'&&namedProfile(id)?.name!==name)throw Error('Это название занято основным профилем');
 if(!name||profiles.some(p=>p.id!==id&&p.name.toLowerCase()===name.toLowerCase()))throw Error('Укажите уникальное название профиля');
 const p={...(f.dataset.id?namedProfile(id):{}),id,name,dnssec:dnssecSetting(f),server_selection:v.server_selection,upstreams:list(v.upstreams),fallbacks:list(v.fallbacks)};
 if(!p.upstreams.length)throw Error('Укажите хотя бы один основной сервер');
 const next=f.dataset.id?profiles.map(item=>item.id===id?p:item):[...profiles,p];
 f.inert=true;
 try{await save({...cfg,dns_profiles:next})}finally{f.inert=false}
 $('#modal').close();
 if(page!=='profiles'){location.hash='profiles';return}
 return render();
}
async function deleteProfile(id){
 const users=profileUsers(id);
 if(users.length)throw Error('Сначала измените DNS в группах «'+users.map(g=>g.name).join('», «')+'».');
 if(!confirm('Удалить профиль «'+namedProfile(id).name+'»?'))return;
 await save({...cfg,dns_profiles:namedProfiles().filter(p=>p.id!==id)});
 return render();
}
