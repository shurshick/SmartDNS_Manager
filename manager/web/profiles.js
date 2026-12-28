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
  ${pending?`<p class="muted">Ожидает применения. ${applied===undefined?'Профиль ещё не подтверждён.':applied?'Действующий профиль включён.':'Действующий профиль выключен.'}</p>${btn('Применить сохранённые изменения','apply-rules','small')}`:p.enabled===false?'<p class="muted">Профиль выключен. Группы используют основной DNS.</p>':''}
  <div class="profile-users">${main?'Для всех доменов без отдельного DNS':''}${users.map(g=>ob(esc(g.name),'edit-group','data-id="'+esc(g.id)+'"','chip')).join('')||(main?'':'Пока не назначен')}</div>
  <div class="actions">${main?btn('Изменить','edit-profile','small'):ob('Изменить','profile-edit',attr,'small')}
   ${gateway?'':ob('Копировать',main?'copy-main':'profile-copy',attr,'small')}
   ${main?'':ob('Удалить','profile-delete',attr+(users.length?' disabled title="Сначала переназначьте группы"':''),'small danger')}</div>
 </section>`;
}
function routeDiagram(p,live){
 const rows=live?.upstreams||[],up=rows.filter(s=>s.state==='up').length;
 const primary=p.upstreams||[],reserve=p.fallbacks||[];
 const shown=[...primary.slice(0,3),...reserve.slice(0,Math.max(0,3-primary.length))];
 const device=status.platform?.split(' / ')[0]||'Роутер';
 const priority=status.dot_priority==='fallback'?'используется штатный DNS':
  status.dot_priority==='active' && device==='OpenWrt'?'приоритет через dnsmasq':'';
 const dot=status.dot_address && status.dot_priority!=='off';
 const dotLabel=status.dot_priority==='active'?'Приоритет DoT':
  status.dot_priority==='mixed'?'DoT вместе с другими DNS':
  status.dot_priority==='fallback'?'DoT не используется':'DoT · статус неизвестен';
 const entries=shown.map((url,i)=>{
  const main=i<primary.length;
  const item=rows.find(s=>s.server===url && s.pool!=='group' && (s.pool==='reserve')!==main);
  const latency=item?.state==='up' && Number.isFinite(item.latency_ms) && item.latency_ms>=0?item.latency_ms:null;
  return {url,main,item,latency};
 });
 const scale=Math.max(250,...entries.map(e=>e.latency||0));
 const nodes=entries.map(({url,main,item,latency},i)=>{
  const label=serverLabel(url,item?.transport);
  const state=item?.state==='up'?'Доступен':item?.state==='down'?'Недоступен':'Нет данных';
  const role=main?'Основной':'Резерв';
  const timing=latency===null?state:ms(latency);
  return `<a class="route-node ${main?'main-path':'backup-path'}" href="#dns?profile=main" title="${esc(url)} · ${state}" aria-label="${label.name}, ${role}, ${label.protocol}, ${timing}">
   <b>${icon(main?'shield':i===1?'cloud':'server')}${label.name}</b>
   <span class="route-role">${role}</span><span>${label.protocol}</span>
   <span class="route-delay ${item?.state==='down'?'route-down':''}">${latency===null?'':`<meter min="0" max="${scale}" value="${latency}" aria-hidden="true"></meter>`}<strong>${timing}</strong></span></a>`;
 }).join('');
 const time=live?.now?new Date(live.now).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit',second:'2-digit'}):'';
 return `<section class="route-diagram">
  <div class="route-head"><div><h2>Маршрут DNS</h2><span>Основной профиль · ${p.mode==='gateway'?'Cloudflare Gateway':'обычный DNS'}${priority?' · '+priority:''}</span></div>
   <a href="#dns" class="${rows.length&&up===rows.length?'route-up':''}">${rows.length?'● '+up+' из '+rows.length+' доступны':'Состояние серверов →'}</a>
   <span>${time?'Снимок в '+time:'Нет данных проверки'}</span></div>
  <div class="route-flow">
   <div class="route-local">
    <div class="route-node">${icon('monitor')}<span><b>Домашняя сеть</b><small>${live?.total!=null?'Запросов · '+num(live.total):'Нет статистики'}</small></span></div>
    <div class="route-hub route-node">${icon('router')}<span><b>SmartDNS · ${esc(device)}</b><small>Служба · ${esc(status.dns_address||'Адрес неизвестен')}</small>
     ${dot?`<small class="route-priority">${dotLabel} · ${esc(status.dot_address)}</small>`:''}</span></div>
   </div>
   <div class="branches">${nodes?`<div class="route-columns" aria-hidden="true"><span>Сервер</span><span>Роль</span><span>Протокол</span><span>Задержка</span></div>${nodes}`:'Серверы не настроены'}</div>
  </div>
  <div class="route-key"><span>Основные · ${primary.length} &nbsp; Резервные · ${reserve.length}</span>
   <a href="#dns?profile=main">${shown.length?'Все серверы профиля ('+(primary.length+reserve.length)+')':'Настроить серверы'} →</a></div>
 </section>`;
}
async function refreshRoute(){
 const current=$('.route-diagram');
 if(!current)return;
 const live=await pageRead('runtime?limit=1&summary=1').catch(()=>null);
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
function profileForm(id,copy=false,source){
 const p=source||namedProfile(id)||{name:'',server_selection:'ordered',upstreams:[],fallbacks:[]};
 const edit=id&&!copy,users=edit?profileUsers(id):[];
 modal(edit?'Изменить DNS-профиль':'Создать DNS-профиль',`<form id="named-profile-form" data-id="${edit?esc(id):''}">
  ${users.length?`<p class="note">После применения изменится DNS в группах «${users.map(g=>esc(g.name)).join('», «')}».</p>`:''}
  ${field('name','Название профиля',copy?p.name.slice(0,55)+' — копия':p.name,'text','required maxlength="64" placeholder="Например, Медиа"')}
  ${select('server_selection','Выбор сервера',selectionModes,p.server_selection)}
  <p class="muted">Укажите по одному адресу на строку. Поддерживаются https://, h3://, tls:// и quic://. Чтобы переместить адрес, выберите строку.</p>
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
 const p={...(f.dataset.id?namedProfile(id):{}),id,name,server_selection:v.server_selection,upstreams:list(v.upstreams),fallbacks:list(v.fallbacks)};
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
