'use strict';
let chartMinutes=60;
const chartData=new WeakMap();
const chartObserver=new ResizeObserver(entries=>{for(const {target} of entries)drawActivityChart(target)});
const activitySeries=[
 ['total','Всего','var(--accent)'],['cache','Кэш и объединение','var(--indigo)'],
 ['local','Локально','var(--local-line)'],['errors','Ошибки','var(--red)']
];
function activityWindow(data,minutes){
 const now=Math.floor(Date.parse(data.now)/60000),begin=now-minutes+1;
 const buckets=new Map((data.buckets||[]).map(b=>[b.minute,b]));
 const start=Number.isFinite(data.uptime_seconds)?Math.floor((Date.parse(data.now)-data.uptime_seconds*1000)/60000):begin;
 const values=Array.from({length:minutes},(_,i)=>buckets.get(begin+i)||{});
 const first=Math.max(0,Math.min(minutes-1,start-begin));
 const peak=values.reduce((best,v,i)=>(v.total||0)>(values[best].total||0)?i:best,0);
 return {begin,values,peak,first};
}
const minuteLabel=t=>new Date(t*60000).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'});
function drawActivityChart(host){
 const state=chartData.get(host);if(!state)return;
 const {begin,values,peak,first}=state;
 const width=Math.max(200,host.clientWidth),height=Math.max(120,host.clientHeight);
 const high=values[peak].total||0;
 const scale=Math.pow(10,Math.floor(Math.log10(Math.max(1,high))))/2;
 const max=Math.max(3,Math.ceil(high/scale)*scale);
 const left=Math.max(35,num(max).length*8+9),right=width-5,bottom=height-28,top=18;
 const x=i=>left+i*(right-left)/(values.length-1),y=v=>bottom-(bottom-top)*v/max;
 const grid=Array.from({length:4},(_,i)=>{
  const v=Math.round(max*i/3);
  return `<line x1="${left}" y1="${y(v)}" x2="${right}" y2="${y(v)}" class="chart-grid"/><text x="${left-9}" y="${y(v)+4}" text-anchor="end">${num(v)}</text>`;
 }).join('');
 const ticks=width<420?3:5;
 const labels=Array.from({length:ticks},(_,k)=>{
  const i=Math.round((values.length-1)*k/(ticks-1));
  return `<text x="${x(i)}" y="${height-4}" text-anchor="${k===0?'start':k===ticks-1?'end':'middle'}">${minuteLabel(begin+i)}</text>`;
 }).join('');
 const paths=activitySeries.map(([key,,color])=>{
  if(!values.some(v=>v[key]))return '';
  const line=values.slice(first).map((v,i)=>(i?'L':'M')+x(i+first).toFixed(1)+' '+y(v[key]||0).toFixed(1)).join('');
  const area=key==='total'?`<path class="chart-area" d="${line}V${bottom}H${x(first)}Z" fill="${color}" opacity=".07"/>`:'';
  return area+`<path d="${line}" stroke="${color}" fill="none" stroke-width="2" stroke-linejoin="round"/>`;
 }).join('');
 const end=x(peak)>right-70;
 const mark=high?`<circle cx="${x(peak)}" cy="${y(high)}" r="4" fill="var(--accent)" stroke="var(--panel)" stroke-width="2"/><text class="chart-peak" x="${x(peak)+(end?-7:7)}" y="${y(high)-6}" text-anchor="${end?'end':'start'}">${num(high)}</text>`:'';
 const svg=host.querySelector('svg');
 svg.setAttribute('viewBox',`0 0 ${width} ${height}`);
 svg.innerHTML=grid+labels+paths+mark;
 state.left=left;state.right=right;
 if(state.index!=null)inspectMinute(host,state.index);
}
function inspectMinute(host,index){
 const state=chartData.get(host);
 const {values,left,right,begin}=state;
 const tip=host.querySelector('output');
 state.index=index;
 tip.hidden=index==null;
 if(tip.hidden)return;
 const pixel=left+index*(right-left)/(values.length-1);
 host.style.setProperty('--cursor',pixel+'px');
 tip.style.left=Math.max(0,Math.min(host.clientWidth-tip.offsetWidth,pixel-tip.offsetWidth/2))+'px';
 tip.textContent=index<state.first?'До запуска службы':[minuteLabel(begin+index),...activitySeries.map(([k,label])=>label+'  '+num(values[index][k]))].join('\n');
}
function fitActivityCharts(data){
 chartObserver.disconnect();
 for(const host of document.querySelectorAll('.chart-canvas')){
  chartData.set(host,activityWindow(data,Number(host.dataset.minutes)));
  drawActivityChart(host);chartObserver.observe(host);
  host.onpointermove=host.onpointerdown=e=>{
   const {values,left,right}=chartData.get(host);
   const ratio=(e.clientX-host.getBoundingClientRect().left-left)/(right-left);
   inspectMinute(host,Math.round(Math.max(0,Math.min(1,ratio))*(values.length-1)));
  };
  host.onpointerleave=host.onblur=()=>inspectMinute(host,null);
  host.onkeydown=e=>{
   const {index,values,peak}=chartData.get(host);
   if(e.key==='Escape')return inspectMinute(host,null);
   if(!['ArrowLeft','ArrowRight'].includes(e.key))return;
   e.preventDefault();
   const next=index==null?peak:index+(e.key==='ArrowLeft'?-1:1);
   inspectMinute(host,Math.max(0,Math.min(values.length-1,next)));
  };
 }
}
function activityChart(data,minutes=chartMinutes){
 const begin=Math.floor(Date.parse(data.now)/60000)-minutes+1;
 const rows=(data.buckets||[]).filter(b=>b.minute>=begin);
 const legend=activitySeries.map(([key,label,color])=>`<span style="--series:${color}">${label} <b>${num(rows.reduce((sum,b)=>sum+(b[key]||0),0))}</b></span>`).join('');
 return `<div class="chart-legend">${legend}</div><div class="chart-canvas" tabindex="0" aria-label="Запросы по минутам. Стрелки влево и вправо показывают значения." data-minutes="${minutes}"><svg class="activity-chart" role="img" aria-label="DNS-запросы по минутам"></svg><output hidden></output></div><p class="chart-caption muted">${data.total?'Без учёта системного кэша роутера':'Здесь появятся первые запросы'}</p>`;
}
// Positions are decorative points on the land silhouette, in percent of the map.
const worldMapPoints=[[78.61,23],[33.61,52.67],[15.83,30],[85.69,72.33],[52.5,15.67],[49.72,51.33],
 [56.53,19.67],[36.81,11.67],[91.25,80.67],[81.81,37],[87.92,13.33],[19.03,27.67],
 [27.08,4],[93.33,14],[76.11,36],[86.94,59.33],[58.61,72],[57.92,62],[64.72,17.67],
 [34.58,65.67],[72.22,28],[65.42,40.67]]
 .map(([x,y],i)=>`<i style="--x:${x}%;--y:${y}%;--period:${(3.1+(i*37%47)/10).toFixed(1)}s;--delay:-${(i*19%67)/10}s"></i>`).join('');
function homePrism(active){
 const outlet=(mode,d)=>`<g class="prism-beam ${mode}">
  <path d="${d}" stroke="currentColor" stroke-width="3" vector-effect="non-scaling-stroke"/>
  ${pulse('outlet',d)}
 </g>`;
 const pulse=(stage,path)=>active?`<path class="glass-pulse ${stage}" pathLength="100" d="${path}"/>`:'';

 // The five pulses start at different times and meet halfway through the cycle.
 const strands=[12,2,22,7,17].map((start,i)=>{
  const offset=(i-2)*4.6;
  const path=`M187 ${132+offset}C228 ${132+offset} 253 ${109+offset*.98} 303 109`;
  const lead=(100*start/(50-start)).toFixed(2);
  return `<g class="fiber" style="--lead:${lead}px" stroke="currentColor">
   <path d="${path}" stroke-width="1.26"/>
   <circle cx="187" cy="${132+offset}" r="1.4" fill="currentColor" stroke="none"/>
   ${active?`<path class="fiber-tail" pathLength="100" d="${path}"/><path class="fiber-dot" pathLength="100" d="${path}"/>`:''}
  </g>`;
 }).join('');
 return `<svg class="optic flow-root" viewBox="0 0 510 230" aria-hidden="true" fill="none" stroke-linejoin="round">
 ${opticDefs()}
 <g class="online">
  <ellipse cx="367" cy="182" rx="204" ry="30" fill="url(#opticAura)" opacity=".44"/>
  <path d="M239 182L161 195 262 182 305 210 275 182 335 190 459 182 501 207 480 182 562 196 489 178" fill="url(#opticGlass)" opacity=".56"/>
  <g class="flow-house">
  <path d="M23 171H145" stroke="currentColor" opacity=".55"/>
  <ellipse cx="93" cy="177" rx="93" ry="19" fill="url(#opticAura)" opacity=".55"/>
  <g stroke="url(#opticEdge)">
   <path d="M26 170V96L76 54 141 67 178 107 158 105V159L126 172Z" fill="url(#opticGlass)" stroke-width="2"/>
   <path d="M26 170L54 157H158M54 157V90L76 62M126 172V100L159 98M54 157L126 172M29 163L122 166V101L76 62 30 101Z" opacity=".76"/>
   <path d="M12 102L75 48 137 60 179 106 140 102 76 52 16 107Z" fill="url(#opticGlass)" stroke-width="2"/>
   <path d="M76 53L135 64 174 104M140 102L137 107 76 57 16 107M139 107L178 107M133 108V166M154 108V159" opacity=".75"/>
  </g>
  <g class="glass-wifi" stroke-linecap="round">
   <defs><path id="wifi-bands" d="M49 113Q76 89 103 113M58 123Q76 107 94 123M67 133Q76 125 85 133"/></defs>
   <use href="#wifi-bands" y="2" stroke="url(#glass-side)" stroke-width="7.5"/>
   <use href="#wifi-bands" stroke="url(#glass-face)" stroke-width="6.6"/>
   <use href="#wifi-bands" y="-2.4" stroke="var(--d0)" stroke-width="1.1"/>
   <circle cx="76" cy="145" r="5" fill="#103f76"/>
   <circle cx="76" cy="143" r="5" fill="url(#glass-arrow)" stroke="var(--d-sky)" stroke-width=".7"/>
   <path d="M73 141Q76 138 79 141" stroke="#ebffff" stroke-width="1"/>
  </g>
  <path d="M25 168L75 51 35 164 129 171Z" fill="url(#opticGlass)" opacity=".6"/>
  <use href="#opticSpark" x="30" y="169"/><use href="#opticSpark" x="78" y="51"/>
  </g>
  <g class="house-beam">
   <path d="M187 120V144" stroke="currentColor" stroke-width="4" stroke-linecap="round"/>
   <path d="M187 120V144" stroke="#16364c" stroke-width="2.6"/>
   ${strands}
  </g>
 </g>
 <g class="spectrum-in">
  <path d="M207 109H303" stroke="var(--d-sky)" stroke-width="2.5"/>
  ${pulse('incoming','M207 109H303')}
 </g>
 <g class="crystal">
  <path d="M239 182L367 12 490 182Z" stroke="currentColor" stroke-width="7" filter="url(#opticBlur)" opacity=".34"/>
  <path d="M239 182L367 12 490 182Z" fill="url(#opticGlass)" stroke="url(#opticEdge)" stroke-width="2.4"/>
  <path d="M239 182L274 166 367 12 255 175 480 176 367 12 456 166 490 182Z" fill="url(#opticGlass)" stroke="url(#opticEdge)" opacity=".9"/>
  <path d="M274 166H456L367 12ZM261 174L367 26 474 174Z" stroke="url(#opticEdge)" opacity=".64"/>
  <path d="M367 12L314 124 255 175M367 12L456 166 423 132Z" fill="url(#opticGlass)"/>
  <path d="M254 178L457 166 404 180Z" fill="#bffbff" opacity=".32"/>
  <path d="M319 108L414 80 466 149Z" fill="url(#opticGlass)" opacity=".64"/>
  <path d="M242 182L367 14 305 105 283 130Z" fill="#6efde1" opacity=".22"/>
  <path d="M369 16L403 68 395 63Z" fill="#fff" opacity=".8"/>
  <use href="#opticSpark" x="367" y="15"/><use href="#opticSpark" x="259" y="178"/><use href="#opticSpark" x="454" y="169"/>
  <g stroke="url(#opticEdge)" stroke-width=".58" stroke-opacity=".62">
    <path d="M366 26L337.5 80.5H366Z" fill="var(--d-ink)" fill-opacity=".09"/>
    <path d="M366 26L366 80.5Q381 80.5 389 91L367 26Z" fill="url(#opticGlass)" opacity=".64"/>
    <path d="M261 174L337.5 137.5H366Z" fill="var(--d-ink)" fill-opacity=".09"/>
    <path d="M366 137.5Q382 137.5 389 127L474 174Z" fill="url(#opticGlass)" opacity=".72"/>
    <path d="M337.5 137.5L274 166M389 127L456 166" opacity=".42"/>
    </g>
    <path d="M303 109H342" stroke="var(--d-sky)" stroke-width="2.1"/>
    <use id="glass-d" href="#sdm-mark" transform="translate(337.5 80.5) scale(1.5) translate(-49 -3)"/>
    <path d="M369 109H380L395 106.5 400 109" stroke="var(--d-ink)" stroke-width="2.15"/>
    <path d="M369 109H380L395 106.5 400 109" stroke="white" opacity=".88" stroke-width=".63"/>
    <circle cx="369" cy="109" class="prism-source" r="1.63" fill="white"/><circle cx="395" cy="106.5" r="1" fill="white"/>
 </g>
 <g class="fiber-joint" transform="translate(303 109)">
  <circle r="3.35" fill="var(--d-ink)"/><circle r="1.75" fill="white"/>
  ${active?'<g class="fiber-flash"><circle r="4" stroke="var(--d-ink)" stroke-width="1"/><use href="#opticSpark"/></g>':''}
 </g>
 ${active?'<use class="fiber-glint" href="#sdm-body" transform="translate(337.5 80.5) scale(1.5) translate(-49 -3)" fill="#dcfffb"/><use class="fiber-spark" href="#opticSpark" x="369" y="109"/>':''}
 ${pulse('through','M303 109H380L395 106.5 400 109')}
 ${outlet('prism-side','M400 109H437.18')}
 </svg>`;
}
// One 100-unit loop. Fill gaps without moving dots already in flight.
function packetPattern(count){
 const slots=[0,50,25,75,12.5,62.5,37.5,87.5,6.25].slice(0,count).sort((a,b)=>a-b);
 return slots.map((x,i)=>'.2 '+((slots[i+1]??100)-x-.2)).join(' ');
}
// Keep the CSS clock fixed. Changing its duration reinterprets all elapsed time.
function tunePackets(path,initial=false){
 const animation=path.getAnimations?.()[0];
 if(!animation)return;
 const rate=Number(path.dataset.rate),from=animation.playbackRate;
 if(from===rate)return;
 if(initial){animation.playbackRate=rate;return}
 const start=performance.now();
 function step(now){
  if(!path.isConnected || Number(path.dataset.rate)!==rate || animation.playState!=='running')return;
  const t=Math.max(0,Math.min(1,(now-start)/500));
  animation.playbackRate=from+(rate-from)*t*t*(3-2*t);
  if(t<1)requestAnimationFrame(step);
 }
 requestAnimationFrame(step);
}
document.addEventListener('animationstart',e=>{
 if(e.animationName==='resolve')tunePackets(e.target,true);
});
function dnsFlow(data){
 const p=data.paths||{};
 const local=(p.hosts||0)+(p.local_ddr||0)+(p.private_ptr||0)+(p.local_zone||0);
 const routes=[
  ['Кэш',p.cache??data.ready_cache??0,'#logs'],
  ['Основной DNS',(p.upstream||0)+(p.gateway||0),'#profiles'],
  ['Резерв',(p.fallback||0)+(p.gateway_fallback||0),'#dns'],
  ['DNS групп',p.group||0,'#groups']
 ];
 const rest=Math.max(0,(data.total||0)-routes.reduce((n,r)=>n+r[1],0));
 if(rest)routes.push([local===rest?'Локально':'Прочие',rest,'#logs']);
 const total=Math.max(1,data.total||0);
 const tracks=mobile=>routes.map(([,count],i)=>{
  const share=Math.min(1,count/total);
  const dots=1+Math.round(8*share);
  const y=210*(i+.5)/routes.length;
  const end=109+(i-(routes.length-1)/2)*27;
  const d=mobile
   ? `M437.18 109L600 ${end}`
   : `M0 105 C100 ${105+(y-105)*.26} 210 ${y} 428 ${y}`;
  return `<g class="lane lane-${i}" opacity="${count?1:.24}" stroke="currentColor" fill="none" stroke-linecap="round" stroke-linejoin="round">
   ${mobile&&count?`<path class="fan" d="M437.18 109L600 ${end-24*share}v${48*share}Z" fill="currentColor" stroke="none"/>`:''}
   <path class="${count?'route-line':'idle'}" d="${d}" vector-effect="non-scaling-stroke" stroke-width="${(1+4*share).toFixed(2)}"/>
   ${count?`<path class="packets" d="${d}" pathLength="100" stroke-width="4" stroke-dasharray="${packetPattern(dots)}" data-rate="${(1+3.5*share).toFixed(3)}" style="animation-delay:-${i*.67}s"/>`:''}
  </g>`;
 }).join('');
 return `<section class="traffic-flow" aria-label="Распределение запросов по способу обработки">
  ${homePrism(data.total>0)}
  <div class="wires" aria-hidden="true">
   <svg viewBox="0 0 428 210" preserveAspectRatio="none">${tracks(false)}</svg>
   <svg viewBox="0 0 510 230">
    ${tracks(true)}
   </svg>
  </div>
  <div class="spectrum" aria-hidden="true">${routes.map(([,count],i)=>`<span class="lane-${i}" style="flex:${count}"></span>`).join('')}</div>
  <div class="flow-labels">${routes.map(([label,count,url],i)=>`<a href="${url}" class="lane lane-${i}" title="${i===4?`Локальные ответы: ${num(local)}, NTP: ${num(p.ntp)}, остальные: ${num(Math.max(0,rest-local-(p.ntp||0)))}`:label}"><i>${icon(['database','server','shield','layers','more'][i])}</i><span>${label}</span><b>${num(count)}</b><small>${msNumber(100*count/total)}%</small></a>`).join('')}</div>
 </section>`;
}
function statCards(data){const count=data.paths||{},minute=Math.floor(new Date(data.now).getTime()/60000),current=(data.buckets||[]).find(b=>b.minute===minute)?.total||0;
 const errors=data.error_counts;
 const errorSummary=errors?`<span class="error-counts">
  <span>PTR ${num(errors.ptr)}</span>
  <span>DNS ${num(errors.other)}</span>
  <span>DNS-AI ${num(errors.dns_ai)}</span>
 </span>`:'Разбивка недоступна';
 const cacheTotal=count.cache??data.ready_cache??0;

 const cards=[['В текущую минуту',num(current),'Запросов к DNS-службе','activity','cyan'],['Всего запросов',num(data.total),'С запуска службы','globe','blue'],['Ошибки DNS',num(data.errors),errorSummary,'alert','rose'],['Средний ответ',data.total?ms(data.mean_ms):'—','Все способы обработки','timer','green'],['Кэш и объединение',data.total?msNumber(100*cacheTotal/data.total)+'%':'—',`<details class="cache-info"><summary>${num(cacheTotal)} из ${num(data.total)}</summary><span>Сразу из кэша · ${num(data.ready_cache??cacheTotal)}${data.total&&data.ready_cache!=null?" ("+msNumber(100*data.ready_cache/data.total)+"%)":""}<br>Объединено · ${num(data.cache_shared??data.shared_replies)}<br>После ожидания · ${num(data.cache_delayed)}<br>После истечения TTL · ${num(data.cache_expired_replies)}<br>Записей · ${num(data.cache_entries)}${data.cache_fresh!=null?' · <a href="#diagnostics?requests">Статистика кэша</a>':''}</span></details>`,'database','violet'],['Локальные правила',num(status.domains),num(status.wildcards)+' масок · '+num(count.hosts)+' ответов HOSTS','settings','amber']];
 return `<div class="cards overview-metrics">${cards.map(([label,value,sub,i])=>`<div class="card"><div class="metric-copy" data-digits="${String(value).replace(/[^0-9]/g,'').length}"><div class="metric-title">${i==='globe'?'':icon(i)}<div class="label">${label}</div></div><div class="value">${value}</div><div class="sub">${sub}</div></div></div>`).join('')}${dnsFlow(data)}<span class="world-map" aria-hidden="true"><span class="map-surface">${worldMapPoints}</span></span></div>`}
function dashboardHosts(data){
 const enabled=status.applied_hosts_enabled;
 if(typeof enabled!=='boolean')return 'HOSTS · состояние неизвестно';
 let state='выключены';
 if(enabled){
  if(!status.dns_ok || data.offline)state='включены, DNS недоступен';
  else if(data.profile==='gateway' && data.gateway_local===false)state='пропускаются в профиле Gateway';
  else state=status.domains?'включены':'включены, активных записей нет';
 }
 if(enabled!==(cfg.hosts_enabled!==false))state+=' · ожидает применения';
 return 'HOSTS · '+state;
}
document.addEventListener('click',event=>{
 const toggle=event.target.closest('.system-toggle');
 if(toggle)toggle.setAttribute('aria-expanded',String(toggle.getAttribute('aria-expanded')!=='true'));
});
function components(data){
 const priority={active:'включён через локальный DoT',off:'выключен',fallback:'штатный DNS (резерв)',mixed:'локальный DoT и другие DNS'};
 if(status.platform==='OpenWrt') Object.assign(priority,{active:'включён через dnsmasq',mixed:'SmartDNS и штатные DNS'});
 const dot=status.dot_priority,registration=registrationLabel(status);
 const endpoints=[status.dns_address,dot!=='off'&&status.dot_address?'DoT '+status.dot_address:''].filter(Boolean);
 const servers=data.upstreams||[],healthy=servers.filter(s=>s.state==='up').length;
 const enabled=cfg.sources.filter(s=>s.enabled).length;
 const stopped=status.dns_running===false;
 const brief={
  router:registration || (dot==='active'?(status.platform==='OpenWrt'?'Приоритет через dnsmasq':'Приоритет через DoT'):priority[dot]||'Приоритет неизвестен'),
  server:servers.length?healthy+' из '+servers.length+' доступны':'Нет данных',
  download:status.state.last_error?'Ошибка обновления':'Включено '+enabled+' из '+cfg.sources.length,
  monitor:'Версия '+status.version
 };
 const expanded=id=>document.getElementById(id)?.getAttribute('aria-expanded')==='true';
 const row=(symbol,name,summary,detail,action)=>`<div class="system-row">
  <div class="system-name"><svg aria-hidden="true" class="system-art" viewBox="0 0 48 48"><use href="#art-${symbol}"/></svg>
   <strong>${name}</strong><button class="system-toggle" id="toggle-${symbol}" aria-expanded="${expanded('toggle-'+symbol)}" aria-controls="info-${symbol}"><span>${name}<small>${esc(brief[symbol])}</small></span></button>
  </div>
  <div id="info-${symbol}" class="system-info"><b>${esc(summary)}</b><div>${esc(detail)}</div></div>${action}</div>`;
 return `<section class="component-grid panel">
  <div class="service-toolbar">
   <h2>Управление DNS</h2>
   <span class="service-state ${status.dns_ok?'green':'error-text'}">● ${stopped?'Остановлена':status.dns_ok?'Служба работает':'Проверьте службу'}</span>
   <button class="system-toggle" id="toggle-dns" aria-controls="dns-actions" aria-expanded="${expanded('toggle-dns')}">Управление</button>
   <div class="service-actions" id="dns-actions">
    ${ob('Очистить кэш DNS','flush-cache','','small')}
    ${ob(serviceIcon('refresh')+'Перезапустить DNS','restart-dns','','small dns-restart')}
    ${stopped?ob(serviceIcon('play')+'Запустить DNS','start-dns','','small dns-start'):ob(serviceIcon('stop')+'Остановить DNS','stop-dns','','small dns-stop')}
   </div>
  </div>
  ${row('router','DNS-служба','Приоритет SmartDNS · '+(priority[dot]||'состояние неизвестно'),[registration,...endpoints,dashboardHosts(data)].filter(Boolean).join(' · '),'<a href="#settings">Настройки →</a>')}
  ${row('server','DNS-серверы',healthy+' из '+servers.length+' доступны · '+(status.dns_profile==='gateway'?'Cloudflare Gateway':'обычный DNS'),'Основные и резервные раздельны · проверка TLS включена · опрос каждые 30 с','<a href="#profiles">Настроить серверы →</a>')}
  ${row('download','Подписки HOSTS',(status.state.last_error?'Ошибка обновления · ':'')+'Включено '+enabled+' из '+cfg.sources.length+' · '+(cfg.auto_update?'следующая проверка '+date(status.next_update):'автообновление выключено'),'Применено '+date(status.state.applied)+' · при ошибке сохраняется рабочая версия',btn('Проверить подписки','check','small'))}
  ${row('monitor','Менеджер и панель','Работает '+duration(data.manager_uptime_seconds)+' · '+memory(data.manager_rss_kib)+' · версия '+status.version,'Источники, правила, обновления и диагностика','<a href="#diagnostics">Диагностика →</a>')}
 </section>`;
}
function overviewServers(data){
 const rows=data.upstreams||[],up=rows.filter(s=>s.state==='up').length;
 return `<section class="panel overview-servers">
  <div class="panel-head"><h2>DNS-серверы</h2><a href="#dns">Все ${num(rows.length)} →</a></div>
  <p class="muted"><span class="${up===rows.length&&up?'online':''}">● Доступно ${up} из ${rows.length}</span></p>
  ${[...rows.filter(s=>s.state==='down'),...rows.filter(s=>s.state!=='down')].slice(0,4).map(s=>{
   const label=serverLabel(s.server,s.transport);
   return `<a class="probe" href="#dns" title="${esc(s.server)}">
    <i class="route-dot ${s.state==='up'?'up':s.state==='down'?'down':''}"></i>
    <strong>${label.name}</strong><span>${label.protocol} · ${s.pool==='primary'?'Основной':'Резерв'}</span>
    <b class="${s.state==='down'?'error-text':''}">${s.state==='up'?(s.latency_ms!=null?ms(s.latency_ms):'Доступен'):s.state==='down'?'Недоступен':'Нет данных'}</b><span class="probe-time" style="--time:${Math.min(100,Math.max(1,Number(s.latency_ms)||0)/5)}%"></span>
   </a>`;
  }).join('')||'<a href="#profiles">Открыть профили</a>'}
 </section>`;
}
function overviewIncident(data){
 const e=data.network_history?.[0];
 return `<section class="panel overview-event">
  <div class="panel-head"><h2>События сети</h2><span class="muted">${e?esc(date(e.at)):'С запуска DNS'}</span></div>
  <div class="incident-line ${e?.active||data.network_incident_active?'active':e?'past':''}">${icon('activity')}<div>
   <strong>${e?incidentTitle(e):data.network_incident_active?'Серверы не отвечают':data.network_incidents?'Массовых сбоев · '+num(data.network_incidents):'Массовых сбоев не было'}</strong>
   <div class="muted">${e?`${e.active?'Продолжается':'Связь восстановлена'} · ${ms(e.duration_ms)} · без внешней попытки ${num(e.skipped)}`:`Тайм-ауты серверов · ${num(data.attempt_timeouts)} <span>Ответы SERVFAIL · ${num(data.servfail)}</span>`}</div>
  </div></div>
  <div class="event-links"><a href="#diagnostics">Диагностика →</a><a href="#diagnostics?quic">Поздние ответы QUIC · ${num(data.quic_late)}</a></div>
 </section>`;
}
let dashboardRequest=0;
async function dashboard(){
 const request=++dashboardRequest,content=$('#content');
 let data;
 try{data=await runtimeRead(10)}catch(e){
  if(page!=='home'||request!==dashboardRequest)return;
  $('#home-uptime').hidden=true;
  const alerts=content.querySelector('.dashboard-alerts');
  if(alerts){const note=document.createElement('div');note.className='note warning';note.textContent=e.message;if(alerts.textContent!==note.textContent)alerts.replaceChildren(note);return}
  content.innerHTML=`<section class="panel"><h2>Состояние DNS</h2><p class="error-text">${esc(e.message)}</p>${btn('Проверить DNS','check-dns')}</section>${components({offline:true,upstreams:[]})}`;
  return;
 }
 if(page!=='home'||request!==dashboardRequest)return;
 sampleResources(data);
 const uptime=$('#home-uptime'),routerSeconds=data.router_resources?.uptime_seconds;
 const uptimeParts=[status.platform?.split(' / ')[0]].filter(Boolean);
 if(Number.isFinite(data.uptime_seconds))uptimeParts.push('DNS работает '+duration(data.uptime_seconds));
 if(Number.isFinite(routerSeconds))uptimeParts.push('Роутер '+duration(routerSeconds));
 uptime.textContent=uptimeParts.join(' · ');
 uptime.hidden=!uptimeParts.length;
 const template=document.createElement('template');
 template.innerHTML=`<div class="dashboard-alerts">${status.state.pending?`<div class="note warning">Есть подготовленные изменения. Они ещё не применены к DNS. ${btn('Посмотреть различия','preview','small')}</div>`:''}${status.state.last_error?`<div class="note warning">${esc(status.state.last_error)}</div>`:''}</div>${statCards(data)}<div class="dashboard-grid"><section class="panel chart-panel"><div class="panel-head"><h2>Запросы в минуту</h2><select class="compact-select" id="chart-window" aria-label="Период графика"><option value="60" ${chartMinutes===60?'selected':''}>Последний час</option><option value="1440" ${chartMinutes===1440?'selected':''}>24 часа</option></select></div>${activityChart(data)}</section>${overviewServers(data)}${resourcePanel()}${overviewIncident(data)}</div>${components(data)}`;
 const chart=content.querySelector('.dashboard-grid .chart-canvas');
 if(!chart){
  document.body.dataset.dashboard='ready';
  content.replaceChildren(template.content);
  fitActivityCharts(data);
  return;
 }
 for(const selector of ['.overview-metrics','.dashboard-alerts','.overview-servers','.overview-event','.component-grid','.resource-panel','.chart-legend','.chart-caption']){
  patchLiveNode(content.querySelector(selector),template.content.querySelector(selector));
 }
 content.querySelectorAll('.packets').forEach(path=>tunePackets(path));
 syncResourceTime();
 chart.dataset.minutes=String(chartMinutes);
 const old=chartData.get(chart);
 const next=activityWindow(data,chartMinutes);
 if(old?.index!=null && old.values.length===chartMinutes)next.index=old.index;
 else inspectMinute(chart,null);
 chartData.set(chart,next);
 drawActivityChart(chart);
}
// The dashboard owns a short history of resource samples, never whole runtime replies.
const resourceSamples=[];
let resourceSelection=null;
// The panel sends a bounded, chronological snapshot. CPU is in 0.0001%.
function historyPoint([seconds,dns,panel,router,rss,anon,managerRSS,managerAnon,total,free,cores,update,task]){
 const cpu=value=>value<0?null:value/10000;
 const process=(usage,memory,anonymous)=>({available:memory>0,cpu_percent:cpu(usage),rss_kib:memory,anonymous_kib:anonymous});
 return {at:seconds*1000,update,task,rows:[
  process(dns,rss,anon),process(panel,managerRSS,managerAnon),
  {available:total>0,cpu_percent:cpu(router),total_kib:total,used_kib:total-free,available_kib:free,cores}
 ]};
}
function sampleResources(data){
 if(Array.isArray(data.resource_history)){
  const selected=resourceSelection?.at;
  resourceSamples.splice(0,resourceSamples.length,...data.resource_history.map(historyPoint));
  resourceSelection=resourceSamples.find(point=>point.at===selected)||null;
  return;
 }
 const at=Date.parse(data.now),previous=resourceSamples.at(-1);
 if(!Number.isFinite(at))return;
 if(previous&&(at<previous.at||at-previous.at>300000||data.uptime_seconds<previous.uptime||
    data.manager_uptime_seconds<previous.managerUptime))resourceSamples.length=0;
 const {dns_resources:d,manager_resources:m,router_resources:r}=data;
 const point={at,uptime:data.uptime_seconds,managerUptime:data.manager_uptime_seconds,
  rows:[d,m,r],update:data.manager_last_update_peak_kib,task:data.manager_last_task_peak_kib};
 if(resourceSamples.at(-1)?.at===at){
  if(previous===resourceSelection)resourceSelection=point;
  resourceSamples.pop();
 }
 resourceSamples.push(point);
 while(resourceSamples.length>61||at-resourceSamples[0].at>300000)resourceSamples.shift();
 if(resourceSelection&&!resourceSamples.includes(resourceSelection))resourceSelection=null;
}
const cpuText=v=>v==null?'—':v>0&&v<.005?'&lt;0,01':v.toLocaleString('ru-RU',{maximumFractionDigits:v<1?2:1});
function resourceTrace(series,limit,selected,id){
 const n=series.length;
 const x=i=>n===1?180:i*360/(n-1),y=v=>80-77*v/limit;
 let line='',area='',dots='';
 for(let i=0;i<n;i++){
  if(series[i]==null)continue;
  const start=!i||series[i-1]==null||resourceSamples[i].at-resourceSamples[i-1].at>9000;
  const end=i===n-1||series[i+1]==null||resourceSamples[i+1].at-resourceSamples[i].at>9000;
  const pos=x(i).toFixed(1)+' '+y(series[i]).toFixed(1);
  line+=(start?'M':'L')+pos;
  area+=(start?'M'+x(i)+' 80':'')+'L'+pos+(end?'L'+x(i)+' 80Z':'');
  if(i===selected||start&&end)dots+=`<circle cx="${x(i)}" cy="${y(series[i])}" r="4" fill="var(--ink)" stroke="var(--bg)" stroke-width="1.5"/>`;
 }
 return `<svg class="resource-trace" aria-hidden="true" viewBox="0 0 360 82" preserveAspectRatio="none">
  <defs><linearGradient id="cpu-fill-${id}" x2="0" y2="1"><stop stop-color="var(--ink)" stop-opacity=".28"/><stop offset="1" stop-color="var(--ink)" stop-opacity=".015"/></linearGradient></defs>
  <path d="M0 4H360 M0 42H360 M0 80H360" stroke="var(--line)" stroke-dasharray="3 4"/>
  <path d="${area}" fill="url(#cpu-fill-${id})"/><path d="${line}" stroke="var(--ink)" stroke-width="2" vector-effect="non-scaling-stroke" stroke-linejoin="round" fill="none"/>
  <path d="M${x(selected)} 0v80" stroke="var(--ink)" opacity=".55"/>${dots}</svg>`;
}
function resourcePanel(){
 const samples=resourceSamples,n=samples.length;
 if(!n)return '<section class="panel resource-panel"><h2>Нагрузка CPU и память</h2><p>Показатели недоступны</p></section>';
 const point=resourceSelection||samples[n-1],index=samples.indexOf(point);
 const clock=p=>new Date(p.at).toLocaleTimeString('ru-RU');
 const size=k=>k===0?'0 МиБ':memory(k);
 const stat=(l,v)=>`<div><span>${l}</span><b>${size(v)}</b></div>`;
 const peaks=[point.update?'HOSTS — '+size(point.update):'',point.task?'панель — '+size(point.task):''].filter(Boolean);
 const rows=['DNS-служба','Менеджер и панель','Роутер'].map((name,k)=>{
  const v=point.rows[k],router=k===2;
  const values=samples.map(p=>{const r=p.rows[k];return r?.available&&Number.isFinite(r.cpu_percent)?r.cpu_percent:null});
  const peak=Math.max(...values.filter(v=>v!=null)),top=values.indexOf(peak);
  const limit=[.1,.2,.5,1,2,5,10,20,25,40,50,75,100].find(v=>v>=peak)||peak;
  const cores=v?.cores,unit=cores%10===1&&cores%100!==11?'ядро':cores%10>=2&&cores%10<=4&&!(cores%100>=12&&cores%100<=14)?'ядра':'ядер';
  const used=router&&v?.total_kib&&v.used_kib!=null?' · '+msNumber(100*v.used_kib/v.total_kib)+'%':'';
  return `<article><h3>${name}${router&&cores?' · '+num(cores)+' '+unit:''}</h3>
   <div class="cpu-value"><strong>${values[index]==null?'—':cpuText(values[index])+'<b>%</b>'}</strong> CPU</div>
   <div class="cpu-plot">${resourceTrace(values,limit,index,k)}
    <div class="cpu-axis"><span>${top<0?'Нет замеров':n===1?'Первый замер':'0–'+cpuText(limit)+'%'}</span>
    <button type="button" data-resource-peak="${top}" ${top<0?'disabled':`aria-label="${name}, пик ${cpuText(peak)}% в ${clock(samples[top])}"`}>Пик ${top<0?'—':cpuText(peak)+'%'}</button></div>
   </div>
   <div class="resource-memory">${!v?.available?'Показатели недоступны':router?stat('Занято'+used,v.used_kib)+stat('Доступно',v.available_kib):stat('Память RSS',v.rss_kib)+stat('Анонимная',v.anonymous_kib)}</div>
  </article>`;
 }).join('');
 return `<section class="panel resource-panel"><div class="panel-head"><h2>Нагрузка CPU и память</h2>
  <div class="resource-stamp"><span>Замер в ${clock(point)} · ${index+1} из ${n}</span>
  <button type="button" data-resource-now ${resourceSelection?'':'disabled'}>Сейчас</button></div></div>
  <div class="resource-columns">${rows}</div>
  <div class="resource-control"><span>${clock(samples[0])}</span>
   <input id="resource-time" type="range" min="0" max="${n-1}" value="${index}" aria-label="Время замера CPU и памяти" aria-valuetext="${clock(point)}" ${n===1?'disabled':''}>
   <span>${clock(samples[n-1])}</span></div>
  <div class="resource-foot"><span>Шкалы CPU разные. RSS включает общие страницы памяти, поэтому значения нельзя складывать.</span>
  ${peaks.length?`<span>Пики временных процессов · ${peaks.join(' · ')}</span>`:''}</div></section>`;
}
function selectResource(index){
 const panel=$('.dashboard-grid .resource-panel');
 if(!panel||!resourceSamples.length)return;
 resourceSelection=index===resourceSamples.length-1?null:resourceSamples[index]||null;
 const template=document.createElement('template');
 template.innerHTML=resourcePanel();
 patchLiveNode(panel,template.content.firstElementChild);
 syncResourceTime();
}
function syncResourceTime(){
 const input=$('#resource-time');
 if(input)input.value=input.getAttribute('value');
}
document.addEventListener('input',e=>{
 if(e.target.id==='resource-time')selectResource(+e.target.value);
});
document.addEventListener('click',e=>{
 const target=e.target.closest('[data-resource-peak],[data-resource-now],.resource-trace');
 if(!target)return;
 if(target.matches('.resource-trace')){
  const bounds=target.getBoundingClientRect();
  selectResource(Math.round((resourceSamples.length-1)*(e.clientX-bounds.left)/bounds.width));
 }else selectResource(Number(target.dataset.resourcePeak));
});
