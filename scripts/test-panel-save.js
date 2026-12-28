// SPDX-License-Identifier: MIT
// A rejected edit must never hitch a ride on the next successful PUT.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const events = {};
const el = {addEventListener() {}};
const writes = [];
const context = vm.createContext({
  document: {
    querySelector: () => el,
    querySelectorAll: () => [],
    addEventListener(type, cb) { (events[type] ||= []).push(cb); },
  },
  window: el, matchMedia: () => el, setInterval() {}, clearTimeout() {}, setTimeout() {}, confirm: () => true,
  ResizeObserver: class {},
  AbortController,
  FormData: class { constructor(f) { return Object.entries(f.values || {}); } },
  fetch: async (url, opts) => {
    assert.equal(url, '/api/config');
    writes.push(JSON.parse(opts.body));
    return {ok: false, json: async () => ({error:'rejected'})};
  },
});
for (const name of ['app','observe','journal','diagnostics','dashboard','records','profiles']) {
  const src = fs.readFileSync(__dirname + '/../manager/web/' + name + '.js', 'utf8');
  vm.runInContext(src.replace(/^load\(\);$/m, ''), context);
}
const original = {groups:[{id:'one'}],rule_groups:{'example.org':'one'},sources:[{id:'one'}],
  manual:{'example.org':['1.1.1.1']},selected:{},pinned:{},exclusions:[],disabled:[]};
async function test() {
  vm.runInContext(`cfg={groups:[{id:'home',name:'Дом'},{id:'empty',name:'Пусто'},{id:'work',name:'Работа'}],
    manual:{'plain.test':['8.8.8.8'],'git.test':['10.0.0.1'],'nas.home.arpa':['192.168.1.10','fd00::10'],'other.test':['9.9.9.9']},
    rule_groups:{'git.test':'work','nas.home.arpa':'home','other.test':'missing'}}`,context);
  assert.equal(context.manualHostsText(),
    '# group: Дом\n192.168.1.10 nas.home.arpa\nfd00::10 nas.home.arpa\n\n# group: Работа\n10.0.0.1 git.test\n\n8.8.8.8 plain.test\n9.9.9.9 other.test');
  vm.runInContext('cfg={manual:{}}',context);
  assert.equal(context.manualHostsText(),'');
  const route = (mode, address='127.0.0.1:8853', platform='Keenetic / Netcraze') => {
    context.routeStatus={platform,dot_priority:mode,dot_address:address,dns_address:'192.168.1.1:5354'};
    return vm.runInContext('status=routeStatus;routeDiagram({},null)',context);
  };
  assert.match(route('active'), /Служба · 192\.168\.1\.1:5354[\s\S]*Приоритет DoT · 127\.0\.0\.1:8853/);
  assert.doesNotMatch(route('off'), /route-priority/);
  assert.doesNotMatch(route('active',''), /route-priority/);
  assert.match(route('fallback'), /используется штатный DNS/);
  assert.match(route('mixed'), /DoT вместе с другими DNS/);
  assert.match(route('active','','OpenWrt'), /приоритет через dnsmasq/);
  const sampleRoute=context.routeDiagram({upstreams:['quic://dns.quad9.net'],fallbacks:['tls://dns.google']},
    {upstreams:[{server:'quic://dns.quad9.net',state:'up',latency_ms:321},
      {server:'tls://dns.google',pool:'reserve',state:'down',latency_ms:72}]});
  assert.match(sampleRoute, /<meter min="0" max="321" value="321"/);
  assert.equal((sampleRoute.match(/<meter /g)||[]).length,1);
  assert.match(sampleRoute, /Недоступен/);
  assert.match(sampleRoute, /Все серверы профиля \(2\)/);
  const snap=(sec,cpu)=>context.sampleResources({now:new Date(1700000000000+sec*1000).toISOString(),uptime_seconds:sec,
    dns_resources:{available:true,cpu_percent:cpu,rss_kib:1024,anonymous_kib:0},
    manager_resources:{available:true,cpu_percent:null},router_resources:{available:true,cores:3,total_kib:2048,used_kib:1024,available_kib:1024}});
  snap(0,0.02);
  const resources=context.resourcePanel();
  assert.doesNotMatch(resources,/<details|<summary|NaN|Infinity/);
  assert.match(resources,/Нагрузка CPU и память[\s\S]*DNS-служба[\s\S]*Менеджер и панель[\s\S]*Роутер/);
  assert.match(resources,/0,02<b>%/);
  assert.match(resources,/Нет замеров/);
  assert.match(resources,/Анонимная<\/span><b>0 МиБ/);
  assert.equal((resources.match(/class="resource-trace"/g)||[]).length,3);
  for(let i=1;i<=62;i++)snap(i*5,i===32?6:1);
  assert.match(context.resourcePanel(),/data-resource-peak="30"/);
  assert.equal(vm.runInContext('resourceSamples.length',context),61);
  snap(310,0);
  assert.equal(vm.runInContext('resourceSamples.length',context),61);
  snap(1,0);
  assert.equal(vm.runInContext('resourceSamples.length',context),1);
  const samplesFor=offset=>Array.from({length:61},(_,i)=>[1700000000+5*(i+offset),i===0?-1:2460,0,50000,2048,1024,1024,0,4096,1024,3,0,0]);
  context.sampleResources({resource_history:samplesFor(0)});
  assert.equal(vm.runInContext('resourceSamples[0].rows[0].cpu_percent',context),null);
  assert.equal(vm.runInContext('resourceSamples[1].rows[0].cpu_percent',context),0.246);
  assert.equal(vm.runInContext('resourceSamples[1].rows[2].used_kib',context),3072);
  vm.runInContext('resourceSelection=resourceSamples[15]',context);
  context.sampleResources({resource_history:samplesFor(3)});
  assert.equal(vm.runInContext('resourceSamples.indexOf(resourceSelection)',context),12);
  context.sampleResources({resource_history:samplesFor(20)});
  assert.equal(vm.runInContext('resourceSelection',context),null);
  const errorCard=vm.runInContext("status={}; statCards({errors:34,error_counts:{ptr:2,other:29,dns_ai:3},servfail:25,dnssec_refusals:3,servfail_other:22})",context);
  assert.match(errorCard,/Ошибки DNS<\/div><div class="value">34<\/div>/);
  for (const part of ['PTR 2','DNS 29','DNS-AI 3']) assert.ok(errorCard.includes('>'+part+'</span>'),part);
  const cacheCard=vm.runInContext("status={}; statCards({total:100,paths:{cache:48},ready_cache:19,shared_replies:35,cache_entries:214})",context);
  assert.deepEqual([...cacheCard.matchAll(/class="label">([^<]+)<\/div>/g)].map(match=>match[1]),
    ['В текущую минуту','Всего запросов','Ошибки DNS','Средний ответ','Ответов из кэша','Локальные правила']);
  assert.match(cacheCard,/Ответов из кэша<\/div><div class="value">48%/);
  assert.match(cacheCard,/48 \(19 сразу\) · 35 общих всего · 214 записей/);
  assert.match(vm.runInContext("statCards({total:0,paths:{cache:0},ready_cache:0})",context),/Ответов из кэша<\/div><div class="value">—/);
  const flow=context.dnsFlow({total:100,paths:{cache:32,upstream:20,gateway:5,fallback:3,gateway_fallback:4,group:30,private_ptr:6}});
  assert.deepEqual([...flow.matchAll(/<small>([^<]+)<\/small>/g)].map(m=>m[1]),['32%','25%','7%','30%','6%']);
  assert.deepEqual([...flow.matchAll(/class="route-line"[^>]+stroke-width="([0-9.]+)"/g)].map(m=>Number(m[1])),[2.28,2,1.28,2.2,1.24]);
  assert.doesNotMatch(flow,/linearGradient|fill="url/);
  assert.doesNotMatch(context.dnsFlow({total:0}), /NaN|Infinity|class="packets"|class="route-line"/);
  const timing=vm.runInContext("aiJournalNote({queue_ms:7,deferred_ms:50,attempts:[{server:'tls://resolver.test',reused:true,exchange_ms:38,connect_ms:0,socket_wait_ms:0}]})",context);
  for (const part of ['Очередь','Ожидание повтора','resolver.test','повторное соединение','38']) assert.ok(timing.includes(part),part);
  const burst=vm.runInContext(`diagnosticStatistics({total:8,retained:0,network_incidents:0,error_peaks:[
    {at:'2026-12-15T20:25:00Z',total:8,errors:8,ptr:0,dns_ai:0,independent:1,coalesced:7,max_group:8,
     failures:[{server:'tls://one<&.test',reason:'timeout <b>&',count:2},{server:'two.test',reason:'failed',count:1}]}]})`,context);
  for (const part of ['Независимых неудачных запросов — 1','объединённых повторов — 7','макс. размер группы — 8',
    'DNS-серверы и причины отказов: tls://one&lt;&amp;.test — timeout &lt;b&gt;&amp; ×2; two.test — failed ×1'])
    assert.ok(burst.includes(part),part);
  assert.doesNotMatch(burst,/one<&|timeout <b>/);
  const oldBurst=vm.runInContext(`diagnosticStatistics({total:8,retained:0,network_incidents:0,error_peaks:[
    {at:'2026-12-15T20:25:00Z',total:8,errors:8,ptr:0,dns_ai:0}]})`,context);
  assert.ok(oldBurst.includes('8 из 8 · DNS-AI 0 · PTR 0 · Остальные 8</p>'));
  assert.doesNotMatch(oldBurst,/Независимых неудачных запросов|DNS-серверы и причины отказов/);
  const history=vm.runInContext("diagnosticStatistics({total:1,retained:0,network_incidents:1,network_history:[{at:'2026-12-15T20:25:00Z',hosts:['resolver.test'],reason:'mixed_timeout',skipped:5,stale:3,duration_ms:400,active_probes:2,oldest_probe_ms:375}]})",context);
  for (const part of ['История сбоев DNS','UDP и TCP','resolver.test','400','Фоновых проверок при последнем тайм-ауте — 2','375']) assert.ok(history.includes(part),part);
  vm.runInContext('cfg = ' + JSON.stringify(original), context);
  for (const [key, value] of [['action','delete-source:one'],['action','delete-record:example.org'],
    ['action','exclude:example.org'],['observe','delete-group']]) {
    const b = {dataset:{[key]:value,id:'one'},classList:{contains:()=>false}};
    const target = {closest:s=>s==='[data-'+key+']'?b:null};
    for (const fn of events.click) await fn({target});
    assert.notDeepEqual(writes.pop() || original, original, value);
    assert.deepEqual(JSON.parse(vm.runInContext('JSON.stringify(cfg)',context)), original, value);
  }
  for (const id of ['provider-form','pin-form','update-form','source-priority-form','settings-form','diagnostic-settings-form','restore-form']) {
    const target = {getAttribute:()=>id, dataset:{domain:'example.org'},values:{ip:'1.2.3.4',provider:'one',primary:'one'},
      elements:{file:{files:[{size:12,text:async ()=>'{"schema":1}'}]}}};
    await events.submit[0]({target,preventDefault() {}});
    assert.notDeepEqual(writes.pop() || original, original, id);
    assert.deepEqual(JSON.parse(vm.runInContext('JSON.stringify(cfg)',context)), original, id);
  }
  vm.runInContext(fs.readFileSync(__dirname + '/../manager/web/update.js','utf8'),context);
  assert.match(context.managerUpdatePanel(), /value="04:00" disabled/);
  assert.match(context.managerUpdatePanel({enabled:true,minute:1439}), /value="23:59"/);
  for (const enabled of [true,false]) {
    const target = {id:'manager-schedule',values:enabled?{enabled:'on'}:{},elements:{time:{value:'00:05'}}};
    context.fetch=async (url,options)=>{
      assert.equal(url,'/api/update-schedule');
      assert.deepEqual(JSON.parse(options.body),{enabled,minute:5});
      return {ok:true,json:async()=>JSON.parse(options.body)};
    };
    await events.submit[0]({target,preventDefault() {}});
    assert.equal(vm.runInContext('cfg.manager_update.enabled',context),enabled);
  }
  // Rotation can remove all matches from the page being viewed.
  const offsets = [];
  let filtered;
  context.fetch = async url => {
    const offset = Number(new URL(url,'http://localhost').searchParams.get('offset'));
    offsets.push(offset);
    return {ok:true,json:async()=>({filtered,rows:offset<filtered?[{}]:[]})};
  };
  vm.runInContext("page='logs'; updateJournal=data=>{globalThis.shown=data.rows.length}",context);
  for (const count of [151,150,3,0]) {
    filtered=count;
    offsets.length=0;
    await vm.runInContext("logOffset=150; journalPage('refresh')",context);
    assert.deepEqual(offsets,count>0 && count<=150?[150,0]:[150]);
    assert.equal(vm.runInContext('logOffset',context),count>150?150:0);
    assert.equal(context.shown,count?1:0);
  }
  context.document.documentElement={hasAttribute:()=>false};
  context.document.createElement=()=>({
    insertAdjacentHTML(_,html){this.html=html;},append(node){this.details=node.textContent;},querySelector(){return {};},
  });
  context.managerUpdatePanel=context.managerRemovalPanel=context.refreshManagerUpdater=()=>'';
  vm.runInContext("page='settings'; status={platform:'OpenWrt'}; cfg={}",context);
  for (const state of ['absent','stopped','ready','active']) {
    let section;
    let shortcuts;
    el.prepend=node=>{
      if (node.className === 'settings-jump') shortcuts=node;
      else section=node;
    };
    context.fetch=async url=>{
      assert.ok(['/api/backups','/api/dns-priority'].includes(url));
      return {ok:true,json:async()=>url==='/api/backups'?[]:{isolation_state:state,isolation_enabled:state==='active',isolation_ipv4:state,isolation_ipv6:state,isolation_mark_ipv4:'0x01000000',isolation_mark_ipv6:'0x02000000'}};
    };
    await vm.runInContext('settings()',context);
    assert.ok(shortcuts);
    if (state==='absent') assert.match(section.html,/name="dns_priority"/);
    else {
      assert.match(section.html,/name="dns_isolation"/);
      assert.equal(section.html.includes('checked'),state==='active');
      if(state==='active') assert.match(section.details,/IPv4.*0x01000000.*IPv6.*0x02000000/);
    }
  }
  for (const code of ['already_stored','no_memory','ineligible']) {
    assert.ok(vm.runInContext('aiJournalNote({ptr_cache:"'+code+'"})',context),code);
  }
}
test().catch(err=>{console.error(err);process.exitCode=1;});
