'use strict';
function lateHistory(rows){
 const labels=['до 50','51–100','101–200','201–500','501–1000','свыше 1000'];
 return (rows||[]).map(r=>{
  const type=({1:'A',28:'AAAA',12:'PTR',43:'DS',48:'DNSKEY',65:'HTTPS'})[r.type]||'TYPE'+num(r.type);
  const bins=labels.map((label,i)=>label+' мс · '+num(r.bins[i])).join(' / ');
  return `<details><summary>${esc(r.server)} · ${type} · поздних ${num(r.late)} из ${num(r.observed)}</summary>
    <p>${bins}</p><p>Без метки сокета · ${num(r.estimated)}${r.reserve_ms?' · запас до '+ms(r.reserve_ms):''}</p></details>`;
 }).join('');
}
function queueStats(p) {
  return `<details><summary>Очередь DNS · занято потоков ${num(p.busy)} из ${num(p.workers)} · готовы к обработке ${num(p.ready)}</summary>
    ${p.max_growth_us!=null?`<p>Расширение пула · последнее ${num(p.last_growth_us)} мкс · максимум ${num(p.max_growth_us)} мкс</p>`:''}
    ${p.tcp_received!=null?`<p>С меткой времени сокета · TCP ${num(p.tcp_timestamped)}/${num(p.tcp_received)} · UDP ${num(p.udp_timestamped)}/${num(p.udp_received)}</p>`:''}
    ${p.prequeue_samples?`<p>До очереди · максимум ${num(p.max_prequeue_us)} мкс · максимум в сокете ${num(p.max_socket_us)} мкс · замеров ${num(p.prequeue_samples)}</p>`:''}
    <p>Пик потоков — ${num(p.peak)} · расширений — ${num(p.expansions)} · отклонено при постановке — ${num(p.rejected)}</p>
    <p>Пик очереди независимых запросов — ${num(p.max_ready)} · ждут общего ответа или повтора — ${num(p.waiting)}</p>
    ${p.ptr_ready!=null?`<p>PTR · выполняются ${num(p.ptr_busy)} · в очереди ${num(p.ptr_queued)} · готовы к обработке ${num(p.ptr_ready)} · дольше всех ждёт ${num(p.ptr_oldest_ms)} мс</p>`:''}
    <p>Ожидание обработки · в среднем ${num(p.mean_us)} мкс · максимум ${num(p.max_ms)} мс · сейчас до ${num(p.oldest_ms)} мс</p>
  </details>`;
}

function networkEvidence(e){
 const tcp={no_route:'нет маршрута или адреса',ok:'доступен',failed:'нет соединения',timeout:'тайм-аут',local_error:'локальная ошибка',pending:'проверка'};
 const reason={timeout:'тайм-аут',certificate:'ошибка сертификата',tls:'ошибка TLS',exchange:'ошибка обмена'};
 const phase={closed:'соединение закрыто',connected:'соединение установлено',reused:'повторное соединение'};
 const details=Object.entries(e.transports||{}).map(([name,v])=>
  esc(name)+' '+esc(v.host||'')+' · '+(reason[v.failure]||'ошибка')+' · '+(phase[v.phase]||'')+' · '+ms(v.ms)+(v.stage?' · '+esc(v.stage):'')+(v.openssl?' · OpenSSL '+esc(Number(v.openssl).toString(16)):'')+(v.errno?' · errno '+num(v.errno):''));
 for(const [family,suffix,cf,google] of [['IPv4','','1.1.1.1','8.8.8.8'],['IPv6','_v6','2606:4700:4700::1111','2001:4860:4860::8888']]){
  const a=e['tcp_cloudflare'+suffix],b=e['tcp_google'+suffix],dns=e['dns_cloudflare'+suffix];
  if(a||b) details.push(family+' · TCP 443 · '+cf+' — '+(tcp[a]||'нет данных')+' · '+google+' — '+(tcp[b]||'нет данных'));
  if(dns) details.push(family+' · DNS UDP 53 · '+cf+' · example.com — '+(tcp[dns]||({invalid:'неверный ответ',dns_error:'ошибка DNS'})[dns]||'нет данных'));
 }
 const misses={missing:'нет записи',expired:'истёк срок',type:'тип запроса',disabled:'кэш выключен',ineligible:'запись не подходит',unusable:'запись недоступна',not_timeout:'другая ошибка'};
 for(const [key,n] of Object.entries(e.stale_reasons||{})) details.push('Аварийный кэш · '+(misses[key]||esc(key))+' · '+num(n));
 if(e.active_probes!=null) details.push('Фоновых проверок при последнем тайм-ауте — '+num(e.active_probes)+(e.active_probes?' · старейшая занимала поток '+ms(e.oldest_probe_ms):''));
 if(e.queue_samples===0) details.push('Нет завершённых запросов с замером очереди');
 else if(e.max_queue_ms!=null) details.push('Максимум в очереди — '+ms(e.max_queue_ms)+' · отложенное ожидание — '+ms(e.max_deferred_ms)+(e.queue_samples!=null?' · запросов с замером: '+num(e.queue_samples):''));
 if(e.tcp_received!=null) details.push(`Метки TCP ${num(e.tcp_timestamped)}/${num(e.tcp_received)} · UDP ${num(e.udp_timestamped)}/${num(e.udp_received)}`);
 if(e.prequeue_samples!=null) details.push(e.prequeue_samples?'До очереди: максимум '+num(e.max_prequeue_us)+' мкс · максимум в сокете '+num(e.max_socket_us)+' мкс · замеров '+num(e.prequeue_samples):'До очереди: нет замеров');
 if(e.growth_us!=null) details.push('Последнее расширение пула — '+num(e.growth_us)+' мкс ('+num(Math.abs(e.growth_offset_ms))+' мс '+(e.growth_offset_ms<0?'до начала сбоя':'после начала сбоя')+')');
 return details.length?'<br>'+details.join('<br>'):'';
}
function failureLabel(e){
 const ede=Number(e.upstream_ede);
 if(ede>=15&&ede<=18)return 'Ограничение у DNS-сервера · EDE '+ede;
 if(ede===22)return 'Авторитетные серверы недоступны · EDE 22';
 if(ede===23)return 'Сетевая ошибка у DNS-сервера · EDE 23';
 const why=e.reason||'';
 if(e.client_reply&&clientReason(why))return clientReason(why);
 if(why==='DNSSEC (cache)')return 'Повтор подтверждённого отказа DNSSEC';
 if(/no DNSSEC records|no signatures|missing|no DNSKEY/i.test(why))return 'Нет доказательств DNSSEC · '+why;
 return why||(e.ede?'EDE '+e.ede:'Причина не записана');
}
function dnssecStatistics(data){
 if(data.servfail==null)return '';
 const counts=(data.buckets||[]).filter(b=>b.dnssec_refusals).reverse();
 const history=new Map((data.dnssec_history||[]).map(h=>[Date.parse(h.at)/60000,h]));
 const labels=['Сервер','Подписано','Без подписи','Bogus','Просрочено','Нет доказательств','Транспорт','Лимит времени','Восстановлено'];
 const servers=(data.dnssec_servers||[]).map(s=>`<tr><td class="mono">${esc(s.server==='other'?'Остальные':s.server)}</td>${['secure','insecure','bogus','expired','missing','transport','deadline','recovered'].map((k,i)=>`<td data-label="${labels[i+1]}">${num(s[k])}</td>`).join('')}</tr>`).join('');
 const periods=counts.slice(0,16).map(b=>{
  const h=history.get(b.minute);
  const items=(h?.examples||[]).map(e=>`<li><strong>${esc(e.domain||'.')}</strong> · ${esc(e.type)} · ${esc(date(e.at))} · ×${num(e.count)}
   <br><span class="mono">${esc(e.server||'—')}</span> · ${esc(failureLabel(e))}
   ${e.retry?`<br>Перепроверка · ${esc(e.retry)} · ${esc(e.result||'без ответа')}`:''}</li>`).join('');
  return `<details><summary>${esc(date(new Date(b.minute*60000).toISOString()))} · DNSSEC ${num(b.dnssec_refusals)} · таймауты ${num(b.attempt_timeouts||0)}</summary>
   <p>Запросов ${num(b.total)} · SERVFAIL ${num(b.servfail)}${h?` · первичных ${num(h.primary)} · повторов ${num(h.repeats)} · объединённых ${num(h.coalesced)}`:''}</p>
   ${items?`<ul>${items}</ul>`:'<p class="muted">Примеры не сохранены.</p>'}</details>`;
 }).join('');
 return `<div class="dnssec-detail">
  <p>Отказы DNSSEC · первичных <strong>${num(data.dnssec_primary)}</strong> · повторов ${num(data.dnssec_repeats)} · объединённых ${num(data.dnssec_coalesced)} · без детализации ${num(data.dnssec_unclassified)}</p>
  <p class="muted">Повтором считается отказ для того же имени и типа в ту же минуту среди 32 последних разных вопросов. Ответы ожидавшим клиентам учитываются отдельно. Отказов с кодом EDE от сервера — ${num(data.dnssec_ede)}.</p>
  <details><summary>История отказов DNSSEC · ${num(counts.length)} мин. за сутки</summary>
   ${periods?'<p class="muted">Последние 16 минут с отказами, до трёх примеров за минуту. Таймауты всех серверов за ту же минуту показаны для сравнения.</p>'+periods:'<p>За последние сутки отказов не было.</p>'}
  </details>
  <details><summary>Проверки DNSSEC по серверам</summary>
   <p class="muted">Один запрос может потребовать нескольких попыток. Столбец «Восстановлено» показывает успешные перепроверки на этом сервере.</p>
   ${servers?table(labels,servers):'<p>Проверок пока нет.</p>'}
  </details></div>`;
}
let selectedIncident='';
function incidentExplorer(data){
 const events=data.network_history||[];
 const choices=events.map(e=>[e.at,incidentTitle(e),date(e.at)]);
 choices.push(['fail','Ответы SERVFAIL',num(data.servfail)+' с запуска']);
 const current=choices.find(([id])=>id===selectedIncident)?.[0]||events[0]?.at||'fail';
 const event=events.find(e=>e.at===current);
 let detail;
 if(event){
  const paths=Object.entries(event.transports||{});
  const peak=Math.max(1,...paths.map(([,v])=>v.ms||0));
  detail=`<span class="${event.active?'error-text':'green'}">● ${event.active?'Сбой продолжается':'Связь восстановлена'}</span>
   <h3>${incidentTitle(event)}</h3>
   <p>${esc(date(event.at))} · ${ms(event.duration_ms)} · без внешней попытки ${num(event.skipped)}</p>
   ${paths.map(([name,v])=>`<div class="transport"><b>${esc(name)}</b><span>${esc(v.host||'')}</span>
    <span class="time-track" aria-hidden="true"><i style="width:${100*(Number(v.ms)||0)/peak}%"></i></span>${ms(v.ms)}</div>`).join('')}
   <details><summary>Подробности проверки</summary>${esc((event.hosts||[]).join(', '))}<br>Аварийный кэш · ${num(event.stale)}${event.stale_misses!=null?' · без подходящей записи '+num(event.stale_misses):''}${networkEvidence(event)}</details>`;
 }else{
  detail=`<h3>Ответы SERVFAIL клиентам</h3><p>Всего с запуска · <b>${num(data.servfail)}</b></p>
   <div class="failure-split" aria-hidden="true"><i style="flex-grow:${Number(data.dnssec_refusals)||0}"></i><i style="flex-grow:${Number(data.servfail_other)||0}"></i></div>
   <div class="failure-legend"><a href="#diagnostics?dnssec">Отказы DNSSEC · ${num(data.dnssec_refusals)}</a><span>Прочие причины · ${num(data.servfail_other)}</span></div>`;
 }
 return `<section class="panel incident-list"><div><h2>События сети</h2>
  ${!events.length?`<p class="${data.network_incident_active?'error-text':'muted'}">${data.network_incident_active?'Серверы не отвечают':data.network_incidents?'Сбоев с запуска · '+num(data.network_incidents):'Массовых сбоев не было'}</p><a href="#diagnostics?network">Доступность серверов →</a>`:`<div class="incident-choices" role="group" aria-label="История сбоев DNS">${choices.map(([id,label,hint])=>`<button type="button" data-incident="${esc(id)}" aria-pressed="${current===id}"><span>${label}<small>${esc(hint)}</small></span>›</button>`).join('')}</div>`}
  </div><div class="incident-detail">${detail}</div></section>`;
}
function diagnosticList(items){
 return `<dl class="diag-list">${items.map(([name,value])=>`<div><dt>${name}</dt><dd>${num(value||0)}</dd></div>`).join('')}</dl>`;
}
function diagnosticMetrics(items){
 return `<dl class="diag-values">${items.map(([name,value])=>`<div><dt>${name}</dt><dd>${value}</dd></div>`).join('')}</dl>`;
}
function prefetchReport(data){
 if(data.cache_prefetch_saved==null)return '';
 const used=data.cache_prefetch_used,unused=data.cache_prefetch_unused,closed=used+unused;
 const rate=closed?(100*used/closed).toLocaleString('ru-RU',{maximumFractionDigits:1})+'%':'—';
 return `<h3>Упреждающее обновление</h3>
    ${diagnosticMetrics([['Доля использованных',rate],['Использовано',num(used)],['Без обращений',num(unused)],['Ждут запроса',num(data.cache_prefetch_pending)],['Сохранено',num(data.cache_prefetch_saved)],['Не сохранено',num(data.cache_prefetch_failed)]])}
    <p class="muted">Первое попадание до истечения нового TTL засчитывается один раз. В «Без обращений» попадают записи, которые истекли или были удалены до первого попадания. Записи в ожидании и неудачные попытки в процент не входят.</p>`;
}
function diagnosticStatistics(data,view='all'){
 const show=key=>view==='all'||view===key;
 const errors=data.error_counts;

 const v=data.local_dnssec;
 const ai=data.dns_ai_errors;
 const failures=(data.upstreams||[]).filter(s=>s.last_probe_tls_error);
 const paths=data.paths||{};
 const ranked=values=>Object.entries(values||{}).sort((a,b)=>b[1]-a[1]);
 const rows=entries=>!entries.length?'<tr><td colspan="2">Пока нет данных</td></tr>':entries.map(([label,count])=>`<tr><td class="mono">${esc(label)}</td><td>${num(count)}</td></tr>`).join('');
 const processing=Object.entries(pathNames).map(([path,label])=>`
  <div class="distribution-row">
   <div><span>${label}</span><strong>${num(paths[path])}</strong></div>
   <progress value="${paths[path]||0}" max="${Math.max(1,data.total)}" aria-label="${label}"></progress>
  </div>`).join('');
 return `<div class="diagnostic-stats-grid" data-view="${view}">
  ${show('events')?`${incidentExplorer(data)}
    ${errors?`<section class="panel"><h2>Ошибки запросов без DNSSEC</h2>
      ${diagnosticMetrics([['PTR',num(errors.ptr)],['Обычный DNS',num(errors.other)],['DNS-AI',num(errors.dns_ai)]])}
      <p class="muted">Повторных PTR из кэша · ${num(data.cached_ptr_errors||0)}. Обычный DNS включает ручные группы и Gateway.</p>
    </section>`:''}`:''}
  ${show('quic')?`<section class="panel quic-report"><h2>Поздние ответы QUIC</h2>
    ${data.quic_observed!=null?`${diagnosticMetrics([['Потоков после тайм-аута',num(data.quic_observed)],['Поздних ответов',num(data.quic_late)],['Последнее опоздание',data.quic_late?ms(data.quic_last_lag_ms):'—'],['Повторных передач',num(data.quic_retransmits)]])}
    <h3>Серверы и типы запросов</h3>
    ${lateHistory(data.quic_late_history)||'<p class="muted">За время работы нет записей с запоздавшими ответами.</p>'}
    <p class="muted">Задержка отсчитывается от тайм-аута до прихода ответа в сокет. Без метки сокета указано время до чтения. Закрытые потоки могут скрыть часть ответов.</p>`:'<p>Статистика QUIC недоступна.</p>'}
  </section>`:''}
  ${show('requests') && data.cache_fresh!=null?`<section class="panel cache-report">
    <h2>Кэш DNS</h2>
    ${diagnosticMetrics([['Свежие ответы',num(data.cache_fresh)],['Устаревшие ответы',num(data.cache_stale)],['Общие ответы',num(data.shared_replies)],['Промахи',num(data.cache_misses)],['Из них с истёкшим TTL',num(data.cache_expired)],['Вытеснено записей',num(data.cache_evicted)]])}
    <h3>Фоновое обновление</h3>
    ${diagnosticMetrics([['Запущено',num(data.cache_refreshes)],['Из них до истечения TTL',num(data.cache_prefetch)],['Обновлено',num(data.cache_updated)],['В работе',num(data.cache_active)],['Без обновления',num(data.cache_failed)],['Записей в кэше',num(data.cache_entries)]])}
    ${prefetchReport(data)}
    ${data.cache_eligible!=null?`<details><summary>Какие записи обновляются в фоне</summary>
      ${diagnosticMetrics([['Подходят для обновления',num(data.cache_eligible)],['С подсетью ECS',num(data.cache_with_ecs)],['С EDNS Padding',num(data.cache_with_padding)],['Повтор после TTL',num(data.cache_recurrent)]])}
      <p class="muted">Одна запись может содержать и ECS, и Padding. После запроса с истёкшим TTL служба планирует одно обновление заранее. Для следующего достаточно одного нового обращения клиента.</p>
      <h3>Причины пропуска</h3>
      ${diagnosticMetrics([['Маршрут или DNSSEC',num(data.cache_skip_policy)],['Флаги запроса',num(data.cache_skip_flags)],['Параметры EDNS',num(data.cache_skip_edns)],['Тип запроса или ответ',num(data.cache_skip_answer)],['TTL меньше 5 с',num(data.cache_skip_ttl)],['Мало повторов до TTL',num(data.cache_skip_cold)]])}
      <p class="muted">Первые пять причин учитываются при записи в кэш. Последняя показывает, сколько записей истекло без достаточного числа повторов. При следующем запросе они ещё могут обновиться.</p>
    </details>`:''}
    <p class="muted">Счётчики с запуска службы. Промах при первой проверке может закончиться общим ответом, если другой запрос уже выполняется.</p>
  </section>`:''}
  ${show('requests')?`<section class="panel diagnostic-paths"><h2>Способы обработки</h2>${processing}</section>
  <section class="panel diagnostic-types"><h2>Типы DNS-запросов</h2>${table(['Тип','Запросов'],rows(ranked(data.types)))}
   ${data.rd0_replies?`<h2>Запросы без рекурсии (RD=0)</h2>
   ${table(['Итоговый ответ','Запросов'],rows(Object.entries(data.rd0_replies).filter(([,n])=>n)))}
   <p class="muted">Транспортные тайм-ауты попыток с запуска: ${num(data.attempt_timeouts)} · из них при RD=0: ${num(data.rd0_attempt_timeouts)}. У одного запроса может быть несколько попыток.</p>`:''}
  </section>
  <section class="panel diagnostic-domains">
   <h2>Частые домены</h2>
   <p class="muted">По последним ${num(data.retained)} записям журнала.</p>
   ${table(['Домен','Запросов'],rows(ranked(data.top_domains).slice(0,20)))}
  </section>
  `:''}
  ${show('dnssec')?`<section class="panel diagnostic-network"><h2>Локальная проверка DNSSEC</h2>
   ${v?.truncated_proofs?`<p class="note">С запуска службы сервер возвращал неполные данные DNSSEC. Не удалось получить ключи или записи DS · ${num(v.truncated_proofs)}. Если ошибка повторяется, добавьте резервный сервер в <a href="#profiles">профиль</a> или выберите «На DNS-сервере», если доверяете его проверке DNSSEC.</p>`:''}
   ${diagnosticMetrics([['Отказы DNSSEC',num(data.dnssec_refusals)],['Повторно из кэша отказов',num(data.refusal_hits)],['Подписей проверено',v?num(v.secure):'—'],['Зоны без подписи',v?num(v.insecure):'—'],['Переходы на резерв',v?num(v.fallback):'—']])}
   ${data.servfail==null?'<p class="muted">Отказы DNSSEC учитываются отдельно от ошибок DNS.</p>':''}
   ${dnssecStatistics(data)}
   ${v?`<details><summary>Ошибки и ресурсы валидатора</summary>
   <p>Ошибки валидации — ${num(v.bogus)} · просрочено — ${num(v.expired)} · нет подтверждения — ${num(v.missing)} · ошибки транспорта — ${num(v.transport)} · истёк срок проверки — ${num(v.deadline)} · занято — ${num(v.busy)}</p>
   <p class="muted">Попытки с запуска ядра. Запросов DS и DNSKEY — ${num(v.keys)}, из них совместных — ${num(v.joined)}. Ожидание ключей — ${num(v.key_ms)} мс. CPU — ${num(Math.round(v.cpu_us/1000))} мс. Ответов из кэша валидатора — ${num(v.hits)}. Лимит кэшей — ${num(v.cache_limit_kib)} КиБ.</p>
   </details>`:'<p>Нет данных локального валидатора.</p>'}
  </section>`:''}
  ${show('network')?`
  ${data.network_incidents!=null?`<section class="panel diagnostic-network">
   <h2>Доступность внешних DNS</h2>
   ${diagnosticMetrics([['Массовых сбоев',num(data.network_incidents)],['Тайм-аутов',num(data.attempt_timeouts)],['Проверок watchdog',num(data.watchdog_queries)],['Неудачных проверок',num(data.watchdog_errors)]])}
   ${data.worker_pool?queueStats(data.worker_pool):''}
   ${data.network_incident_active?'<p class="error-text">Сейчас несколько серверов не отвечают</p>':''}
   ${data.last_network_incident?`<p>Последний сбой · ${esc(date(data.last_network_incident))}</p>`:''}
   <div class="network-columns"><section><h3>Резерв и восстановление</h3>
    ${diagnosticList([['Сразу через резерв',data.reserve_priority_queries],['Из аварийного кэша',data.normal_stale],['Без внешней попытки',data.normal_skipped]])}
   </section>
   ${ai?`<section><h3>Ошибки DNS-AI</h3>${diagnosticList([['После обращения к DNS',ai.attempted],['Повторы общего запроса',ai.coalesced],['Пауза',ai.paused],['Истёк срок в очереди',ai.queued],...(ai.other?[['Прочие',ai.other]]:[])])}</section>`:''}</div>
   <details><summary>Как определяется массовый сбой</summary>
   <p class="muted">За 10 секунд без успешного обмена не ответили три разных хоста общего профиля по UDP и TCP. Учитываются разные запрошенные имена или независимые проверки. Проверка TCP 443 отдельно показывает доступность двух адресов. По ней одной нельзя определить причину сбоя.</p></details>
   ${data.client_replies!=null?`<p class="muted">Отдельно от ошибок DNS · ${num(data.client_replies)} ответов на неполные или неподдерживаемые запросы и отказов без рекурсии (RD=0).</p>`:''}
   ${data.recent_errors?.length?`<details><summary>Последние ошибки DNS · ${num(data.recent_errors.length)}</summary>
    ${data.recent_errors.map(e=>`<p style="overflow-wrap:anywhere"><strong>${esc(date(e.at))} · ${esc(e.rcode)}</strong> · ${esc(e.domain)} · ${esc(e.type==='OTHER'&&e.qtype!=null?'TYPE'+e.qtype:e.type)}${e.qclass!=null&&e.qclass!==1?' · CLASS'+num(e.qclass):''} · ${ms(e.ms)}${e.client_reply?' · Запрос клиента':''}<br>${esc(e.server||'—')} · ${esc(failureLabel(e))}${e.trace?'<br>'+esc(e.trace):''}</p>`).join('')}</details>`:''}
   ${data.error_peaks?.length?`<details><summary>Всплески ошибок · от 5 за минуту</summary>
    ${data.error_peaks.map(p=>`<p><strong>${esc(date(p.at))}</strong> · ${num(p.errors)} из ${num(p.total)} · DNS-AI ${num(p.dns_ai)} · PTR ${num(p.ptr)} · Остальные ${num(p.errors-p.ptr-p.dns_ai)}${
      p.independent!=null && p.coalesced!=null && p.max_group!=null
        ? `<br>Независимых неудачных запросов — ${num(p.independent)} · объединённых повторов — ${num(p.coalesced)} · макс. размер группы — ${num(p.max_group)}` : ''}${
      p.failures?.length ? `<br>DNS-серверы и причины отказов: ${p.failures.map(f=>`${esc(f.server||'—')} — ${esc(f.reason||'—')} ×${num(f.count)}`).join('; ')}` : ''}</p>`).join('')}
   </details>`:''}
  </section>`:''}
  ${data.network_incidents==null?'<p>История доступности недоступна.</p>':''}
  ${failures.length?`<section class="panel tls-history"><h2>Ошибки TLS при фоновых проверках DNS</h2>
   ${failures.map(s=>`<div><strong>${esc(s.server)}</strong>${probeFailure(s)}</div>`).join('')}
  </section>`:''}
  `:''}
 </div>`;
}
function diagnosticChain(data){
 const rows=data.upstreams||[],healthy=rows.filter(s=>s.state==='up').length;
 const nodes=[
  ['Запросы',num(data.total),'grid','#diagnostics?requests',false],
  ['Кэш',num(data.paths?.cache),'layers','#home',false],
  ['Серверы',healthy+' / '+rows.length,'server','#dns',rows.some(s=>s.state==='down')],
  ['Тайм-ауты',num(data.attempt_timeouts),'activity','#diagnostics?network',data.attempt_timeouts],
  ['Отказы DNSSEC',num(data.dnssec_refusals),'shield','#diagnostics?dnssec',data.dnssec_refusals],
  ['Отказы SERVFAIL',num(data.servfail),'journal','#logs',data.servfail]
 ];
 return nodes.map(([name,value,symbol,url,warning],i)=>`<a href="${url}" class="chain-step ${warning?'attention':''}">
 <svg class="svg-icon" aria-hidden="true"><use href="#i-${symbol}"/></svg>
 <span>${name}</span><b>${value}</b></a>`).join('');
}
async function refreshDiagnosticStatistics(){
 const container=$('#diagnostic-statistics');
 if(!container)return;
 try{
  const data=await runtimeRead(1);
  if(page!=='diagnostics'||!container.isConnected)return;
  const template=document.createElement('template');
  const chain=$('#dns-chain');
  if(chain){
   template.innerHTML=`<div id="dns-chain" aria-label="Статистика с запуска DNS">${diagnosticChain(data)}</div>`;
   patchLiveNode(chain,template.content.firstElementChild);
  }
  if(container.hidden)return;
  template.innerHTML=diagnosticStatistics(data,container.dataset.view);
  if(container.firstElementChild?.matches('.diagnostic-stats-grid')){
   patchLiveNode(container.firstElementChild,template.content.firstElementChild);
  }else{
   container.replaceChildren(template.content);
  }
  container.onclick=e=>{
   const button=e.target.closest('[data-incident]');
   if(!button)return;
   selectedIncident=button.dataset.incident;
   template.innerHTML=incidentExplorer(data);
   patchLiveNode(container.querySelector('.incident-list'),template.content.firstElementChild);
  };
 }catch(e){
  if(page==='diagnostics'&&container.isConnected)$('#dns-chain')?.replaceChildren();
  if(page==='diagnostics'&&container.isConnected)container.innerHTML=`<p class="error-text">Статистика недоступна. ${esc(e.message)}</p>`;
 }
}
async function openExplanation(domain='',type='A'){
 const types=[['A','A · IPv4'],['AAAA','AAAA · IPv6'],['HTTPS','HTTPS'],['SVCB','SVCB']];
 const selected=types.some(([value])=>value===type)?type:'A';
 modal('Как обрабатывается домен',`<form id="explain-form"><div class="field-grid">${field('domain','Точный домен',domain,'text','required placeholder="chatgpt.com"')}${select('type','Тип запроса',types,selected)}</div><button class="primary">Выполнить запрос и объяснить</button></form><div id="explain-result"><p class="muted">Проверка выполняет настоящий запрос внутри DNS-движка. Она не меняет правила и не входит в счётчики трафика.</p></div>`)
}
function explainResult(r){const local=r.path==='hosts',cached=r.path==='cache';return `<div class="explanation"><div class="panel-head"><h2 class="mono">${esc(r.domain)}</h2>${pathBadge(r.path)}</div><div class="status-list">${[['Тип / результат',r.type+' · '+r.rcode],['Ответ',(r.answers||[]).join(', ')||'Записей этого типа нет'],['Время обработки',ms(r.milliseconds)],['Сработавшее локальное правило',r.rule||'Нет'],['Источник',r.source?ownerName(r.source):'—'],['Группа',r.group?groupName(r.group):'—'],['Исключение',r.exclusion||'Нет'],['DNS-сервер',r.upstream||(local?'Внешний сервер не запрашивался':r.path==='ntp'?'Обычный DNS на bootstrap IP':'—')],['Ответ в кэше первоначально от',cached?(pathNames[r.origin]||r.origin):'—']].map(([k,v])=>`<div class="status-row"><span>${k}</span><span>${esc(v)}</span></div>`).join('')}</div>${r.error?`<div class="note warning">${esc(r.error)}</div>`:''}${r.profile==='gateway'&&[r.path,r.origin].includes('gateway')?`<div class="note">Активен Cloudflare Gateway. ${r.gateway_local===false?'Локальные подмены отключены. ':''}NXDOMAIN может быть результатом политики Gateway; это не отказ сервера.</div>`:''}${r.exclusion?'<p class="note">Исключение имеет приоритет над локальным HOSTS. Дальше действуют DNS-группы и общий профиль.</p>':''}${r.attempts?.length?`<h3>Попытки обращения к DNS</h3>${table(['Сервер','Результат','Время'],r.attempts.map(a=>`<tr><td class="mono">${esc(a.server)}${a.error?`<div class="error-text">${esc(a.error)}</div>`:''}</td><td>${a.state==='success'?'Получен ответ':a.state==='cancelled'?'Отменена после выбора ответа':'Ошибка обмена'}${a.error?`<div class="error-text">${esc(a.error)}</div>`:''}</td><td>${a.state==='cancelled'?'—':ms(a.milliseconds)}</td></tr>`).join(''))}`:''}<div class="actions">${ob('Открыть правило','rule',`data-domain="${esc(r.rule||r.domain)}"`)}${r.rule?ob('Назначить группу','assign-group',`data-domain="${esc(r.rule)}"`):''}</div></div>`}
async function diagnostics(){
 selectedIncident='';
 const views=[['events','События'],['check','Проверка домена'],['requests','Запросы'],['network','Доступность'],['quic','QUIC'],['dnssec','DNSSEC']];
 const requested=location.hash.split('?')[1]||'';
 const initial=location.hash==='#statistics'?'requests':views.some(([key])=>key===requested)?requested:'events';
 $('#content').innerHTML=`<div id="dns-chain" aria-label="Статистика с запуска DNS"></div>
 <div class="diag-nav" role="group" aria-label="Разделы диагностики">${views.map(([key,label])=>`<button type="button" data-diag="${key}">${label}</button>`).join('')}</div>
 <div id="domain-check" hidden><section class="panel"><h2>Проверка домена</h2><form id="diagnostic-form"><div class="field-grid">${field('domain','Домен','example.com','text','required')}${select('public','Сравнить с обычным публичным DNS',[['','Без сравнения'],['cloudflare','Cloudflare DoH'],['google','Google DoH']], '')}</div><button class="primary">Проверить</button></form><p class="muted">Проверяются DNS, TCP, TLS и сертификат. Успешный TLS и HTTP 403 не гарантируют доступность сервиса.</p>
 <details><summary>Повторы и интервал</summary><form id="diagnostic-settings-form" class="diagnostic-settings-form"><div class="field-grid">
 ${field('retries','Последовательных проверок',cfg.diagnostic_retries,'number','min="1" max="3" required')}
 ${field('interval','Интервал повторов, секунд',cfg.diagnostic_interval_seconds,'number','min="1" max="30" required')}
 </div><button>Сохранить настройки проверки</button></form></details></section><div id="diagnostic-result"></div></div>
 <div id="diagnostic-statistics"></div>`;
 function selectView(key){
  for(const button of document.querySelectorAll('[data-diag]'))button.setAttribute('aria-pressed',String(button.dataset.diag===key));
  $('#domain-check').hidden=key!=='check';
  const stats=$('#diagnostic-statistics');
  stats.hidden=key==='check';
  stats.dataset.view=key;
  stats.innerHTML='<p class="muted">Загрузка статистики…</p>';
  return refreshDiagnosticStatistics();
 }
 $('.diag-nav').onclick=e=>{
  const button=e.target.closest('[data-diag]');
  if(!button||button.getAttribute('aria-pressed')==='true')return;
  history.replaceState(null,'','#diagnostics?'+button.dataset.diag);
  selectView(button.dataset.diag);
 };
 await selectView(initial);
}
function showDiagnostic(r){$('#diagnostic-result').innerHTML=`<section class="panel"><div class="panel-head"><h2>${esc(r.domain)}</h2><span class="badge">${r.override?'Подмена активна':r.expected_override?'Подмена не подтверждена' :'Внешний DNS'}</span></div><p class="muted">Источник: ${esc(r.source)} · ${esc(r.rule||'нет локального правила')}</p>${(r.attempts||[]).filter(a=>a.error).map(a=>`<div class="tls-detail"><strong>${esc(a.server)}</strong><div class="error-text">${esc(a.error)}</div></div>`).join('')}${table(['Запрос','Ответ','Результат'],r.dns.map(v=>`<tr><td>${v.type}</td><td class="mono">${esc(v.ips.join(', ')||'Нет записей')}</td><td>${esc(v.error||v.rcode)}</td></tr>`).join(''))}<div class="note ${r.system_bypass_suspected?'warning':''}">Системный DNS: ${esc(r.system_dns?.join(', ')||r.system_error||'Нет ответа')}${r.system_bypass_suspected?'<br>Возможен обход локальной службы системным DNS. Проверьте DNS роутера, DoH/DoT и кэш.':''}</div>${r.public_dns?`<p class="muted">Публичный DNS: ${esc(r.public_dns.join(', '))}. ${esc(r.public_dns_note)} ${esc(r.public_dns_error||'')}</p>`:''}</section><section class="panel"><h2>Проверка IP</h2>${table(['IP','Результат','TCP / TLS','Время','Сертификат'],r.checks.map(c=>`<tr><td class="mono">${esc(c.ip)}</td><td>${esc(c.status)}<div class="muted">${esc(c.error)}</div></td><td>${c.tcp?'✓':'×'} / ${c.tls?'✓':'×'}</td><td>${c.milliseconds} мс</td><td class="muted">${esc(c.certificate)}</td></tr>`).join(''))}<p class="muted">Проверка сервиса доступна для известных безопасных endpoint. Неизвестные сервисы остаются непроверенными; записи автоматически не отключаются.</p></section>`}
