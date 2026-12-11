'use strict';
const $=s=>document.querySelector(s), esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let state={services:[],users:[],protocols:[],events:[]},page='overview',filter='all',search='',busy=false;
const names={overview:'Обзор',services:'Службы',users:'Пользователи',protocols:'Протоколы',settings:'HTTPS и доступ',images:'Образы',events:'Журнал событий'};
const modal=$('#modal');
async function api(path,data){const r=await fetch(new URL('api/'+path,document.baseURI),data===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});const body=await r.json();if(!r.ok){if(r.status===401){$('#shell').hidden=true;$('#login').hidden=false;}throw Error(body.error||'Ошибка запроса');}return body;}
function toast(text,error=false){$('#toast').textContent=text;$('#toast').className=error?'error':'';$('#toast').hidden=false;setTimeout(()=>$('#toast').hidden=true,6500);}
async function load(){try{state=await api('state');$('#login').hidden=true;$('#shell').hidden=false;$('#nav-count').textContent=state.services.length;$('#updated').textContent='Обновлено '+new Date().toLocaleTimeString('ru',{hour:'2-digit',minute:'2-digit'});render();}catch(e){if(!$('#login').hidden)return;toast(e.message,true);}}
function navigate(p){page=p;filter='all';search='';location.hash=p;render();}
function heading(title,description,action=true){return `<div class="page-heading"><div><span class="eyebrow">ВАША СЕТЬ ПОД КОНТРОЛЕМ</span><h1>${title}</h1><p>${description}</p></div>${action?'<button class="primary" data-action="create"><span>＋</span> Создать службу</button>':''}</div>`;}
function empty(title,description,action='create',button='Создать службу'){return `<div class="empty"><span class="empty-icon">◇</span><h3>${title}</h3><p>${description}</p>${action?`<button class="secondary" data-action="${action}">＋ ${button}</button>`:''}</div>`;}
function serviceTable(overview=false,onlyProtocol=null){const services=state.services.filter(s=>(!onlyProtocol||s.protocol===onlyProtocol)&&(!search||(s.name+' '+s.host+' '+s.protocol).toLowerCase().includes(search.toLowerCase()))&&(filter==='all'||(filter==='running'?s.running:!s.running)));return `<div class="panel">${!overview?`<div class="toolbar"><input class="search" id="search" aria-label="Поиск служб" placeholder="⌕  Найти по имени, адресу или протоколу" value="${esc(search)}"><div class="filters">${[['all','Все службы'],['running','Запущены'],['stopped','Остановлены']].map(([id,n])=>`<button data-filter="${id}" class="filter ${filter===id?'active':''}">${n}</button>`).join('')}</div></div>`:''}${services.length?`<div class="table-wrap"><table><thead><tr><th>НАЗВАНИЕ / АДРЕС</th><th>ПРОТОКОЛ</th><th>СТАТУС</th><th>ДОСТУПЫ</th><th>ДЕЙСТВИЯ</th></tr></thead><tbody>${services.map(s=>`<tr><td><div class="service-name"><span class="service-logo">${s.protocol==='hysteria2'?'ϟ':'◇'}</span><div><strong>${esc(s.name)}</strong><span class="subtext mono">${esc(s.host)}:${s.port}</span></div></div></td><td><span class="badge protocol">${esc(state.protocols.find(p=>p.id===s.protocol)?.name)}</span></td><td><span class="badge ${s.running?'green':s.desired==='running'?'amber':''}">● ${s.running?'Работает':s.desired==='running'?'Требует проверки':'Остановлена'}</span></td><td class="mono">${s.protocol==='wdtt'?`${s.capacity?.used??'?'} / ${s.capacity?.limit??10} мест`:`${state.users.filter(u=>u.service_id===s.id&&u.enabled).length} активных`}</td><td><div class="actions"><button data-action="${s.running?'stop':'start'}" data-id="${s.id}" title="${s.running?'Остановить':'Запустить'}">${s.running?'Ⅱ':'▷'}</button>${turnFull(s)?`<button disabled title="Лимит TURN-подписок достигнут">＋</button><button data-action="turn-limit" data-id="${s.id}" title="Информация о лимите">ⓘ</button>`:`<button data-action="add-user" data-id="${s.id}" title="Выдать доступ">＋</button>`}<button data-action="details" data-id="${s.id}" title="Настройки и экспорт">•••</button></div></td></tr>`).join('')}</tbody></table></div>`:empty(search||filter!=='all'?'Службы не найдены':'Здесь начинается ваша сеть',search||filter!=='all'?'Измените запрос или фильтр.':'Создайте первую службу, добавьте пользователя и импортируйте подключение в YPtun.',search||filter!=='all'?null:'create')}</div>`;}
function eventsPanel(limit=30){return `<div class="panel">${state.events.length?state.events.slice(0,limit).map(e=>`<div class="event"><span class="local-dot" style="margin-top:6px"></span><span>${esc(e.message)}</span><time>${new Date(e.at*1000).toLocaleString('ru',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'})}</time></div>`).join(''):empty('Пока всё спокойно','Создание служб и изменения доступов появятся здесь.',null)}</div>`;}
function size(bytes){if(bytes==null)return '—';const units=['Б','КиБ','МиБ','ГиБ','ТиБ'];let i=0;while(bytes>=1024&&i<units.length-1){bytes/=1024;i++;}return `${bytes.toFixed(i?1:0)} ${units[i]}`;}
async function loadSystem(){if(page!=='overview'||$('#shell').hidden||!$('#system-status'))return;try{const s=await api('system'),node=$('#system-status');if(!node||page!=='overview')return;const ratio=x=>x&&x.total?`${size(x.used)} / ${size(x.total)} · ${(100*x.used/x.total).toFixed(1)}%`:'Недоступно';const uptime=s.uptime_seconds==null?'Недоступно':`${Math.floor(s.uptime_seconds/86400)} д ${Math.floor(s.uptime_seconds%86400/3600)} ч ${Math.floor(s.uptime_seconds%3600/60)} мин`;node.innerHTML=`<div class="stats">${[['CPU',s.cpu_percent==null?'Ожидание / недоступно':s.cpu_percent.toFixed(1)+'%','Загрузка процессора'],['Память',ratio(s.memory),'Использовано'],['Диск /',ratio(s.disk),'Использовано'],['Время работы',uptime,'С последней перезагрузки']].map(([n,v,note])=>`<div class="stat"><div class="stat-top">${n}</div><div class="system-value">${esc(v)}</div><div class="stat-note">${note}</div></div>`).join('')}</div><p class="mono">Версия ${esc(s.version)}${s.revision?' · ревизия '+esc(s.revision.slice(0,12)):''} · Load average: ${s.load_average?s.load_average.map(x=>x.toFixed(2)).join(' / '):'недоступно'}</p>${Object.keys(s.errors).length?`<p class="form-error">Некоторые показатели недоступны: ${esc(Object.entries(s.errors).map(([k,v])=>k+': '+v).join('; '))}</p>`:''}`;}catch(e){const node=$('#system-status');if(node)node.textContent='Не удалось получить состояние системы: '+e.message;}}
function render(){updateImageNotice();if(page==='turn')page='services';if(!names[page])page='overview';$('#breadcrumb').textContent=names[page];document.querySelectorAll('[data-page]').forEach(b=>b.classList.toggle('active',b.dataset.page===page));const running=state.services.filter(s=>s.running).length;let html='';
if(page==='overview'){html=heading('Обзор сети','Все подключения, протоколы и доступы — в одном месте.')+`<section class="hero"><div class="hero-copy"><span class="eyebrow">ОДНА ПАНЕЛЬ. РАЗНЫЕ МАРШРУТЫ.</span><h2>Свобода подключения.<br>Полный контроль.</h2><p>Разворачивайте службы, управляйте доступом и создавайте конфигурации для YPtun.</p></div><span class="hero-symbol">⌁</span><button class="secondary hero-action" data-page="protocols">Выбрать протокол <span>↗</span></button></section><div class="stats">${[['Всего служб',state.services.length,'На этом хосте','▤'],['Запущено',running,running?'Контейнеры работают':'Нет запущенных служб','◉'],['Пользователи',(state.people||[]).length,'Общие подписки','♙'],['Протоколы',state.protocols.length,'Автоматические настройки','◇']].map(([n,v,note,icon])=>`<div class="stat"><div class="stat-top">${n}<span class="stat-icon">${icon}</span></div><div class="stat-number">${v.toString().padStart(2,'0')}</div><div class="stat-note">${note}</div></div>`).join('')}</div><div class="section-heading"><h2>Ваши службы <span>${state.services.length}</span></h2><button class="text-btn" data-page="services">Все службы ↗</button></div>${serviceTable(true)}<div class="lower-grid"><section><div class="section-heading"><h2>Последние события</h2><button class="text-btn" data-page="events">Открыть журнал ↗</button></div>${eventsPanel(3)}</section><section><div class="section-heading"><h2>Быстрый старт</h2><span class="eyebrow">3 ШАГА</span></div><div class="panel">${[['01','Создайте службу','Протокол и конфигурация'],['02','Добавьте пользователя','Индивидуальный ключ'],['03','Импортируйте в YPtun','Ссылка или конфиг']].map(([i,n,d])=>`<div class="protocol-mini"><span class="mono">${i}</span><strong>${n}</strong><small>${d}</small></div>`).join('')}</div></section></div>`;}
if(page==='overview')html='<div class="section-heading"><h2>Состояние сервера</h2><span class="mono">Обновление каждые 5 секунд</span></div><div id="system-status">Загрузка…</div>'+html;
if(page==='services')html=heading('Службы','Управляйте контейнерами и конфигурациями на хосте панели.')+(!state.docker_enabled?'<div class="notice">Запуск Docker отключён на хосте. Создание конфигураций и экспорт доступны. Для запуска установите YPTUN_ALLOW_DOCKER=1.</div>':'')+serviceTable()+turnPage();
if(page==='protocols')html=heading('Любой маршрут. Одна панель.','Выберите протокол или подключите собственный движок.',false)+`<div class="notice">Панель генерирует конфигурации и ключи. Укажите только необходимые поля: адрес сервера, комнату или домен. Ручной JSON доступен отдельным режимом.</div><div class="catalog">${state.protocols.map(p=>`<article class="protocol-card"><span class="badge ${p.mode==='native'?'green':''}">${p.id==='raw'?'⌘ Свой JSON':'↗ Автонастройка'}</span><h2>${esc(p.name)}</h2><p>${esc(p.description)}</p><div class="card-foot"><span>${esc(p.core)}</span><button class="secondary" data-action="create" data-protocol="${p.id}">Настроить ↗</button></div></article>`).join('')}</div>`;
if(page==='images')html=heading('Образы движков','Проверенные ссылки на реестры и сборки из закреплённых исходников.',false)+'<div id="image-list">Загрузка каталога…</div>';
if(page==='users')html=peoplePage();
if(page==='settings'){const h=state.https||{};html=heading('HTTPS и доступ','Настройка сертификата, внешнего адреса и self-SNI.',false)+`<div class="notice">IP-режим создаёт самоподписанный сертификат: браузер покажет предупреждение, пока вы не добавите сертификат в доверенные. Для домена Let’s Encrypt выдаёт и автоматически продлевает публичный сертификат.</div><div class="panel"><div class="modal-body"><div class="tip"><strong>Вход: ${esc(state.username)} · сессия 12 часов</strong>Пароль хранится в виде PBKDF2-хеша. После 10 неудачных попыток вход блокируется на 15 минут для этого IP. Случайный путь: <span class="mono">${esc(state.base_path)}/</span></div><p class="mono">Текущий адрес: ${esc(h.host||'не настроен')} · ${esc(h.mode||'локальный HTTP')}</p><form id="https-form"><div class="grid"><label>Способ получения сертификата<select name="mode" id="https-mode"><option value="domain">Домен · Let’s Encrypt</option><option value="ip">IP · самоподписанный</option><option value="upload">Свой сертификат · домен или IP</option></select></label>${field('host','Домен или IP',h.host||'','required placeholder="vpn.example.com"')}<div class="full" id="https-upload" hidden><div class="grid"><label>Сертификат PEM<textarea name="certificate" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label><label>Приватный ключ PEM<textarea name="private_key" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></label></div></div><p class="form-error full" id="https-error"></p><div class="full"><button class="primary" type="submit">Настроить HTTPS ↗</button></div><div class="full" id="https-result"></div></div></form></div></div>`;}
if(page==='events')html=heading('Журнал событий','История изменений служб и пользовательских доступов.',false)+eventsPanel();$('#content').innerHTML=html;if(page==='images'){if(!imagesViewOpen){imagesViewOpen=true;openImages();}else loadImages();}else imagesViewOpen=false;if(page==='overview')loadSystem();}
function openModal(title,description,body,foot=''){ $('#modal-content').innerHTML=`<div class="modal-head"><div><h2>${esc(title)}</h2><p>${esc(description)}</p></div><button class="close" data-action="close" aria-label="Закрыть">×</button></div><div class="modal-body">${body}</div>${foot?`<div class="modal-foot">${foot}</div>`:''}`;if(!modal.open)modal.showModal();}
const select=(name,label,items,value)=>`<label>${esc(label)}<select name="${esc(name)}">${items.map(item=>{const [v,n]=Array.isArray(item)?item:[item,item];return `<option value="${esc(v)}" ${v===value?'selected':''}>${esc(n)}</option>`;}).join('')}</select></label>`;
const field=(name,label,value='',extra='',type='text')=>`<label>${label}<input name="${name}" type="${type}" value="${esc(value)}" ${extra}></label>`;
function countryFlag(code){return /^[A-Z]{2}$/.test(code)?String.fromCodePoint(...[...code].map(c=>127397+c.charCodeAt(0)))+' ':'';}
function connectionName(s,country){const p=state.protocols.find(p=>p.id===s.protocol);let name=p?.name||s.protocol;if(s.protocol==='vless'){name+=' · '+(s.transport||'tcp').toUpperCase();if(s.self_sni)name+=' · SELF';}return countryFlag(country)+name;}
function countryField(value=''){return field('country','Страна сервера (код ISO)',value,'maxlength="2" pattern="[A-Za-z]{2}" placeholder="Определяется автоматически"')+'<small class="full" data-country-status></small>';}
function setupCountry(form,host,update){
 const input=form.querySelector('[name="country"]'),status=form.querySelector('[data-country-status]');
 let request=0;
 input.addEventListener('input',()=>{request++;form.dataset.countryPending='false';input.value=input.value.toUpperCase();status.textContent='Страна указана вручную';update();});
 const resolve=async value=>{
  const current=++request;input.value='';update();
  if(!value){form.dataset.countryPending='false';status.textContent='Укажите адрес сервера';return;}
  form.dataset.countryPending='true';status.textContent='Определяем страну сервера… Можно сохранить без флага.';
  try{const result=await api('country',{host:value});if(current!==request||!form.isConnected)return;input.value=result.country;status.textContent='Страна определена по базе DB-IP';update();}
  catch(e){if(current!==request||!form.isConnected)return;status.textContent='Не удалось определить страну: '+e.message+'. Название будет без флага; код можно указать вручную.';}
  finally{if(current===request)form.dataset.countryPending='false';}
 };
 if(host){host.addEventListener('change',()=>resolve(host.value));if(!input.value&&host.value)resolve(host.value);}
 return resolve;
}
function setupNewAccess(form,s){
 const name=form.querySelector('[name="name"]'),person=form.querySelector('[name="person_id"]'),newPerson=form.querySelector('[name="new_person_name"]');
 form.dataset.nameEdited='false';
 const update=()=>{if(form.dataset.nameEdited==='false')name.value=connectionName(s,form.querySelector('[name="country"]').value);};
 name.addEventListener('input',()=>{form.dataset.nameEdited='true';});
 const owner=()=>{newPerson.disabled=!!person.value;newPerson.required=!person.value;newPerson.closest('label').hidden=!!person.value;};
 person.addEventListener('change',owner);owner();update();
 const resolve=setupCountry(form,null,update);if(!s.country)resolve(s.host);
}
function renderServiceForm(protocol='vless',existing=null){
 const s=existing||currentServiceDefaults||{protocol,name:'',host:state.https?.host||'',port:protocol==='wdtt'?56000:state.https?.host?8443:443,security:'reality',sni:state.https?.host||'www.microsoft.com',transport:'tcp',path:'/tunnel'};
 openModal(existing?'Настройки службы':'Новая служба','Конфигурация сохраняется на хосте панели.',`<form id="service-form" data-id="${existing?.id||''}"><div class="grid"><label class="full">Протокол<select name="protocol" ${existing?'disabled':''}>${state.protocols.map(p=>`<option value="${p.id}" ${p.id===s.protocol?'selected':''}>${esc(p.name)} · ${p.id==='raw'?'свой JSON':'автонастройка'}</option>`).join('')}</select></label>${field('name','Название',s.name,'required placeholder="Например, Frankfurt · основной"')}${field('host','Внешний IP / домен',s.host,'required placeholder="vpn.example.com"')}${countryField(s.country||'')}${field('port','Порт',s.port,'min="1" max="65535" required','number')}<div id="protocol-fields" class="full"></div><p class="form-error full" id="form-error"></p></div></form>`,`<button class="secondary" data-action="close">Отмена</button><button class="primary" type="submit" form="service-form">${existing?'Сохранить':'Создать службу'} ↗</button>`);
 const form=$('#service-form'),select=form.querySelector('[name="protocol"]'),name=form.querySelector('[name="name"]');
 let nameEdited=false;
 const updateName=()=>{
  if(existing||nameEdited)return;
  const p=state.protocols.find(p=>p.id===select.value);
  if(!p)return;
  name.value=connectionName({protocol:p.id,transport:form.querySelector('[name="transport"]')?.value,self_sni:form.querySelector('[name="self_sni"]')?.value==='true'},form.querySelector('[name="country"]').value);
 };
 const update=()=>{protocolFields(select.value,s);updateName();};
 name.addEventListener('input',()=>{nameEdited=true;});
 setupCountry(form,form.querySelector('[name="host"]'),updateName);
 form.addEventListener('change',e=>{if(['transport','security','self_sni'].includes(e.target.name))updateName();});
 select.addEventListener('change',async()=>{try{const d=await api('service-defaults',{protocol:select.value});Object.assign(s,d);for(const key of ['host','port'])form.querySelector('[name="'+key+'"]').value=d[key];update();}catch(e){toast(e.message,true);}});
 update();
}
function advancedProtocolFields(id,s){
 const p=state.protocols.find(p=>p.id===id),root=$('#protocol-fields');
 if(id==='wdtt'){
  const teams=(s.call_provider||(s.id||s.vk_hash?'vkcalls':'vkteams'))==='vkteams';
  const image=state.image_catalog?.find(i=>i.id==='wdtt')?.reference;
  root.innerHTML=`<div class="notice">${image?`Соберите образ ${esc(image)} в разделе «Образы». `:''}Лимит туннеля — 10 подписок.</div><div class="grid"><label class="full">Сервис звонков<select name="call_provider"><option value="vkteams" ${teams?'selected':''}>VK Teams</option><option value="vkcalls" ${teams?'':'selected'}>VK Calls</option></select></label><p class="tip full" data-vk-teams>Клиент создаёт звонок автоматически. Общая подписка включает VK Teams в YPtun 4.0.3 и новее.</p><div class="full" data-vk-calls><label>VK-хеши / ссылки на звонки (до 4)<textarea name="vk_hash">${esc(s.vk_hash||'')}</textarea><small>Эти ссылки используются всеми подключениями службы.</small></label></div>${field('wg_port','Внутренний WG-порт',s.wg_port||56001,'min="1024" max="65535"','number')}${field('local_port','Локальный порт клиента',s.local_port||9000,'min="1024" max="65535"','number')}${field('dns','DNS для клиента',s.dns||'1.1.1.1')}</div>`;
  const provider=root.querySelector('[name="call_provider"]'),hash=root.querySelector('[name="vk_hash"]');
  const updateProvider=()=>{
   const automatic=provider.value==='vkteams';
   root.querySelector('[data-vk-teams]').hidden=!automatic;
   root.querySelector('[data-vk-calls]').hidden=automatic;
   hash.disabled=automatic;
   hash.required=!automatic&&(!s.id||!!s.vk_hash||s.call_provider==='vkteams');
  };
  provider.addEventListener('change',updateProvider);updateProvider();
  return;
 }
 const stringify=v=>typeof v==='string'?v:JSON.stringify(v||{},null,2);
 const select=(name,label,items,value)=>`<label>${label}<select name="${name}">${items.map(item=>{const [v,n]=Array.isArray(item)?item:[item,item];return `<option value="${esc(v)}" ${v===value?'selected':''}>${esc(n)}</option>`;}).join('')}</select></label>`;
 if(p.mode==='custom'){
  const presets=(state.image_catalog||[]).filter(i=>i.protocols.includes(id));
  const preset=presets.find(i=>i.id===s.image_id)||(!s.image?presets[0]:null);
  if(preset){s.image_id=preset.id;s.image=preset.reference;if(!s.command)s.command=preset.command;}
  root.innerHTML=`<div class="notice">${esc(preset?.note||'Свой Docker-образ и полный конфиг движка.')} ${preset?.recipe?'Образ подготавливается при установке; повторная сборка доступна в разделе «Образы».':''}</div><div class="grid">${select('image_id','Пресет образа',[['','Свой образ'],...presets.map(i=>[i.id,i.name+(i.recipe?' · сборка':' · реестр')])],preset?.id||'')}${field('image','Docker-образ',s.image||'','required')}<label class="full">Аргументы запуска (JSON-массив)<input name="command" value="${esc(typeof s.command==='string'?s.command:JSON.stringify(s.command||[]))}"></label><label class="full">${['trusttunnel','snolc'].includes(preset?.id)?'Пакет файлов (JSON: имя файла → содержимое)':['warp','freeturn'].includes(preset?.id)?'Переменные окружения (JSON-объект)':'Полная конфигурация'}<textarea name="raw_config" rows="9" required>${esc(s.raw_config||(['warp','openflux'].includes(preset?.id)?'{}':''))}</textarea><small>Путь конфигурации: ${esc(preset?.config_path||'/etc/yptun/config.conf')}. Для TrustTunnel и snolc используйте пакет файлов; для OpenFlux задайте --url в аргументах.</small></label></div>`;
  $('[name="image_id"]').onchange=e=>{const found=presets.find(i=>i.id===e.target.value);Object.assign(s,Object.fromEntries(new FormData($('#service-form'))));s.image_id=found?.id||'';s.image=found?.reference||'';s.command=found?.command||[];s.raw_config='';protocolFields(id,s);};return;
 }
 if(id==='webproxy'){root.innerHTML=`<div class="notice">Telegram WebProxy через HTTPS / WebSocket. Укажите отдельный домен с DNS на этот сервер. При запуске nginx настроит HTTPS автоматически. Образ подготавливается при установке; повторная сборка доступна в разделе «Образы». Каждый доступ получит отдельный secret и ссылку tg://webproxy; в подписку он не входит.</div><input type="hidden" name="transport" value="tcp"><input type="hidden" name="security" value="none">`;return;}
 if(id==='mieru'){root.innerHTML=`<div class="notice">Mieru (mita): закреплённая сборка из исходников enfein/mieru, образ подготавливается в разделе «Образы». Сервер слушает диапазон портов; каждому подключению выдаётся отдельный пароль и ссылка mierus://.</div><div class="grid">${field('port_end','Конечный порт диапазона',s.port_end||s.port||'','required min="1" max="65535"','number')}${select('udp','UDP',[['false','Выключен · только TCP'],['true','Включён · TCP и UDP']],String(!!s.udp))}${field('mtu','MTU',s.mtu||1400,'min="576" max="9000"','number')}</div><input type="hidden" name="transport" value="tcp"><input type="hidden" name="security" value="none">`;return;}
 const shadows=id==='shadowsocks',hy=id==='hysteria2',proxy=['vless','vmess','trojan'].includes(id);
 const transports=(state.transports||[]).filter(t=>(t.protocols||['vless','vmess','trojan']).includes(id)&&(id!=='trojan'||t.security.includes('tls')));const t=transports.find(t=>t.id===(s.transport||'tcp'))||transports[0];
 let choices=hy?['tls']:shadows?['none']:id==='trojan'?['tls']:id==='vmess'?t.security.filter(v=>v!=='reality'):t.security;
 if(!choices.includes(s.security))s.security=choices[0];
 root.innerHTML=`<div class="grid"><div class="full group-title">Inbound · основные параметры</div>${field('listen','Listen IP',s.listen||'0.0.0.0','required')}${select('sniffing','Sniffing · HTTP / TLS / QUIC',[['false','Выключен'],['true','Включён · routeOnly']],String(!!s.sniffing))}${shadows?select('method','Шифрование',['chacha20-ietf-poly1305','aes-128-gcm','aes-256-gcm'],s.method||'chacha20-ietf-poly1305'):''}${proxy?`<div class="full group-title">Transport · транспорт</div>${select('transport','Network',transports.map(t=>[t.id,t.name]),t.id)}${field('path','Path / gRPC serviceName',s.path||'/tunnel')}${field('transport_host','Host / Authority',s.transport_host||'')}${t.id==='xhttp'?select('xhttp_mode','XHTTP mode',['auto','packet-up','stream-up','stream-one'],s.xhttp_mode||'auto'):''}${t.id==='kcp'?field('kcp_seed','mKCP seed',s.kcp_seed||''):''}<details class="full" ${t.id==='xdrive'?'open':''}><summary>Дополнительные настройки транспорта · JSON</summary><div class="grid"><label>Настройки сервера<textarea name="transport_settings" rows="6">${esc(stringify(s.transport_settings))}</textarea></label><label>Клиентские переопределения<textarea name="client_transport_settings" rows="6">${esc(stringify(s.client_transport_settings))}</textarea></label></div><p class="mono">${esc(t.key)}${t.id==='xdrive'?' · обязательны service, remoteFolder и параметры хранилища':''}. Hysteria/XDrive и расширенные настройки экспортируются полным JSON.</p></details>`:''}<div class="full group-title">Security · защита соединения</div>${select('security','Security',choices,s.security)}${!shadows?field('sni','Server Name / SNI',s.sni||s.host,'required'):''}${proxy?select('fingerprint','uTLS Fingerprint',['chrome','firefox','safari','edge','random','randomized'],s.fingerprint||'chrome'):''}<div id="tls-fields" class="full"></div>${hy?field('obfs','Salamander password',s.obfs||''):''}</div>`;
 const capture=()=>{const fields=Object.fromEntries(new FormData($('#service-form')));Object.assign(s,fields);s.self_sni=fields.self_sni==='true';s.sniffing=fields.sniffing==='true';s.allow_insecure=fields.allow_insecure==='true';};
 if(proxy)$('[name="transport"]').onchange=e=>{const next=e.target.value;capture();s.transport=next;s.transport_settings={};s.client_transport_settings={};if(next!=='tcp')s.flow='';protocolFields(id,s);};
 const security=$('[name="security"]');
 const tls=()=>{
  const advanced=root.querySelector('.minimal-advanced .advanced-fields');
  if(advanced)for(const name of ['certificate','private_key','alpn','tls_min','allow_insecure','flow'])advanced.querySelector('[name="'+name+'"]')?.closest('label')?.remove();
  const v=security.value;
  $('#tls-fields').innerHTML=v==='tls'?`<div class="certificate-toolbar"><strong>Сертификат службы</strong><div class="grid">${select('certificate_mode','Способ выпуска',[['domain','Домен · Let’s Encrypt'],['ip','IP · самоподписанный']],s.certificate_mode||'domain')}${field('certificate_host','Домен / IP сертификата',s.certificate_host||s.sni||s.host||'')}</div><button type="button" class="secondary" data-action="generate-cert">Выпустить сертификат ↗</button><small id="certificate-status">Выпуск по кнопке. Домен должен указывать на сервер; для IP потребуется доверие на клиенте.</small></div><input type="hidden" name="certificate_id" value="${esc(s.certificate_id||'')}"><div class="grid"><label>Certificate PEM<textarea name="certificate" required>${esc(s.certificate||'')}</textarea></label><label>Private Key PEM<textarea name="private_key" required>${esc(s.private_key||'')}</textarea></label>${field('alpn','ALPN · через запятую',Array.isArray(s.alpn)?s.alpn.join(','):s.alpn||'')}${select('tls_min','Min TLS version',['1.2','1.3'],s.tls_min||'1.2')}${select('allow_insecure','Allow insecure',[['false','Выключено · проверять сертификат'],['true','Включено · доверять самоподписанному']],String(!!s.allow_insecure))}</div>`:v==='reality'?`<div class="grid">${select('self_sni','Self-SNI',[['false','Внешний TLS-сайт'],['true','Автонастройка · свой домен и сайт']],String(!!s.self_sni))}<div class="tip"><strong>Reality · X25519 и Short ID</strong>Ключи и Short ID создаются автоматически. Self-SNI использует свой HTTPS-сайт для RAW, XHTTP и gRPC.</div></div>`:'<div class="notice">Без TLS. Используйте защищённый внешний транспорт или доверенную сеть.</div>';
  if(id==='vless'&&t.id==='tcp'&&['tls','reality'].includes(v))$('#tls-fields').insertAdjacentHTML('beforeend',select('flow','Flow',[['','Без flow'],['xtls-rprx-vision','xtls-rprx-vision']],s.flow??(v==='reality'?'xtls-rprx-vision':'')));
 };
 security.onchange=()=>{capture();tls();simplifyNative(id);};tls();
}
function shareSection(id,title){return `<section class="share-section"><strong>${title}</strong><div class="share-actions"><button type="button" class="secondary" id="${id}-copy">Копировать</button><button type="button" class="secondary" id="${id}-qr" aria-expanded="false">Показать QR</button><button type="button" class="secondary" id="${id}-download">Скачать файл</button><button type="button" class="secondary" id="${id}-show" aria-expanded="false">Показать текст</button></div><div class="share-qr" id="${id}-qr-code" hidden></div><pre class="code" id="${id}-text" hidden></pre></section>`;}
function bindShare(id,value,filename){const show=$('#'+id+'-show'),text=$('#'+id+'-text'),qrButton=$('#'+id+'-qr'),qrBox=$('#'+id+'-qr-code');show.onclick=()=>{const visible=text.hidden;text.hidden=!visible;text.textContent=visible?value:'';show.textContent=visible?'Скрыть текст':'Показать текст';show.setAttribute('aria-expanded',String(visible));};$('#'+id+'-copy').onclick=async()=>{try{await navigator.clipboard.writeText(value);toast('Скопировано');}catch{toast('Не удалось скопировать. Нажмите «Показать текст» и скопируйте вручную.',true);}};$('#'+id+'-download').onclick=()=>{const a=document.createElement('a'),url=URL.createObjectURL(new Blob([value],{type:'text/plain;charset=utf-8'}));a.href=url;a.download=filename;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};qrButton.onclick=()=>{if(!qrBox.hidden){qrBox.hidden=true;qrBox.replaceChildren();qrButton.textContent='Показать QR';qrButton.setAttribute('aria-expanded','false');return;}if(new TextEncoder().encode(value).length>2953){toast('Конфигурация слишком большая для QR-кода. Скачайте файл.',true);return;}try{qrcode.stringToBytes=qrcode.stringToBytesFuncs['UTF-8'];const qr=qrcode(0,'L');qr.addData(value);qr.make();qrBox.innerHTML=qr.createSvgTag({cellSize:4,scalable:true,alt:'QR-код'});qrBox.hidden=false;qrButton.textContent='Скрыть QR';qrButton.setAttribute('aria-expanded','true');}catch(e){toast('Не удалось создать QR-код. Скачайте файл или скопируйте текст.',true);}};}
async function showProfile(id,full=false){const u=state.users.find(u=>u.id===id);const result=await api('users/'+id+(full?'/config':'/profile'));const service=state.services.find(s=>s.id===u.service_id);if(service?.protocol==='webproxy'){openModal('Telegram · '+u.name,'Добавьте прокси в Telegram по ссылке. Это подключение не входит в подписку.',shareSection('profile-share','Ссылка для добавления в Telegram'),`<a class="primary" href="${esc(result.content)}">Добавить в Telegram ↗</a>`);bindShare('profile-share',result.content,'telegram-proxy-'+u.id+'.txt');return;}const owner=(state.people||[]).find(p=>p.id===u.person_id);const url=owner?location.origin+'/subscription/'+owner.token:state.services.find(s=>s.id===u.service_id)?.protocol==='wdtt'?location.origin+'/turn-sub/'+u.token:new URL('sub/'+u.token,document.baseURI).href;openModal('Подключение · '+u.name,service?.call_provider==='vkteams'?'После импорта выберите VK Teams в настройках подключения в YPtun 4.0.3 или новее.':'Импортируйте ссылку или файл в YPtun. Передавайте их только владельцу доступа.',shareSection('profile-share','Профиль подключения')+shareSection('subscription-share','Ссылка на подписку'),`<button class="secondary" data-action="${owner?'person-rotate':'rotate'}" data-id="${owner?owner.id:id}">Сменить ссылку</button>${['vless','vmess','trojan'].includes(state.services.find(s=>s.id===u.service_id)?.protocol)?`<button class="secondary" data-action="full-profile" data-id="${id}">Полный JSON</button>`:''}`);bindShare('profile-share',result.content,'yptun-'+u.id+(result.content.trim().startsWith('{')?'.json':'.txt'));bindShare('subscription-share',url,'yptun-subscription.txt');}
function confirmAction(title,description,action,id){openModal(title,description,`<p style="font-size:12px;line-height:1.8">${esc(description)}</p>`,`<button class="secondary" data-action="close">Отмена</button><button class="danger" data-action="${action}" data-id="${id}" data-confirmed="1">Подтвердить</button>`);}
document.addEventListener('click',async e=>{const b=e.target.closest('button,[data-page]');if(!b||busy)return;if(b.dataset.page){navigate(b.dataset.page);return;}if(b.dataset.filter){filter=b.dataset.filter;render();return;}const action=b.dataset.action,id=b.dataset.id;if(!action)return;try{if(action.startsWith('person-')||action==='edit-access'||action==='turn-limit'){await peopleAction(action,id);return;}if(action==='close'){modal.close();return;}if(action==='turn-edit-user'){const u=await api('users/'+id+'/settings');await turnUserForm(u.service_id,u);return;}if(action==='turn-hashes'){turnHashes();return;}if(action==='random-port'){const result=await api('service-defaults',{protocol:$('[name="protocol"]').value,exclude_port:$('[name="port"]').value});$('[name="port"]').value=result.port;toast('Выбран свободный случайный порт: '+result.port);return;}if(action==='generate-cert'){await generateServiceCertificate(b);return;}if(action==='image-op'){await imageOperation(id,b.dataset.operation);return;}if(action==='create'){createForm(b.dataset.protocol||'vless');return;}if(action==='add-user'){userForm(id);return;}if(action==='full-profile'){await showProfile(id,true);return;}if(action==='profile'){await showProfile(id);return;}if(action==='details'){const s=state.services.find(x=>x.id===id);openModal(s.name,'Управление службой',`<div class="tip"><strong>${esc(s.protocol.toUpperCase())} · ${esc(s.host)}:${s.port}</strong>Служба выполняется на хосте панели. Поле адреса используется в клиентских профилях.</div><p class="mono">Состояние: ${s.running?'контейнер работает':'контейнер остановлен или недоступен'}</p><div class="actions" style="flex-wrap:wrap"><button data-action="edit" data-id="${id}">Редактировать конфиг</button><button data-action="restart" data-id="${id}">Перезапустить</button><button data-action="logs" data-id="${id}">Журнал Docker</button><a class="secondary" href="api/services/${id}/export" download>Скачать пакет ZIP ↗</a><button data-action="delete" data-id="${id}" style="color:#a34e41">Удалить службу</button></div>`);return;}if(action==='edit'){createForm(null,await api('services/'+id+'/settings'));return;}if(action==='logs'){const r=await api('services/'+id+'/logs');openModal('Журнал службы','Последние 100 строк Docker',`<pre class="code">${esc(r.content)}</pre>`);return;}if(['delete','delete-user','toggle','rotate','stop'].includes(action)&&!b.dataset.confirmed){const msg={delete:'Служба и её пользователи будут удалены. Сначала остановите контейнер.', 'delete-user':'Генератор: ключ будет отозван, служба перезапустится. Свой движок: сначала остановите службу и вручную удалите ключ из её конфига.',toggle:'Доступ изменится. Работающая служба перезапустится; возможен краткий разрыв соединений.',rotate:'Старая ссылка подписки перестанет работать. Сам VPN-ключ не изменится.',stop:'VPN-подключения этой службы будут разорваны.'};confirmAction('Подтвердите действие',msg[action],action,id);return;}busy=true;b.disabled=true;const kind=['toggle','delete-user','rotate'].includes(action)?'users':'services';await api(`${kind}/${id}/${action==='delete-user'?'delete':action}`,{});modal.close();await load();toast('Изменения применены');}catch(err){toast(err.message,true);}finally{busy=false;b.disabled=false;}});
document.addEventListener('submit',async e=>{e.preventDefault();const f=e.target;if(f.id==='login-form'){try{await api('login',Object.fromEntries(new FormData(f)));f.reset();await load();}catch(err){$('#login-error').textContent=err.message;}return;}if(f.id==='https-form'){
if(busy)return;busy=true;const button=f.querySelector('[type="submit"]');button.disabled=true;button.textContent='Получение сертификата…';
try{const result=await api('https',Object.fromEntries(new FormData(f)));state.https=result;const host=result.host.includes(':')?'['+result.host+']':result.host;const url='https://'+host+state.base_path+'/';$('#https-result').innerHTML=`<div class="tip"><strong>HTTPS настроен</strong><a href="${esc(url)}">Открыть панель: ${esc(url)} ↗</a>${result.mode==='ip'?'<p>Сертификат самоподписанный. Требуется добавить его в доверенные на устройстве.</p>':''}</div>`;toast('HTTPS настроен');}catch(err){$('#https-error').textContent=err.message;}finally{busy=false;button.disabled=false;button.textContent='Настроить HTTPS ↗';}return;
}if(!['service-form','user-form','turn-user-form','turn-hash-form','access-edit-form','person-form','traffic-form'].includes(f.id)||busy)return;const b=document.querySelector(`[form="${f.id}"]`);busy=true;b.disabled=true;try{const data=Object.fromEntries(new FormData(f));if(f.dataset.nameEdited!==undefined)data.auto_name=f.dataset.nameEdited==='false';if(f.id==='service-form'){data.protocol=$('[name="protocol"]').value;data.simple_engine=data.simple_engine==='true';data.self_sni=data.self_sni==='true';data.sniffing=data.sniffing==='true';data.allow_insecure=data.allow_insecure==='true';data.udp=data.udp==='true';data.flow=data.flow||'';if(data.command)data.command=JSON.parse(data.command);await api(f.dataset.id?'services/'+f.dataset.id+'/edit':'services',data);}else if(f.id==='traffic-form'){const gib=Number(data.limit_gib);if(!Number.isFinite(gib)||gib<0)throw Error('Укажите неотрицательный лимит');await api('people/'+f.dataset.id+'/traffic',{limit_bytes:Math.round(gib*1024**3),reset:data.reset==='true'});}else if(f.id==='person-form')await api(f.dataset.id?'people/'+f.dataset.id+'/edit':'people',data);else if(f.id==='access-edit-form')await api('users/'+f.dataset.id+'/edit',data);else if(f.id==='turn-user-form')await api(f.dataset.id?'users/'+f.dataset.id+'/edit':'users',data);else if(f.id==='turn-hash-form')await api('turn-hashes',data);else await api('users',data);modal.close();await load();toast(f.id==='service-form'?'Служба сохранена':f.id==='person-form'?'Пользователь сохранён':f.dataset.id?'Изменения сохранены':'Доступ создан');}catch(err){$('#form-error').textContent=err.message;}finally{busy=false;b.disabled=false;}});
document.addEventListener('input',e=>{if(e.target.id==='search'){search=e.target.value;const pos=e.target.selectionStart;render();$('#search').focus();$('#search').setSelectionRange(pos,pos);}});
$('#refresh').onclick=()=>load();$('#logout').onclick=async()=>{await api('logout',{});$('#shell').hidden=true;$('#login').hidden=false;};window.addEventListener('hashchange',()=>{page=location.hash.slice(1)||'overview';render();});modal.addEventListener('click',e=>{if(e.target===modal)modal.close();});page=location.hash.slice(1)||'overview';load();setInterval(loadSystem,5000);

document.addEventListener('change',e=>{if(e.target.id==='https-mode')$('#https-upload').hidden=e.target.value!=='upload';});

document.addEventListener('change',e=>{if(e.target.name==='self_sni'&&e.target.value==='true'&&state.https?.self_sni_ready){const sni=$('[name="sni"]');if(sni)sni.value=state.https.host;simplifyNative('vless');}});

async function generateServiceCertificate(button){
 busy=true;button.disabled=true;
 try{
  $('#certificate-status').textContent='Выпускается сертификат…';
  const result=await api('certificates',{mode:$('[name="certificate_mode"]').value,host:$('[name="certificate_host"]').value});
  $('[name="certificate"]').value=result.certificate;$('[name="private_key"]').value=result.private_key;$('[name="certificate_id"]').value=result.certificate_id;$('[name="sni"]').value=result.host;
  $('#certificate-status').textContent='Сертификат готов · '+result.expires+(result.mode==='domain'?' · автопродление':' · самоподписанный; настройте доверие на клиенте');
  toast('Сертификат выпущен. Сохраните службу.');
 }catch(e){$('#certificate-status').textContent=e.message;toast(e.message,true);}finally{busy=false;button.disabled=false;}
}
let imageTimer;
function updateImageNotice(){
 const updates=state.image_updates||{},count=updates.count||0,badge=$('#image-update-count'),notice=$('#image-update-notice');
 if(badge){badge.hidden=!count;badge.textContent=count;}
 if(notice){notice.hidden=!count;notice.textContent=`Обновления образов: ${count} ↗`;}
}
async function refreshImageUpdates(){
 if($('#shell').hidden)return;
 try{state.image_updates=await api('image-updates');updateImageNotice();}catch{}
}
function imageUpdateText(u){
 if(!u?.checked_at)return 'Обновления ещё не проверялись';
 const when=new Date(u.checked_at*1000).toLocaleString('ru');
 if(u.error)return `Не удалось проверить: ${esc(u.error)} · ${when}${u.available?' · ранее было найдено обновление':''}`;
 return `${u.available?'Доступно обновление':u.installed?'Установлена актуальная версия':'Образ ещё не установлен'} · ${when}`;
}
async function loadImages(){
 try{
  const items=await api('images');if(page!=='images')return;
  await refreshImageUpdates();if(page!=='images')return;
  const checking=state.image_updates?.checking;
  $('#image-list').innerHTML=`<div class="section-heading"><span class="mono">${checking?'Проверка обновлений выполняется…':'Проверка при открытии вкладки'}</span><button class="secondary" data-action="image-op" data-id="all" data-operation="check-updates" ${checking?'disabled':''}>Проверить все обновления</button></div><div class="notice">После обновления образа связанные работающие службы перезапускаются автоматически. Остановленные службы не запускаются. Собственные образы сохраняются. При ошибке панель попытается восстановить прежнюю версию.</div><div class="catalog">${items.map(i=>`<article class="protocol-card"><span class="badge ${i.update?.available?'amber':i.local?'green':''}">${i.update?.available?'Доступно обновление':i.local?'Образ установлен':'Не установлен'}</span><h2>${esc(i.name)}</h2><div class="mono" style="overflow-wrap:anywhere">${esc(i.reference)}</div><p>${esc(i.note||'Готовый образ разработчика проекта.')}</p><p class="mono">${imageUpdateText(i.update)}</p>${i.update?.available?`<p class="mono">Новая версия: ${esc(i.update.revision?.slice(0,12)||i.update.reference)}${i.update.digest?' · '+esc(i.update.digest.slice(0,19)):''}</p>`:''}<a class="text-btn" target="_blank" rel="noreferrer" href="${esc(i.source)}">Исходники ↗</a>${i.revision?`<p class="mono">Выбранная ревизия: ${esc(i.revision.slice(0,12))}</p>`:''}<div class="actions" style="margin-top:15px"><button data-action="image-op" data-id="${i.id}" data-operation="check-updates" ${i.job?.status==='running'?'disabled':''}>Проверить обновления</button>${i.update?.available?`<button class="primary" data-action="image-op" data-id="${i.id}" data-operation="update" ${i.job?.status==='running'||i.update.error?'disabled':''}>Обновить</button>`:''}<button data-action="image-op" data-id="${i.id}" data-operation="${i.kind==='build'?'build':'pull'}" ${i.job?.status==='running'?'disabled':''}>${i.kind==='build'?'Пересобрать':'Скачать'}</button></div>${i.job?`<p class="mono">${esc(i.job.action)} · ${esc(i.job.status)} ${esc(i.job.error||'')}</p>${i.job.restarted_services?.length?`<p class="mono">Перезапущены: ${i.job.restarted_services.map(esc).join(', ')}</p>`:''}${i.job.log?`<details><summary>Журнал операции</summary><pre class="code">${esc(i.job.log)}</pre></details>`:''}`:''}</article>`).join('')}</div>`;
  clearTimeout(imageTimer);if(checking||items.some(i=>i.job?.status==='running'))imageTimer=setTimeout(loadImages,4000);
 }catch(e){if(page==='images')$('#image-list').textContent=e.message;}
}
let imagesViewOpen=false;
async function openImages(){
 try{await api('images/all/check-updates',{force:false});}catch(e){toast(e.message,true);}
 if(page==='images')await loadImages();
}
async function imageOperation(id,operation){try{await api('images/'+id+'/'+operation,{force:true});await loadImages();if(operation==='update')toast('Обновление образа запущено. Журнал доступен на карточке.');}catch(e){toast(e.message,true);}}
setInterval(refreshImageUpdates,60000);
document.addEventListener('input',e=>{if(['certificate','private_key'].includes(e.target.name)){const id=$('[name="certificate_id"]');if(id)id.value='';}});

document.addEventListener('change',async e=>{
 if(e.target.name!=='service_id'||!['user-form','turn-user-form'].includes(e.target.form?.id))return;
 const form=e.target.form,id=e.target.value,draft=Object.fromEntries(new FormData(form));
 if(state.services.find(s=>s.id===id)?.protocol==='wdtt')await turnUserForm(id);else userForm(id,grantPersonId);
 const next=$('#user-form')||$('#turn-user-form');
 if(next)for(const name of ['person_id','new_person_name','vk_hash']){
  const field=next.querySelector(`[name="${name}"]`);if(field&&draft[name])field.value=draft[name];
 }
 if(next){next.querySelector('[name="person_id"]').dispatchEvent(new Event('change',{bubbles:true}));if(form.dataset.nameEdited==='true'){next.dataset.nameEdited='true';next.querySelector('[name="name"]').value=draft.name;}}
});
function turnPage(){const services=state.services.filter(s=>s.protocol==='wdtt'),users=state.users.filter(u=>services.some(s=>s.id===u.service_id)),available=services.find(s=>!turnFull(s));return `<div class="section-heading"><h2>VK-TURN / qWDTT · подписчики ${users.length}</h2><div class="actions"><button data-action="create" data-protocol="wdtt">＋ Создать туннель</button><button data-action="turn-hashes">Библиотека VK-хешей</button>${available?`<button data-action="add-user" data-id="${available.id}">＋ Выдать подписку</button>`:services.length?`<button data-action="turn-limit" data-id="${services[0].id}">Лимит подписок</button>`:''}</div></div><div class="panel">${users.length?`<div class="table-wrap"><table><thead><tr><th>МЕТКА</th><th>СЛУЖБА</th><th>СРОК</th><th>ТРАФИК</th><th>СТАТУС</th><th>ДЕЙСТВИЯ</th></tr></thead><tbody>${users.map(u=>`<tr><td>${esc(u.name)}</td><td>${esc(services.find(s=>s.id===u.service_id)?.name)}</td><td>${u.expires_at?new Date(u.expires_at*1000).toLocaleDateString('ru'):'—'}</td><td>${trafficAccessCell(u.traffic)}</td><td>${u.expires_at&&u.expires_at*1000<Date.now()?'Истёк':u.enabled?'Активен':'Отозван'}</td><td><div class="actions"><button data-action="profile" data-id="${u.id}">Подписка</button><button data-action="turn-edit-user" data-id="${u.id}">Изменить</button><button data-action="toggle" data-id="${u.id}">${u.enabled?'Отозвать':'Включить'}</button><button data-action="delete-user" data-id="${u.id}">Удалить</button></div></td></tr>`).join('')}</tbody></table></div>`:empty('Нет подписчиков','Создайте TURN-туннель и выдайте первый доступ.',null)}</div>`;}
async function turnHashes(){const r=await api('turn-hashes');openModal('Библиотека VK-хешей','Хеши звонков VK для назначения подписчикам.',`<form id="turn-hash-form"><label>Добавить хеши (до 4 за раз)<textarea name="hashes" required></textarea></label><pre class="code">${esc(r.hashes.join('\n')||'Библиотека пуста')}</pre><p id="form-error" class="form-error"></p></form>`,`<button class="secondary" data-action="close">Закрыть</button><button class="primary" type="submit" form="turn-hash-form">Добавить</button>`);}

let currentServiceDefaults=null;
function advancedGroup(root,title='Дополнительно'){
 let d=root.querySelector(':scope > details.minimal-advanced');
 if(!d){d=document.createElement('details');d.className='minimal-advanced full';d.innerHTML=`<summary>${esc(title)}</summary><div class="grid advanced-fields"></div>`;root.append(d);}
 return d.querySelector('.advanced-fields');
}
function moveFields(root,names,target){for(const name of names){const input=root.querySelector(`[name="${name}"]`);const label=input?.closest('label');if(label&&!target.contains(label))target.append(label);}}
async function createForm(protocol='vless',existing=null){
 try{currentServiceDefaults=existing?null:await api('service-defaults',{protocol});renderServiceForm(protocol,existing);const f=$('#service-form'),extra=advancedGroup(f.querySelector('.grid'),'Адрес сервера и порт');moveFields(f,['port'],extra);extra.insertAdjacentHTML('beforeend',field('image_override','Docker-образ (пусто — стандартный)',existing?.image_override||'','placeholder="registry/image:tag"'));extra.insertAdjacentHTML('beforeend','<button class="secondary" type="button" data-action="random-port">Другой случайный порт</button>');if((existing?.protocol||protocol)!=='webproxy'&&$('[name="host"]').value!=='127.0.0.1')moveFields(f,['host'],extra);$('[name="name"]').required=false;}
 catch(e){toast(e.message,true);}
}
function protocolFields(id,s){
 if(id==='webproxy'){const form=$('#service-form'),host=form.querySelector('[name="host"]');if(host)form.querySelector('.grid').insertBefore(host.closest('label'),form.querySelector('#protocol-fields'));}
 const reroll=document.querySelector('[data-action="random-port"]');if(reroll)reroll.hidden=false;
 if(state.protocols.find(p=>p.id===id)?.mode==='custom'){minimalCustomFields(id,s);return;}
 advancedProtocolFields(id,s);
 if(id==='wdtt'){const r=$('#protocol-fields');moveFields(r,['wg_port','local_port','dns'],advancedGroup(r));return;}
 simplifyNative(id);
}
function simplifyNative(id){
 if(id==='webproxy')return;
 const root=$('#protocol-fields');if(!root)return;
 if(root.querySelector('[name="certificate"]')&&!root.querySelector('.panel-cert-notice'))root.insertAdjacentHTML('afterbegin','<div class="notice panel-cert-notice">По умолчанию используется сертификат панели. Для другого сертификата заполните поля или выпустите его вручную.</div>');
 const extra=advancedGroup(root);
 moveFields(root,['listen','sniffing','path','transport_host','fingerprint','alpn','tls_min','allow_insecure','flow','obfs','kcp_seed','method'],extra);
 for(const title of root.querySelectorAll('.group-title'))title.hidden=true;
 for(const name of ['certificate','private_key']){const input=root.querySelector(`[name="${name}"]`);if(input)input.required=false;}
 moveFields(root,['certificate','private_key'],extra);
 const own=root.querySelector('[name="self_sni"]')?.value==='true';
 const sni=root.querySelector('[name="sni"]')?.closest('label');
 if(sni){if(own||root.querySelector('[name="security"]')?.value==='tls')extra.append(sni);else root.querySelector('.grid')?.append(sni);}
 const transport=root.querySelector('[name="transport"]')?.value;
 if(['ws','httpupgrade','grpc','xhttp'].includes(transport)){
  const input=root.querySelector('[name="path"]');if(input?.value==='/tunnel')input.closest('label').querySelector('small')?.remove();
 }
 // XDrive credentials and storage location are essential, so its JSON stays visible.
 const json=root.querySelector('details:not(.minimal-advanced)');if(json&&transport!=='xdrive'&&!extra.contains(json))extra.append(json);
}
const rtcTransportNames={datachannel:'DataChannel',vp8channel:'VP8Channel',seichannel:'SEIChannel',videochannel:'VideoChannel'};
const masterdnsSharedAccess='У подписчиков MasterDNS общий ключ службы. Удаление доступа убирает профиль из подписки. Ранее сохранённый профиль может подключаться, пока служба работает с тем же ключом.';
const masterdnsResolverPreset=`212.188.4.10
195.34.32.116
213.87.0.1
213.87.1.1
213.87.142.95
213.87.142.85
213.87.142.94
213.87.142.84
213.87.74.21
213.87.74.5
213.87.211.20
213.87.210.20
10.10.22.3
194.67.2.114
194.67.1.154
85.249.22.248
85.249.22.249
85.249.22.251
85.249.22.250
176.59.62.125
176.59.62.126
176.59.31.182
176.59.31.183
176.59.223.159
176.59.95.243
176.59.63.148
176.59.63.204
176.59.127.156
80.245.112.23
195.208.4.1
194.147.49.16
84.201.166.221
84.201.166.139
84.201.166.50
84.201.166.116
83.169.217.22
10.112.248.238
10.112.250.2
10.112.248.226
10.148.25.144
10.205.171.77
10.205.171.69
10.93.233.220
10.93.233.252
77.88.8.8
77.88.8.1
77.88.8.2
77.88.8.3
77.88.8.7
77.88.8.88
94.25.113.230
95.167.150.28
91.240.86.14
85.95.168.122
185.22.235.137
195.166.180.239
188.0.190.35
217.18.135.118
95.167.75.62
95.167.26.10
46.254.19.23
46.243.233.247
81.200.149.54
81.200.149.162
79.174.92.201
84.53.201.202
78.36.1.171
95.167.4.129
95.167.26.90
95.167.70.28
95.167.74.6
95.167.185.66
95.167.250.130
95.167.250.131
188.0.191.105
188.128.87.27
51.250.0.3
51.250.16.98
51.250.40.161
84.201.133.197
85.237.61.93
79.174.94.130
185.68.103.249
185.68.103.250
81.88.213.95
89.109.237.52
83.239.224.182
5.61.8.20
31.131.251.183
37.44.44.93
81.200.18.142
81.200.18.145
94.25.35.86
94.25.50.78
94.25.35.237
94.25.50.66
95.139.64.175
95.163.232.240`;
function rtcTransports(provider){return {mtslink:['vp8channel'],salutejazz:['datachannel'],vkcalls:['vp8channel','seichannel','videochannel'],jitsi:['datachannel','vp8channel','seichannel','videochannel'],telemost:['vp8channel','datachannel','seichannel','videochannel']}[provider]||['datachannel'];}
function minimalCustomFields(id,s){
 const root=$('#protocol-fields');
 if(id==='raw'||s.id&&!s.provisioned){advancedProtocolFields(id,s);return;}
 const preset=(state.image_catalog||[]).find(i=>i.protocols.includes(id));
 let controls='';
 if(id==='olcrtc'){const provider=s.provider||'jitsi',transports=rtcTransports(provider),transport=transports.includes(s.rtc_transport)?s.rtc_transport:transports[0];controls=select('provider','Сервис звонков',[['jitsi','Jitsi'],['mtslink','МТС Линк'],['vkcalls','VK Звонки'],['salutejazz','Салют Jazz'],['telemost','Телемост']],provider)+field('room','Комната / ссылка звонка',s.room||'','required')+select('rtc_transport','Транспорт',transports.map(t=>[t,rtcTransportNames[t]]),transport);}
 if(id==='masterdns')controls=`
  ${field('dns_domain','Домен DNS-туннеля',s.dns_domain||'','placeholder="Автоматически"')}
  <p class="tip full">${masterdnsSharedAccess}</p>
  <details class="minimal-advanced full" ${s.resolver_list?'open':''}>
   <summary>Настройки резолверов</summary>
   <div class="grid">
    <label class="full">Список DNS-резолверов
     <textarea name="resolver_list" rows="6" spellcheck="false">${esc(s.resolver_list||'')}</textarea>
     <small>Один IP на строку. Список используется клиентом по UDP 53 и требует делегированного домена. Пустое поле включает прямой резолвер.</small>
    </label>
    ${select('split_resolvers','Резолверы в подписке',[['false','Один профиль'],['true','Группы по 16 резолверов']],String(!!s.split_resolvers))}
    <small class="full">Если клиент проверяет только первые 16 адресов, включите группы и запускайте профили по очереди.</small>
    <div class="full"><button type="button" class="secondary" id="masterdns-resolver-preset">Подставить готовый список</button></div>
    ${field('resolver_ip','IP прямого резолвера',s.resolver_ip||'','placeholder="По адресу службы"')}
   </div>
  </details>`;
 if(id==='openflux')controls=select('flux_transport','Площадка',[['cupsonline','cups.online · автоматически'],['yandex','Яндекс Документы'],['vyandex','Яндекс · видео'],['mailru','Mail.ru'],['telemost','Телемост']],s.flux_transport||'cupsonline')+field('room_url','Ссылка комнаты / документа',s.room_url||'','','url')+'<p class="tip full" id="flux-room-help"></p>';
 if(id==='warp')controls='<div class="tip full">Внешний доступ VLESS + Reality, выход через WARP. Ключи и приватный SOCKS-прокси настраиваются автоматически.</div>';
 if(id==='vkturn')controls='<div class="tip full">WireGuard-backend и ключи будут созданы автоматически. VK-ссылку укажите при выдаче подключения пользователю.</div>';
 if(id==='trusttunnel')controls=`<input type="hidden" name="security" value="tls"><input type="hidden" name="certificate_id" value="${esc(s.certificate_id||'')}"><input type="hidden" name="sni" value="${esc(s.sni||s.host||'')}"><div class="tip full">По умолчанию используется сертификат панели. При необходимости можно выпустить другой или загрузить PEM.</div><div class="grid full">${select('certificate_mode','Сертификат',[['domain','Домен · Let’s Encrypt'],['ip','IP · самоподписанный']],s.certificate_mode||'domain')}${field('certificate_host','Домен или IP для сертификата',s.certificate_host||s.host||'')}<div class="full"><button type="button" data-action="generate-cert">Выпустить сертификат</button><small id="certificate-status">${s.certificate_id?'Сертификат уже привязан':'Сертификат панели используется автоматически'}</small></div></div><details class="minimal-advanced full"><summary>Свой сертификат PEM</summary><div class="grid"><label>Сертификат<textarea name="certificate">${esc(s.certificate||'')}</textarea></label><label>Приватный ключ<textarea name="private_key">${esc(s.private_key||'')}</textarea></label></div></details>`;
 root.innerHTML=`<input type="hidden" name="simple_engine" value="true"><div class="grid">${controls}<div class="tip full">Конфигурация сервера и клиентские профили создаются панелью.${['olcrtc','snolc','openflux'].includes(id)?' Одна персональная выдача на службу.':''}</div><details class="minimal-advanced full"><summary>Образ движка</summary><p class="mono">${esc(preset?.reference||'')}</p><p>Образ скачивается при запуске. Для локальных образов сначала выполните сборку в разделе «Образы».</p></details></div>`;
 if(id==='masterdns')root.querySelector('#masterdns-resolver-preset').onclick=()=>{
  const list=root.querySelector('[name="resolver_list"]');
  list.value=masterdnsResolverPreset;
  list.focus();
 };
 if(id==='olcrtc')root.querySelector('[name="provider"]').onchange=()=>{
  Object.assign(s,Object.fromEntries(new FormData($('#service-form'))));
  const allowed=rtcTransports(s.provider);if(!allowed.includes(s.rtc_transport))s.rtc_transport=allowed[0];
  minimalCustomFields(id,s);
 };
 if(id==='openflux'){
  const transport=root.querySelector('[name="flux_transport"]'),room=root.querySelector('[name="room_url"]'),help=root.querySelector('#flux-room-help');
  const update=()=>{const automatic=transport.value==='cupsonline';room.required=!automatic;help.textContent=automatic?'Оставьте ссылку пустой: комнаты создадутся при сохранении, это может занять до двух минут. Сначала соберите образ OpenFlux в разделе «Образы».':'Укажите ссылку на существующую комнату или документ.';};
  transport.onchange=update;update();
 }

}

function configUpload(id,target){
 const wrap=document.createElement('div');wrap.className='full upload-box';
 const multi=['trusttunnel','snolc'].includes(id);
 const text=id==='trusttunnel'?'Загрузите vpn.toml, hosts.toml, credentials.toml и файлы сертификата':id==='snolc'?'Загрузите конфигурацию и совместимые модули snolc':id==='wireguard'||id==='amneziawg'?'Загрузите серверный файл .conf':id==='olcrtc'?'Загрузите YAML с комнатой и ключом olcRTC':id==='masterdns'?'Загрузите TOML сервера MasterDNS':'Загрузите готовую конфигурацию';
 wrap.innerHTML=`<label>${text}<input type="file" ${multi?'multiple':''} accept=".conf,.json,.toml,.yaml,.yml,.pem,.key,.crt,.so,.txt"><small class="upload-status">${target.value?'Конфигурация уже сохранена. Загрузите файл только для замены.':'Образ и команда выбраны автоматически. JSON вручную вводить не нужно.'}</small></label>`;
 wrap.querySelector('input').onchange=async e=>{
  const files=[...e.target.files];if(!files.length)return;
  try{
   if(files.reduce((n,f)=>n+f.size,0)>11000000)throw Error('Общий размер файлов — не более 11 МБ');
   if(!multi)target.value=await files[0].text();
   else{let values={};try{values=JSON.parse(target.value||'{}');}catch{}
    for(const f of files){if(f.name.endsWith('.so')){const bytes=new Uint8Array(await f.arrayBuffer());let str='';for(let i=0;i<bytes.length;i+=8192)str+=String.fromCharCode(...bytes.subarray(i,i+8192));values[f.name]={base64:btoa(str)};}else values[f.name]=await f.text();}
    target.value=JSON.stringify(values);
   }
   const portInput=target.form?.querySelector('[name="container_port"]');let detected;
   if(!multi){try{const cfg=JSON.parse(target.value);detected=cfg.inbounds?.[0]?.port||cfg.inbounds?.[0]?.listen_port;}catch{}const m=target.value.match(/^\s*(?:ListenPort|listen_port|port)\s*=\s*["']?(\d+)/im);detected=detected||m?.[1];}
   else{const cfg=JSON.parse(target.value);const match=(cfg['vpn.toml']||'').match(/(?:listen_address|listen_addr|address)\s*=\s*["'][^"']*:(\d+)/i);detected=match?.[1];}
   if(portInput&&detected&&Number(detected)>0&&Number(detected)<=65535)portInput.value=detected;
   wrap.querySelector('.upload-status').textContent='Загружено: '+files.map(f=>f.name).join(', ')+(detected?' · порт конфигурации '+detected:'');
  }catch(err){toast(err.message,true);}
 };
 return wrap;
}
document.addEventListener('change',e=>{if(e.target.name==='service_id'&&e.target.form?.id==='user-form')simplifyUser();if(e.target.name==='self_sni')simplifyNative('vless');});

let grantPersonId=null;
function turnFull(s){return s?.protocol==='wdtt'&&s.capacity?.free===0;}
function turnLimitText(s){return `В туннеле «${s?.name||'TURN'}» занято ${s?.capacity?.used??10} из ${s?.capacity?.limit??10} мест. Отключённые подписки тоже занимают место. Удалите ненужную подписку или создайте другой TURN-туннель.`;}
function serviceOptions(services,id,editing=false){return services.map(s=>`<option value="${s.id}" ${s.id===id?'selected':''} ${!editing&&turnFull(s)?'disabled':''}>${esc(s.name)} · ${esc(s.protocol)}${s.protocol==='wdtt'?` · ${s.capacity?.used??'?'} / ${s.capacity?.limit??10}${turnFull(s)?' — лимит достигнут':''}`:''}</option>`).join('');}
function personPicker(value=grantPersonId){return `<label>Владелец доступа<select name="person_id"><option value="">Новый пользователь</option>${(state.people||[]).map(p=>`<option value="${p.id}" ${p.id===value?'selected':''}>${esc(p.name)}</option>`).join('')}</select></label>`;}
function capacityInfo(services){return services.filter(turnFull).map(s=>`<div class="notice full">${esc(s.name)}: лимит подписок достигнут. <button type="button" data-action="turn-limit" data-id="${s.id}">Подробнее</button></div>`).join('');}
function trafficAccessCell(t){return t?.updated_at?`↑ ${size(t.current_upload)} / ↓ ${size(t.current_download)}<span class="subtext">Сегодня: ${size(t.today_total)} · Всё время: ${size(t.lifetime_total)}</span>`:'Ожидание статистики';}
function trafficCell(t){
 if(!t)return 'Ожидание статистики';
 const usage=t.updated_at?`${size(t.total)} · ↑ ${size(t.upload)} / ↓ ${size(t.download)}`:t.unsupported?.length?'Учёт недоступен':'Ожидание статистики';
 return `${usage}<span class="subtext">${t.limit?'Лимит '+size(t.limit):'Без лимита'}${t.pending?' · изменение доступа применяется':t.blocked?' · доступ заблокирован':''}${t.unsupported?.length?' · неполный учёт':''}${t.errors?.length?' · нет свежих данных':''}</span>${t.updated_at?`<span class="subtext">Сегодня: ${size(t.today_total||0)} · Всё время: ${size(t.lifetime_total??t.total)}</span>`:''}`;
}
function peoplePage(){
 const people=state.people||[];
 return heading('Пользователи','Подключения YPtun — в общей подписке, прокси Telegram — по отдельной ссылке.',false)+`<div class="section-heading"><span class="mono">${people.length} пользователей · ${state.users.length} подключений</span><button class="primary" data-action="person-new">＋ Создать пользователя</button></div><div class="panel">${people.length?`<div class="table-wrap"><table><thead><tr><th>ПОЛЬЗОВАТЕЛЬ</th><th>ПОДКЛЮЧЕНИЯ</th><th>ОБЩИЙ ТРАФИК / ЛИМИТ</th><th>ДЕЙСТВИЯ</th></tr></thead><tbody>${people.map(p=>{const links=state.users.filter(u=>u.person_id===p.id);return `<tr><td><strong>${esc(p.name)}</strong></td><td>${links.length} · ${links.filter(u=>u.enabled&&!u.quota_blocked&&(!u.expires_at||u.expires_at*1000>Date.now())).length} активных</td><td>${trafficCell(p.traffic)}</td><td><div class="actions"><button data-action="person-open" data-id="${p.id}">Подключения</button><button data-action="person-grant" data-id="${p.id}">＋ Выдать</button><button data-action="person-traffic" data-id="${p.id}">Трафик и лимит</button>${links.some(u=>state.services.find(s=>s.id===u.service_id)?.protocol!=='webproxy')?`<button data-action="person-sub" data-id="${p.id}">Подписка YPtun ↗</button>`:''}${links.filter(u=>state.services.find(s=>s.id===u.service_id)?.protocol==='webproxy').map(u=>`<button data-action="profile" data-id="${u.id}">Telegram ↗</button>`).join('')}<button data-action="person-edit" data-id="${p.id}">Имя</button>${!links.length?`<button data-action="person-delete" data-id="${p.id}">Удалить</button>`:''}</div></td></tr>`;}).join('')}</tbody></table></div>`:empty('Создайте пользователя','Выдавайте ему подключения к разным службам в любое время.','person-new','Создать пользователя')}</div>`;
}
async function peopleAction(action,id){
 const p=(state.people||[]).find(x=>x.id===id);
 if(action==='person-traffic'){
  const t=p.traffic||{},unsupported=t.unsupported?.length;
  openModal('Трафик · '+p.name,'Сумма отправленного и полученного трафика по всем подключениям пользователя.',`<p>${trafficCell(t)}</p><p class="mono">Текущий счётчик движков: ↑ ${size(t.current_upload||0)} / ↓ ${size(t.current_download||0)}. За сегодня: ↑ ${size(t.today_upload||0)} / ↓ ${size(t.today_download||0)}. День определяется по времени сервера.</p>${unsupported?`<div class="notice">Учёт недоступен для служб: ${t.unsupported.map(esc).join(', ')}. Для установки лимита удалите эти подключения.</div>`:''}${t.errors?.length?`<div class="notice">${t.errors.map(esc).join('; ')}.</div>`:''}<form id="traffic-form" data-id="${id}">${field('limit_gib','Лимит, ГиБ · 0 — без лимита',String((t.limit||0)/1024**3),'min="0" max="1000000" step="any" required','number')}<label><input type="checkbox" name="reset" value="true"> Сбросить расход для лимита (история «Сегодня» и «Всё время» сохранится)</label><p class="mono">Расход сохраняется до ручного сброса, включая удалённые подключения. При достижении лимита доступ блокируется. Проверка каждые 10 секунд; возможен небольшой перерасход. Сброс или увеличение лимита восстановит доступ, заблокированный лимитом.</p><p id="form-error" class="form-error"></p></form>`,`<button class="secondary" data-action="close">Отмена</button><button class="primary" type="submit" form="traffic-form">Сохранить</button>`);return;
 }
 if(action==='person-select-service'){userForm(id,grantPersonId);return;}
 if(action==='turn-limit'){const s=state.services.find(x=>x.id===id);openModal('Лимит TURN-подписок достигнут',turnLimitText(s),'<p>Выбор этого туннеля недоступен, пока не освободится место. Истёкшие доступы удаляет ядро автоматически.</p>',`<button class="primary" data-action="close">Понятно</button>`);return;}
 if(action==='edit-access'){const u=await api('users/'+id+'/settings'),s=state.services.find(x=>x.id===u.service_id);if(s.protocol==='wdtt'){await turnUserForm(s.id,u);return;}openModal('Изменить подключение',s.protocol==='webproxy'?'Новая ссылка появится в профиле подключения. В подписку прокси не входит.':'Изменения попадут в прежнюю подписку пользователя.',`<form id="access-edit-form" data-id="${id}"><div class="grid">${field('name','Метка подключения',u.name,'required maxlength="100"')}${['vless','vmess','warp'].includes(s.protocol)?field('uuid','Новый UUID (пусто — сохранить)','','autocomplete="off"'):''}${s.protocol==='webproxy'?field('webproxy_secret','Новый secret (пусто — сохранить)','','autocomplete="off" minlength="32" maxlength="32" pattern="[a-fA-F0-9]{32}"'):''}${['trojan','shadowsocks','hysteria2','trusttunnel','mieru'].includes(s.protocol)?field('password','Новый пароль (пусто — сохранить)','','autocomplete="new-password"','password'):''}${s.provisioned&&['wireguard','amneziawg','vkturn'].includes(s.protocol)?'<label class="full"><span><input type="checkbox" name="rotate_key" value="true"> Создать новый ключ подключения</span><small>Старый ключ перестанет работать. Новый появится в подписке.</small></label>':''}${s.protocol==='vkturn'&&s.provisioned?`<label class="full">VK-хеши / ссылки звонков<textarea name="vk_hash" required>${esc(u.vk_hash||'')}</textarea></label>`:''}${state.protocols.find(p=>p.id===s.protocol)?.mode==='custom'&&!s.provisioned?`<label class="full">Профиль<textarea name="profile">${esc(u.profile)}</textarea></label>`:''}<p id="form-error" class="form-error full"></p></div></form>`,`<button class="secondary" data-action="close">Отмена</button><button class="primary" type="submit" form="access-edit-form">Сохранить</button>`);return;}
 if(action==='person-new'||action==='person-edit'){openModal(p?'Изменить имя':'Новый пользователь','Подписка объединит подключения YPtun. Прокси Telegram выдаются отдельной ссылкой.',`<form id="person-form" data-id="${p?.id||''}">${field('name','Имя',p?.name||'','required maxlength="100"')}<p id="form-error" class="form-error"></p></form>`,`<button class="secondary" data-action="close">Отмена</button><button class="primary" type="submit" form="person-form">Сохранить</button>`);return;}
 if(action==='person-grant'){
  grantPersonId=id;
  const links=state.users.filter(u=>u.person_id===id);
  const existing=links.map(u=>{const s=state.services.find(s=>s.id===u.service_id);return `<label class="event"><span><input type="checkbox" name="keep" value="${esc(u.id)}" checked> ${esc(u.name)} <span class="subtext">${esc(s?.name||'Служба удалена')} · ${u.quota_blocked?'Лимит трафика':!u.enabled?'Отозван':u.expires_at&&u.expires_at*1000<Date.now()?'Истёк':'Активен'}</span></span></label>`;}).join('');
  const available=state.services.filter(s=>!links.some(u=>u.service_id===s.id)).map(s=>{
   const manual=(state.protocols.find(p=>p.id===s.protocol)?.mode==='custom'&&!s.provisioned)||s.protocol==='vkturn'||(s.protocol==='wdtt'&&s.call_provider!=='vkteams'&&!s.vk_hash);
   const full=turnFull(s);
   return `<div class="event"><label><input type="checkbox" name="add" value="${esc(s.id)}" ${manual||full?'disabled':''}> ${esc(s.name)}<span class="subtext">${esc(state.protocols.find(p=>p.id===s.protocol)?.name||s.protocol)}${s.protocol==='webproxy'?' · отдельная ссылка, без подписки':''}${full?' · лимит достигнут':manual?' · нужна ручная настройка':''}</span></label>${full?`<button type="button" data-action="turn-limit" data-id="${esc(s.id)}">Подробнее</button>`:manual?`<button type="button" data-action="person-select-service" data-id="${esc(s.id)}">Настроить</button>`:''}</div>`;
  }).join('');
  openModal('Подключения · '+p.name,'Отметьте нужные подключения. Снятие галочки убирает профиль из подписки.',state.services.length||links.length?`<form id="person-connections-form" data-id="${esc(id)}">${state.services.some(s=>s.protocol==='masterdns'&&s.provisioned)?`<p class="tip">${masterdnsSharedAccess}</p>`:''}<div class="service-picker">${existing}${available}</div><p class="form-error" id="connections-error"></p></form>`:empty('Нет служб','Сначала создайте службу.','create'),`<button class="secondary" data-action="close">Отмена</button>${state.services.length||links.length?'<button class="primary" type="submit" form="person-connections-form">Сохранить</button>':''}`);return;
 }
 if(action==='person-delete'){await api('people/'+id+'/delete',{});modal.close();await load();return;}
 if(action==='person-rotate'){if(!$('#confirm-person-rotate')){openModal('Сменить адрес подписки','Старый адрес перестанет работать. Пользователю потребуется новый адрес.',`<span id="confirm-person-rotate"></span>`,`<button class="secondary" data-action="close">Отмена</button><button class="danger" data-action="person-rotate" data-id="${id}">Сменить адрес</button>`);return;}await api('people/'+id+'/rotate',{});await load();await peopleAction('person-sub',id);return;}
 if(action==='person-sub'){const url=location.origin+'/subscription/'+p.token;openModal('Подписка · '+p.name,'Импортируйте один раз в YPtun. Изменения появятся при обновлении подписки. Прокси Telegram выдаются отдельно.',shareSection('subscription-share','Постоянная ссылка')+'<p>Панель рекомендует обновление раз в час; также можно обновить подписку вручную в приложении.</p>',`<button class="secondary" data-action="person-rotate" data-id="${id}">Сменить адрес</button>`);bindShare('subscription-share',url,'yptun-subscription.txt');return;}
 if(action==='person-open'){const links=state.users.filter(u=>u.person_id===id);const shared=state.services.some(s=>s.protocol==='masterdns'&&s.provisioned&&links.some(u=>u.service_id===s.id));openModal('Подключения · '+p.name,shared?masterdnsSharedAccess:'Можно выдать, изменить или отозвать любое подключение.',`<div class="panel">${links.length?links.map(u=>`<div class="event"><div><strong>${esc(u.name)}</strong><span class="subtext">${esc(state.services.find(s=>s.id===u.service_id)?.name)} · ${u.quota_blocked?'Лимит трафика':!u.enabled?'Отозван':u.expires_at&&u.expires_at*1000<Date.now()?'Истёк':'Активен'}</span><span class="subtext">${trafficAccessCell(u.traffic)}</span><div class="actions"><button data-action="profile" data-id="${u.id}">${state.services.find(s=>s.id===u.service_id)?.protocol==='webproxy'?'Telegram ↗':'Профиль'}</button><button data-action="edit-access" data-id="${u.id}">Изменить</button><button data-action="toggle" data-id="${u.id}">${u.enabled?'Отозвать':'Включить'}</button><button data-action="delete-user" data-id="${u.id}">Удалить</button></div></div></div>`).join(''):'<p>Подключений пока нет.</p>'}</div>`,`${links.some(u=>state.services.find(s=>s.id===u.service_id)?.protocol!=='webproxy')?`<button class="secondary" data-action="person-sub" data-id="${id}">Подписка YPtun</button>`:''}<button class="primary" data-action="person-grant" data-id="${id}">＋ Выдать подключение</button>`);}
}
function userForm(id,personId=null){
 grantPersonId=personId;
 if(!state.services.length){createForm();return;}
 const s=state.services.find(s=>s.id===id)||state.services.find(s=>!turnFull(s));
 if(!s){peopleAction('turn-limit',state.services[0].id);return;}
 if(turnFull(s)){peopleAction('turn-limit',s.id);return;}
 if(s.protocol==='wdtt'){turnUserForm(s.id);return;}
 const custom=state.protocols.find(p=>p.id===s.protocol)?.mode==='custom'&&!s.provisioned;
 openModal('Выдать подключение',s.protocol==='masterdns'&&s.provisioned?masterdnsSharedAccess:s.protocol==='webproxy'?'Secret создаётся автоматически. Ссылка tg://webproxy будет в профиле; в подписку прокси не входит.':'Ключи создаются автоматически. Подключение добавится в подписку владельца.',`<form id="user-form"><div class="grid">${personPicker(personId)}${field('new_person_name','Имя нового пользователя','','maxlength="100"')}${field('name','Метка подключения','','required maxlength="100"')}<label>Служба<select name="service_id">${serviceOptions(state.services,s.id)}</select></label>${countryField(s.country||'')}${capacityInfo(state.services)}<details class="minimal-advanced full"><summary>Дополнительно</summary><div class="grid">${['vless','vmess','warp'].includes(s.protocol)?field('uuid','UUID (пусто — автоматически)','','autocomplete="off"'):''}${s.protocol==='webproxy'?field('webproxy_secret','Secret (пусто — автоматически)','','autocomplete="off" minlength="32" maxlength="32" pattern="[a-fA-F0-9]{32}"'):''}${['trojan','shadowsocks','hysteria2','trusttunnel','mieru'].includes(s.protocol)?field('password','Пароль (пусто — автоматически)','','autocomplete="new-password"','password'):''}</div></details>${custom?'<label class="full">Клиентский профиль импортированного движка<textarea name="profile" required rows="5"></textarea></label>':''}${s.protocol==='vkturn'?'<label class="full">VK-хеши / ссылки звонков<textarea name="vk_hash" required></textarea></label>':''}<p class="form-error full" id="form-error"></p></div></form>`,`<button class="secondary" data-action="close">Отмена</button><button class="primary" type="submit" form="user-form">Выдать доступ</button>`);
 setupNewAccess($('#user-form'),s);
}
function simplifyUser(){const form=$('#user-form');if(form)userForm(form.querySelector('[name="service_id"]').value,form.querySelector('[name="person_id"]').value||null);}
async function turnUserForm(id,u=null){
 const tunnels=state.services.filter(s=>s.protocol==='wdtt'),services=u?tunnels:state.services,selected=tunnels.find(s=>s.id===id);
 if(!tunnels.length){createForm('wdtt');return;}
 if(!u&&turnFull(selected)){await peopleAction('turn-limit',id);return;}
 const teams=selected.call_provider==='vkteams';
 openModal(u?'Изменить TURN-подключение':'Выдать TURN-подписку','Доступ войдёт в общую подписку пользователя.',`<form id="turn-user-form" data-id="${u?.id||''}"><div class="grid">${u?'':personPicker()+field('new_person_name','Имя нового пользователя','','maxlength="100"')}${field('name','Метка подключения',u?.name||'','required maxlength="64"')}<label>Туннель<select name="service_id" ${u?'disabled':''}>${serviceOptions(services,id,!!u)}</select></label>${u?'':countryField(selected.country||'')+capacityInfo(services)}${teams?'<div class="tip full">Клиент автоматически создаст звонок через VK Teams.</div>':selected.vk_hash?'<div class="tip full">VK-ссылки берутся из настроек службы.</div>':`<label class="full">VK-хеши / ссылки на звонки (до 4)<textarea name="vk_hash" required>${esc(u?.vk_hash||'')}</textarea></label><div class="full" id="turn-hash-picker"></div>`}<details class="full minimal-advanced"><summary>Срок и устройства</summary><div class="grid">${field('days',u?'Продлить с текущего момента, дней':'Срок, дней',u?'':30,'min="1" max="365"','number')}${field('max_devices','Устройств',u?.max_devices||1,'min="1" max="10" required','number')}</div></details><p class="form-error full" id="form-error"></p></div></form>`,`<button class="secondary" data-action="close">Отмена</button><button class="primary" type="submit" form="turn-user-form">${u?'Сохранить':'Выдать доступ'}</button>`);
 if(!u)setupNewAccess($('#turn-user-form'),selected);
 if(teams||selected.vk_hash)return;
 try{const r=await api('turn-hashes');if(!$('#turn-hash-picker'))return;$('#turn-hash-picker').innerHTML=`<label>Из библиотеки<select id="pick-vk-hash"><option value="">Выберите хеш</option>${r.hashes.map(v=>`<option>${esc(v)}</option>`).join('')}</select></label>`;$('#pick-vk-hash').onchange=e=>{if(e.target.value)$('[name="vk_hash"]').value=e.target.value;};if(!u&&r.hashes.length===1){$('#pick-vk-hash').value=r.hashes[0];$('[name="vk_hash"]').value=r.hashes[0];}}catch(e){toast(e.message,true);}
}
document.addEventListener('change',e=>{if(e.target.name==='person_id')grantPersonId=e.target.value||null;});
document.addEventListener('submit',async e=>{
 const form=e.target;if(form.id!=='person-connections-form'||busy)return;
 e.preventDefault();
 const data=new FormData(form),add=data.getAll('add');
 const remove=[...form.querySelectorAll('input[name="keep"]:not(:checked)')].map(input=>input.value);
 const shared=state.services.some(s=>s.protocol==='masterdns'&&s.provisioned&&state.users.some(u=>u.service_id===s.id&&remove.includes(u.id)));
 if(remove.length&&!window.confirm(`Удалить выбранные подключения (${remove.length})? ${shared?masterdnsSharedAccess:'Для импортированных конфигураций ключ необходимо удалить вручную.'}`))return;
 const button=document.querySelector('[form="person-connections-form"]');busy=true;button.disabled=true;
 let completed=0;
 try{
  for(const id of add){await api('people/'+form.dataset.id+'/grant',{service_id:id});completed++;}
  for(const id of remove){await api('users/'+id+'/delete',{});completed++;}
  modal.close();await load();toast('Подключения обновлены');
 }catch(err){
  await load();
  $('#connections-error').textContent=`Не удалось применить изменения: ${err.message}. Выполнено операций: ${completed}. Откройте список заново перед повтором.`;
  button.disabled=true;
 }finally{busy=false;if(!$('#connections-error')?.textContent)button.disabled=false;}
});

setInterval(()=>{if(page==='users'&&!modal.open&&!busy&&!$('#shell').hidden)load();},10000);
