'use strict';

const $=s=>document.querySelector(s), view=$('#view'),dlg=$('#dialog');
const paths={
 shield:'M12 2 21 5v6q0 7-9 11-9-4-9-11V5Z M8 12l3 3 5-6',cube:'M12 2 3 7v10l9 5 9-5V7Z M3 7l9 5 9-5M12 12v10m-4.5-17.5 9 5',network:'M9 2h6v5H9zM2 17h6v5H2zm14 0h6v5h-6zM12 7v5M5 17v-5h14v5',folder:'M2 6q0-2 2-2h6l3 3h7q2 0 2 2v9q0 2-2 2H4q-2 0-2-2Z M3 10h18',lock:'M6 10h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2v-7q0-2 2-2Z M7 10V7a5 5 0 0 1 10 0v3M12 14v3',
 user:'M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21q0-7 8-7t8 7Z',up:'M5 11l7-7 7 7M5 19l7-7 7 7',gear:'M6 3H3v18h18V3H6ZM8 8h8v8H8zM9 1v2m6-2v2M9 21v2m6-2v2M1 9h2m-2 6h2m18-6h2m-2 6h2',
 grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 log:'M3 4h18v16H3ZM7 9h1m4 0h5M7 15h1m4 0h5',server:'M3 3h18v7H3zM3 14h18v7H3zM7 6.5h1M7 17.5h1',eye:'M2 12Q12 -4 22 12Q12 28 2 12Z M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0',
 clock:'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0 M12 6v6l4 2',
 ok:'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0 M8 12l3 3 5-6',
 no:'M22 12A10 10 0 1 1 2 12a10 10 0 1 1 20 0 M5 5l14 14',
 warn:'M11 4Q12 2 13 4l9 15q1 2-1 2H3q-2 0-1-2Z M12 9v5m0 3v.2',
 arr:'m9 5 7 7-7 7',down:'m6 9 6 6 6-6',x:'M5 5l14 14M5 19 19 5',arrow:'M3 12h18m-6-6 6 6-6 6',monitor:'M2 4h20v13H2ZM8 21h8m-4-4v4',layers:'m2 7 10-5 10 5-10 5Zm0 5 10 5 10-5M2 17l10 5 10-5',term:'m5 7 5 5-5 5m8 0h6'};
const ic=(k,n=18)=>'<svg width="'+n+'" height="'+n+'" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="'+paths[k]+'"/></svg>';
const emblem='<img class="shieldArt" style="object-fit:contain;filter:invert(1);mix-blend-mode:screen" alt="Логотип ContainerGuard" src="/mask.png">';
const ill=`<svg class="art" viewBox="0 0 220 156" fill="none" aria-hidden="true">
<path d="M7 106 91 62 206 110 127 154Z" fill="#deebff"/><path d="m6 84 78-36 125 47-80 46Z" stroke="#abcbfa" stroke-dasharray="4 5"/>
<g stroke="#c7dcff" stroke-width="1.5"><path d="M29 79V39l27-13M188 83V37l-22-9"/><circle cx="29" cy="37" r="3" fill="#95bbf7"/><circle cx="188" cy="37" r="3" fill="#95bbf7"/></g>
<path d="m40 70 87-42 55 25-87 45Z" fill="#79b8ff"/><path d="M40 70v38l55 29V98Z" fill="#1952ab"/><path d="M95 98v39l87-47V53Z" fill="#397cea"/>
<g stroke="#104eaf" stroke-width="3"><path d="M106 99v27m12-33v27m12-33v26m12-33v26m12-33v26m12-33v26"/></g>
<path d="M40 52 127 9l55 25-87 45Z" fill="#a2cfff"/><path d="M40 52v19l55 28V79Z" fill="#1b63cd"/><path d="M95 79v20l87-46V34Z" fill="#408afc"/>
<path d="M57 52 127 18l36 16-69 36Z" fill="#69adff"/><path d="M58 67v11m16-3v11M58 88v22m16-14v22" stroke="#9cccff" stroke-width="3"/>
<path d="M164 66 193 76v25q0 24-29 39-29-15-29-39V76Z" fill="#135dcc" stroke="#f4f9ff" stroke-width="4"/><path d="m152 101 9 9 16-20" stroke="white" stroke-width="5" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
paths.graph='M3 3v18h18M7 16v-5m5 5V6m5 10V9';
paths.copy='M9 8h11v13H9zM15 5V3H4v13h2';
paths.eyeOff='M2 2l20 20M6 6Q14 2 22 12a20 20 0 0 1-3 3M3 9l-1 3q7 9 15 5';
paths.play='M6 4v16l14-8Z';paths.stop='M5 5h14v14H5Z';paths.refresh='M21 5v6h-6 M21 11a9 9 0 1 0-2 7';paths.db='M3 6C3 1 21 1 21 6S3 11 3 6V18C3 23 21 23 21 18V6M3 12c0 5 18 5 18 0';
const accents=['#7352c9','#186acc','#09877d','#c26914','#b34670','#148663','#495abc','#117b99'];
const rnames=['Привилегии','Сеть хоста','Процессы хоста','Каталоги хоста','Пользователь','Повышение прав','Права ядра','Профиль seccomp'];
const fullNames=['Привилегированный режим','Сеть хоста','Процессы хоста','Каталоги хоста','Пользователь контейнера','Повышение привилегий','Права Linux','Фильтр seccomp'];
const summary=[
 'Блокирует режим privileged, который даёт контейнеру расширенные права на хосте.',
 'Запрещает контейнеру напрямую использовать сеть хоста.',
 'Запрещает контейнеру видеть процессы хоста через общее пространство PID.',
 'Запрещает подключать папки и файлы хоста напрямую через bind.',
 'Блокирует запуск от root, без UID или с пользователем вне разрешённого списка.',
 'Требует запретить процессам получать новые права при запуске программ.',
 'Запрещает сохранять или добавлять дополнительные права Linux (capabilities).',
 'Запрещает отключать seccomp, который ограничивает системные вызовы приложения.'
];
const fixes=[
 'Отключить privileged в настройках контейнера.',
 'Выбрать отдельную сеть Docker вместо режима host.',
 'Убрать режим host для PID. Оставить собственное пространство процессов.',
 'Для временных файлов выбрать tmpfs, для постоянных данных - именованный том.',
 'Указать разрешённый числовой UID, отличный от нуля.',
 'Включить параметр no-new-privileges в настройках безопасности.',
 'В cap_drop указать ALL. Оставить список cap_add пустым.',
 'Убрать seccomp=unconfined и оставить штатный профиль Docker.'
];
const ruleIcons = [
  ['lock', '#a481ff', '#6142ca'],
  ['network', '#4baeff', '#2860e6'],
  ['layers', '#23c5bc', '#067882'],
  ['folder', '#ffbe55', '#e17911'],
  ['user', '#f7869e', '#b94469'],
  ['up', '#42c888', '#07815f'],
  ['gear', '#7b96ff', '#4057b6'],
  ['shield', '#29bedd', '#117199'],
];
const btn=(a,t,s='link')=>`<button class="${s}" data-go="${a}">${t}</button>`;
const header=(k,t,selected=false,num='')=>btn(k,ic(k==='rules'?'shield':k==='events'?'log':k==='status'?'server':'grid',18)+t+(num?'<span class="end">'+num+'</span>':''),selected?'active':'');
const step=(k,t,cls='')=>`<div class="step between"><span>${k}</span><b class="${cls}">${t}</b></div>`;

const esc = value => String(value ?? 'Нет данных').replace(/[&<>"']/g,
  ch => ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'})[ch]);
const roles = {admin:'Администратор', reviewer:'Наблюдатель', operator:'Оператор'};
const operations = {create:'Создание', start:'Запуск', restart:'Перезапуск', snapshot:'Снимок'};
const outcomes = {
  allow:['ok','Разрешено','allow'], deny:['no','Заблокировано','deny'],
  err:['warn','Тех. ошибка','err'], warn:['warn','Допуск с замечаниями','err'],
  observed:['eye','Наблюдение','total']
};
const serviceNames = {
  on:'Служба работает', off:'Служба остановлена', fault:'Служба не отвечает',
  stop:'Идёт остановка…', start:'Идёт запуск…', restart:'Идёт перезапуск…'
};
const namesOp = {start:'Запустить', stop:'Остановить', restart:'Перезапустить'};
const code = i => 'R0' + (i + 1);
const mode = m => m === 'enforce' ? 'Enforce' : m === 'audit' ? 'Audit' : 'Нет данных';
const listCodes = ns => ns.map(n => code(n-1)).join(', ');
const badge = d => {
  const [icon, label, style] = outcomes[d.out];
  return `<span class="badge ${style}">${ic(icon,14)}${label}</span>`;
};

let state, draft, poll, task, offline, dialogPage = null;
let periodMinutes = 60, showFrom, shownLogs = 5, maxRows = 100;
let timed, dated, brief, windowData;
let checkCopy;
const admin = () => state.role === 'admin';
const working = () => state.service === 'on';
const busy = () => task || ['start','stop','restart'].includes(state.service);
const policyReady = () => working() && state.version && state.enabled &&
  fullNames.every((_,i) => typeof state.enabled[code(i)] === 'boolean');
const mayChange = () => !busy() && admin() && policyReady();
const selected = i => draft ? draft.enabled[code(i)] : state.enabled?.[code(i)];
const enabledCount = () => policyReady() ? fullNames.filter((_,i) => state.enabled[code(i)]).length : '?';
const changed = () => draft ? Object.keys(draft.enabled).filter(key => draft.enabled[key] !== draft.base[key]) : [];
const disabledRules = () => changed().filter(key => !draft.enabled[key]);
const stale = () => draft && policyReady() && draft.version !== state.version;
const fmt = ms => Number.isFinite(ms) ? timed.format(ms) : 'Нет данных';
const dateTime = ms => Number.isFinite(ms) ? dated.format(ms) + ' ' + fmt(ms) : 'Нет данных';
const rangeLabel = (from,to) => fmt(from) + '–' + fmt(to);
const rows = () => windowData.decisions;
const hits = (list,n=0) => list.filter(d => n ? d.rs.includes(n) : d.out === 'deny');
const match = (d,k) => d.out === k || (k === 'allow' && d.out === 'warn');
const N = k => rows().filter(d => match(d,k)).length;
const total = () => rows().reduce((sum,d) => sum + d.rs.length,0);
const amount = n => !windowData.incomplete ? n : n ? '≥' + n : '—';

function setClock(zone) {
  timed = new Intl.DateTimeFormat('ru-RU',{timeZone:zone, timeStyle:'medium', hourCycle:'h23'});
  brief = new Intl.DateTimeFormat('ru-RU',{timeZone:zone, timeStyle:'short', hourCycle:'h23'});
  dated = new Intl.DateTimeFormat('ru-RU',{timeZone:zone, day:'2-digit', month:'2-digit', year:'numeric'});
}

// Один полуоткрытый интервал для всех разделов, включая текущую миллисекунду ВМ.
function selectWindow() {
  const to = state.now + 1;
  const from = periodMinutes ? to - periodMinutes*60000 : Math.min(showFrom, state.now);
  const known = state.since ?? (working() && state.sqlite ? state.started : null) ?? to;
  const gaps = [...state.gaps, {from:-Infinity,to:known}];
  const incomplete = (a,b) => gaps.some(g => g.from < b && (g.to ?? Infinity) > a);
  const list = state.events.filter(d => d.ts >= from && d.ts < to);
  const decisions = list.filter(d => d.op !== 'snapshot' && d.source === 'docker');
  const snapshots = list.filter(d => d.op === 'snapshot');
  const count = Math.min(30, Math.ceil((to-from)/60000));
  const size = (to-from)/count;
  const bins = Array.from({length:count}, (_,i) => {
    const a = from + Math.floor(size*i), b = i+1 === count ? to : from + Math.floor(size*(i+1));
    return {from:a, to:b, missing:incomplete(a,b), decisions:[]};
  });
  for (const d of decisions) {
    bins[Math.min(count-1, Math.ceil((d.ts-from+1)/size)-1)].decisions.push(d);
  }
  windowData = {from,to,decisions,snapshots,bins,incomplete:incomplete(from,to)};
}

function period() {
  const options = [[60,'За час'], [15,'За 15 минут'], [5,'За 5 минут'], [0,'С начала показа']];
  const items = options.map(([n,t]) => `<option value="${n}" ${periodMinutes === n ? 'selected' : ''}>${t}</option>`);
  return `<div class="period"><label class="ctl">${ic('clock',16)}
    <select class="timeRange" aria-label="Интервал">${items.join('')}</select></label>
    ${!periodMinutes ? btn('begin','Начать заново') : ''}</div>`;
}

function rangeNote() {
  const {from,to,incomplete} = windowData;
  return `<div class="graph-note">${ic('clock',15)}<span>${rangeLabel(from,to-1)} · ${esc(state.timezone)}
    ${incomplete ? ' · Данные неполные. Показаны известные события. Прочерк означает, что точное число неизвестно.' : ''}
    ${state.role === 'operator' ? ' · Только свои проверки' : ''}</span></div>`;
}

function chartSide(active) {
  return `<aside class="side"><div class="brand">ContainerGuard</div>${emblem}
    ${header('home','Обзор',active==='home')}
    ${btn('charts',ic('graph')+'Графики',active==='charts'?'active':'')}
    ${header('rules','Правила',active==='rules',enabledCount()+'/8')}
    ${btn('rule-check',ic('term')+'Проверка правил',active==='rule-check'?'active':'')}
    ${header('events','Журнал')}${header('status','Состояние',active==='status')}
    ${maySettings() ? btn('settings',ic('gear')+'Настройки',active==='settings'?'active':'') : ''}
    <div class="bottom"><div class="vm"><div class="flex">${ic('monitor',18)}<b>Локальная ВМ</b></div>
    <div style="margin-top:11px">${esc(state.timezone)}</div></div></div></aside>`;
}

const dot = () => state.docker === true ? '<i class="dot"></i> Docker подключён'
  : state.docker === false ? 'Docker недоступен' : 'Docker · нет данных';

function table(list,history=false) {
  if (!list.length) return '<p class="empty">' + (history || windowData.incomplete ? 'Нет данных' : 'За выбранное время таких событий нет.') + '</p>';
  const entries = list.slice(0,maxRows).map(d => btn('event-'+esc(d.id), `
    <span class="time mono" title="${dateTime(d.ts)}">${history ? '<small class="muted">'+dated.format(d.ts)+'</small><br>' : ''}${fmt(d.ts)}</span>
    <strong>${esc(d.name)}<small class="muted">${operations[d.op] || 'Проверка'} · ${mode(d.mode)}</small></strong>
    ${badge(d)}<span class="tags">${d.rs.map(n=>'<span class="tag">'+code(n-1)+'</span>').join('') || '—'}</span>
    <span class="policyEdition" title="${esc(d.version)}"><span class="mobileOnly">Политика </span>${esc(d.version)}</span>
    <span class="reason">${esc(d.result)}</span><span class="sub arrow">${ic('arr',15)}</span>`, 'item'));
  return `<div class="columns"><span>Время</span><span>Объект / запрос</span><span>Решение</span>
    <span>Правила</span><span class="policyEdition">Политика</span><span class="reason">Результат</span><span></span></div>
    ${entries.join('')}${list.length > maxRows ? btn('more','Показать ещё ('+(list.length-maxRows)+')','control more') : ''}`;
}

function protection() {
  if (!working()) return serviceNames[state.service] || 'Состояние неизвестно';
  if (!policyReady()) return 'Политика недоступна';
  if (state.mode === 'audit') return 'Режим наблюдения';
  if (state.authz !== true || state.docker !== true || state.sqlite !== true) return 'Проверьте состояние службы';
  return enabledCount() === 8 ? 'Защита активна' : enabledCount() ? 'Часть правил выключена' : 'Все правила выключены';
}

function recommendation() {
  const d = rows().find(x => x.rs.length && x.out === 'deny') || rows().find(x => x.rs.length);
  if (d) {
    const i = d.rs[0]-1;
    return `<div class="eyebrow">Рекомендация по правилу ${code(i)}</div>
      <h2>${i===3 ? 'Изолируйте временные файлы' : fullNames[i]}</h2><p>${esc(d.name)} · ${fixes[i]}</p>
      ${btn('event-'+esc(d.id), (d.out==='deny' ? 'Разобрать блокировку ' : 'Открыть проверку ') + ic('arrow',16))}`;
  }
  const error = rows().find(x => x.out === 'err');
  if (error) return `<div class="eyebrow">Диагностика</div><h2>Техническая ошибка</h2>
    <p>${error.error==='incomplete'?'Недостаточно данных для проверки запроса.':'Причина не установлена.'}</p>${btn('event-'+esc(error.id),'К событию '+ic('arrow',16))}`;
  if (!working() || state.docker !== true || state.authz !== true || state.monitor !== true || state.sqlite !== true) {
    return `<div class="eyebrow">Диагностика</div><h2>Проверьте подключение</h2>
      <p>Откройте состояние службы, чтобы проверить доступность Docker, плагина и журнала.</p>
      ${btn('status','К диагностике '+ic('arrow',16))}`;
  }
  return `<div class="eyebrow">Политика защиты</div>
    <h2>${rows().length ? 'В доступных записях нет нарушений' : 'За период нет записей о проверках'}</h2>
    <p>Включено правил · ${enabledCount()} из 8. Новые проверки появятся здесь автоматически.</p>
    ${btn('rules','Посмотреть правила '+ic('arrow',16))}`;
}

function home() {
  const counters = [['Проверки', rows().length,'shield','all'],['Разрешено',N('allow'),'ok','allow'],
                    ['Блокировки',N('deny'),'no','deny'],['Тех. ошибки',N('err'),'warn','err']];
  return `<div class="layout">${chartSide('home')}<main class="home">
    <div class="intro between"><div><h1>${protection()}</h1>
    <div class="flex wrap sub">${dot()}<span>·</span><span>Режим ${mode(state.mode)}</span></div></div>${period()}</div>
    <section class="box reco"><div>${recommendation()}</div>${ill}</section>
    <div class="summary">${counters.map(([label,n,i,c]) => btn('filter-'+c,
      `<div><label>${label}</label><b>${amount(n)}</b></div><div class="disc ${c==='all'?'total':c}">${ic(i,23)}</div>`, 'box stat')).join('')}</div>
    <section class="box"><div class="boxhead between"><h2>Последние события</h2>${btn('events','Весь журнал '+ic('arrow',16))}</div>
    ${table(rows().slice(0,3))}</section>${rangeNote()}</main></div>`;
}

// В общем графике считаются отказы. У каждого правила есть свой ряд,
// в том числе для запросов, разрешённых с замечаниями в Audit.
const bins = n => windowData.bins.map(b => ({...b,items:hits(b.decisions,n)}));
const binTime = b => rangeLabel(b.from,b.to);
const tipBase = () => windowData.incomplete ?
  '<span class="gapLegend"><i></i> Нет полных данных</span><span class="hintbar">Откройте столбец для просмотра событий.</span>'
  : '<span>Выберите столбец, чтобы открыть события за интервал.</span>';

function overviewPlot(n=0) {
  const list = bins(n), max = Math.max(2,...list.map(b=>b.items.length));
  const unit = Math.ceil(max/4), scale = unit*(Math.ceil(max/unit)+1);
  let marks = '';
  for (let i=0; i<scale; i+=unit) marks += `<div class="gline ${i?'':'base'}" style="bottom:${100*i/scale}%"><span>${i}</span></div>`;
  const columns = list.map((b,i) => {
    const y = b.items.length, h = 100*y/scale;
    const label = (n ? 'срабатываний ' : 'блокировок ') + y;
    const hint = b.missing ? (y ? 'неполные данные, ' + label : 'нет данных') : label;
    return `<button class="bar${b.missing?' missing':''}" data-slot="${i}" data-code="${n}" aria-label="${binTime(b)}, ${hint}">
      ${y || !b.missing ? `<i class="${y?'':'z'}" style="height:${h}%"></i>` : ''}
      ${y ? `<span class="barval" style="bottom:${h}%">${b.missing?'≥':''}${y}</span>` : ''}</button>`;
  }).join('');
  const {from,to} = windowData, ticks = Math.min(6,list.length);
  const label = to-from >= 60000 ? t => brief.format(t) : fmt;
  const axis = Array.from({length:ticks+1},(_,i) =>
    `<span style="left:${100*i/ticks}%">${label(from+(to-from)*i/ticks)}</span>`).join('');
  return `<div class="pgraph"><div class="bars">${marks}${columns}</div><div class="axisrow">${axis}</div></div>
    <div class="chart-caption" aria-live="polite">${tipBase()}</div>`;
}

function spark(n,peak){
 const list=bins(n),ys=list.map(b=>b.items.length);
 const color=accents[n-1],num=ys.reduce((a,b)=>a+b,0),w=300/list.length;
 const Y=i=>(54-50*ys[i]/peak).toFixed(2);
 let parts='';
 for(let i=0;i<list.length;){
  const first=i;
  if(list[i].missing && !ys[i]){
   while(i<list.length&&list[i].missing && !ys[i])i++;
   parts+='<rect class="gapZone" x="'+first*w+'" width="'+(i-first)*w+'" y="0" height="56" fill="#d2d9e3"/>';
   continue
  }
  let path='M'+first*w+' '+Y(i);
  while(i<list.length&&(!list[i].missing||ys[i])){path+=' L'+((i+.5)*w).toFixed(2)+' '+Y(i);i++}
  path+=' L'+i*w+' '+Y(i-1);
  parts+=`<path d="${path} L${i*w} 56 L${first*w} 56Z" fill="url(#t${n})"/><path d="${path}" fill="none" stroke="${num?color:'#95a1b4'}" stroke-linejoin="round" stroke-width="2.1" vector-effect="non-scaling-stroke" />`;
 }


 return `<button type="button" class="box spark" data-graph="${n}" style="--accent:${color}" aria-label="R0${n} · ${rnames[n-1]}, срабатываний ${amount(num)}. ${windowData.incomplete?'Данные неполные. ':''}Открыть график и журнал">
  <span class="between"><span class="flex"><span class="rcode">R0${n}</span><h3>${rnames[n-1]}</h3></span><b class="num">${amount(num)}</b></span>
  <span class="trace">
   <svg viewBox="0 0 300 56" preserveAspectRatio="none" aria-hidden="true">
   <defs><linearGradient id="t${n}" x1="0%" y1="0%" x2="0%" y2="100%"><stop stop-color="${color}" stop-opacity=".28"/><stop offset="100%" stop-color="${color}" stop-opacity=".035"/></linearGradient></defs>
   ${parts}
   </svg>
   <span class="cross"><b></b></span>
  </span>
  <span class="between muted"><span>${brief.format(windowData.from)}</span>${num?'':(windowData.incomplete?'<span>Нет данных</span>':'<span>Нет срабатываний</span>')}<span>${brief.format(windowData.to-1)}</span></span></button>`
}

function charts() {
  const peak = Math.max(1,...fullNames.flatMap((_,i)=>bins(i+1).map(b=>b.items.length)));
  return `<div class="layout">${chartSide('charts')}<main class="charts">
    <div class="between charthead"><div><h1>Графики блокировок</h1>
    <div class="mini muted wrap">${dot()}<span>·</span><span>${mode(state.mode)}</span><span>·</span><span>Проверки Docker</span></div></div>${period()}</div>
    <section class="box totplot"><div class="plotitle"><div class="totals">
    <div class="kpi"><strong>${amount(N('deny'))}</strong><span class="sub"><i class="marker"></i>Блокировки</span></div>
    <div class="kpi"><strong>${amount(total())}</strong><span class="sub">Срабатывания</span></div>
    <div class="kpi"><strong>${amount(rows().length)}</strong><span class="sub">Проверки</span></div>
    </div>${btn('blocked','Журнал блокировок '+ic('arrow',16))}</div>${overviewPlot()}</section>
    <div class="between sectiontitle"><h2>Срабатывания по правилам</h2>${rangeNote()}</div>
    <div class="sparklines">${fullNames.map((_,i)=>spark(i+1,peak)).join('')}</div>
    <div class="graph-note">${ic('layers',16)}<span>Если в одном запросе нарушены R04 и R05, это два срабатывания и одна блокировка в Enforce. В Audit замечания не блокируют запрос.</span></div>
    </main></div>`;
}

function highlight(bar,active) {
  const cap = bar.closest('.pgraph').nextElementSibling;
  const n = Number(bar.dataset.code), i = Number(bar.dataset.slot), series = bins(n), b = series[i];
  if (!b) return;
  const detail = b.missing && !b.items.length ? 'Нет данных' :
    (n?'Срабатываний ':'Блокировок ')+b.items.length+(b.missing?' · данные неполные':'');
  cap.innerHTML = active ? '<b>'+binTime(b)+'</b> · '+detail : tipBase();
  if (!n) document.querySelectorAll('.spark').forEach((el,j)=>{
    const mark = el.querySelector('.cross'), count = hits(b.decisions,j+1).length;
    mark.style.display = active && !b.missing ? 'block' : 'none';
    mark.style.left = 100*(i+.5)/series.length+'%';
    mark.querySelector('b').textContent = count || '';
  });
}

function ruleBody(n,plot) {
  const i=n-1, list=hits(rows(),n);
  const active = !policyReady() ? 'Нет данных' : state.enabled[code(i)] ? 'Включено' : 'Выключено';
  return `<div class="between" style="margin-bottom:16px">
    <span class="badge ${active==='Включено'?'allow':'err'}">${active}</span>
    <span class="muted">Политика · ${esc(state.version)}</span></div>
    <div class="explain"><h3>Что проверяет</h3><p>${summary[i]}</p></div>
    <div class="explain fixbox"><h3>Как исправить</h3><p>${fixes[i]}</p></div>
    <div class="between"><h3>Срабатываний за период · ${amount(list.length)}</h3>${period()}</div>
    ${rangeNote()}${plot ? `<div class="dplot" style="--plotcolor:${accents[i]}">${overviewPlot(n)}</div>` : ''}
    <div class="clip-log">${table(list)}</div>`;
}

function applyBar() {
  if (!draft) return '';
  const message = stale() ? 'Версия изменилась. Отмените черновик и выберите правила заново.'
    : !policyReady() ? 'Применить изменения можно, когда служба отвечает.'
    : 'Изменения вступят в силу без перезапуска.';
  return `<div class="prep"><p><b>Изменения не применены · ${changed().join(', ')}</b><br>${message}</p>
    <div class="flex wrap"><button class="control" data-go="undo" ${busy()?'disabled':''}>Отменить</button>
    <button class="control primary" data-go="apply" ${mayChange() && !stale()?'':'disabled'}>Применить изменения</button></div></div>`;
}

function rulesPage() {
  const list = summary.map((s,i) => {
    const [icon,a,b] = ruleIcons[i], value = selected(i), label = code(i)+' · '+fullNames[i];
    return `<div class="ruleEntry ${changed().includes(code(i))?'pending':''}" data-line="${i}" data-enabled="${value===true}">
      <button class="ruleBody" data-go="rule${i+1}" aria-label="${label}. Открыть подробности и события">
      <span class="keycell"><span class="tileIcon" style="--i:${a};--j:${b}">${ic(icon,26)}</span>
      <span><span class="rcode">${code(i)}</span><strong>${fullNames[i]}</strong></span></span>
      <span class="checkdesc">${s}</span><span class="remedy">${fixes[i]}</span></button>
      <label class="tick"><input type="checkbox" data-enable="${i}" aria-label="${label}" ${value?'checked':''}
      ${mayChange() && !stale()?'':'disabled'}><span>${value==null?'—':value?'Вкл.':'Выкл.'}</span></label>
      </div>`;
  }).join('');
  const note = !admin() ? 'Изменять правила может только администратор.' :
    'Чекбоксы меняют черновик. Служба использует действующую политику до применения изменений.';
  return `<div class="layout">${chartSide('rules')}<main class="rules-page">
    <div class="between charthead"><div><h1>Правила защиты</h1>
    <p class="muted">Проверка настроек перед созданием и запуском контейнера</p></div>
    <div class="ruleMeter">${ic('shield',18)}<span>${policyReady() ?
      'Политика '+esc(state.version)+' · включено <b>'+enabledCount()+' из 8</b>' : 'Активная политика недоступна'}</span></div></div>
    <div id="changeBox">${applyBar()}</div><section class="box rulestable">
    <div class="newHead"><div class="headBody"><span>Правило</span><span>Что проверяет</span><span>Как исправить</span></div><span>Состояние</span></div>
    ${list}</section><div class="graph-note">${ic('monitor',16)}<span>${note}</span></div></main></div>`;
}

function diag(icon,title,detail,flag,yes) {
  const ok = flag===true, bad = flag===false;
  return `<div class="machine"><span class="sym">${ic(icon,21)}</span>
    <div><b>${title}</b><small>${detail}</small></div>
    <span class="badge ${ok?'allow':bad?'deny':'err'}">${ic(ok?'ok':bad?'no':'warn',14)}
    ${ok?yes:bad?'Недоступен':'Нет данных'}</span></div>`;
}

function duration() {
  if (!Number.isFinite(state.started) || state.started>state.now) return 'Нет данных';
  const n = Math.floor((state.now-state.started)/1000);
  return n>=3600 ? Math.floor(n/3600)+' ч '+Math.floor(n/60)%60+' мин'
    : n>=60 ? Math.floor(n/60)+' мин '+n%60+' с' : n+' с';
}

function mayOperate(k) {
  if (!admin() || busy() || !Object.hasOwn(namesOp,k)) return false;
  return k==='start' ? ['off','fault'].includes(state.service) : working();
}

function actionButton(k) {
  const icon = {start:'play', stop:'stop', restart:'refresh'}[k];
  const cls = k==='stop' ? 'stop' : mayOperate(k) ? 'primary' : '';
  return `<button class="control ${cls}" data-go="op-${k}" ${mayOperate(k)?'':'disabled'}>${ic(icon,16)}${namesOp[k]}</button>`;
}

function logList() {
  if (!state.logs.length) return '<div class="empty">Нет данных</div>';
  return `<div class="svclog">${state.logs.slice(0,shownLogs).map(e =>
    `<div class="logrow ${e.level==='ERROR'?'highlight':''}"><time title="${dateTime(e.ts)}">${dateTime(e.ts).slice(0,5)} ${fmt(e.ts)}</time>
    <b class="lev-${esc(e.level)}">${esc(e.level)}</b><span>${esc(e.msg)}</span></div>`).join('')}</div>`;
}

function lastCheck() {
  const d = state.events.find(e => e.source==='docker' && e.op!=='snapshot');
  if (!d) return '<div class="impact">Последняя проверка · Нет данных</div>';
  return `<button class="lastCheck" data-go="event-${esc(d.id)}">
    <span class="mini checkLabel">${ic('clock',16)}Последняя проверка</span>
    <span class="mini checkName"><time>${dateTime(d.ts)}</time><b>${esc(d.name)}</b></span>
    ${badge(d)}<span class="toEvent">К событию ${ic('arrow',15)}</span></button>`;
}

function health() {
  const key = Object.hasOwn(namesOp,task) ? task : state.service;
  const desc = busy() ? 'Операция выполняется' : working() ? 'PID '+esc(state.pid)+' · время работы '+duration()
    : key==='off' ? 'Проверка новых запросов недоступна.' : 'Нет связи с плагином ContainerGuard.';
  const info = admin() ? 'Перезапуск не применяет черновик. Учебный Docker зависит от плагина.'
    : 'Управлять службой и правилами может только администратор.';
  return `<div class="layout">${chartSide('status')}<main class="health">
    <div class="between charthead"><div><h1>Состояние службы</h1>
    <p class="muted">ContainerGuard ${esc(state.release)} · локальная ВМ</p></div><span class="mini muted">${ic('monitor',15)}${esc(state.timezone)}</span></div>
    <section class="box stateCard"><div class="between stateTop">
    <div class="flex"><div class="disc ${busy()?'err':working()?'allow':'deny'}">${ic(busy()?'refresh':working()?'shield':'warn',26)}</div>
    <div><h2>${serviceNames[key] || 'Состояние неизвестно'}</h2><p class="desc">${desc}</p></div></div>
    <div class="flex wrap controls">${Object.keys(namesOp).map(actionButton).join('')}</div></div>${lastCheck()}</section>
    <div class="healthBody"><section class="box"><div class="boxhead between"><h2>Диагностика</h2>
    <span class="notice">Проверено в ${fmt(state.now)}</span></div>
    ${diag('cube','Учебный Docker','Связь с движком',state.docker,'Подключён')}
    ${diag('shield','Плагин авторизации','Обработка запросов Docker',state.authz,'Готов')}
    ${diag('db','Журнал SQLite','Чтение и запись',state.sqlite,'Доступен')}
    ${diag('graph','Поток событий','Наблюдение за запусками',state.monitor,'На связи')}</section>
    <section class="box"><div class="between boxhead"><h2>Политика защиты</h2>${btn('rules','К правилам '+ic('arrow',15))}</div>
    <div class="policy">${step('Режим Docker',mode(state.mode))}${step('Активная версия',esc(state.version))}
    ${step('Включено правил',policyReady()?enabledCount()+' из 8':'Нет данных')}
    ${step('Ожидают применения',changed().join(', ') || 'Нет')}
    <div class="note-text">${info}</div></div></section></div>
    <section class="box"><div class="between boxhead"><h2>Последние записи службы</h2>
    ${state.logs.length>5 ? btn('logsize',shownLogs===5?'Показать все ('+state.logs.length+')':'Последние 5') : ''}</div>
    ${logList()}</section></main></div>`;
}

function journal(filter,history) {
  const decisions = history ? state.events.filter(d=>d.source==='docker' && d.op!=='snapshot') : rows();
  const snapshots = history ? state.events.filter(d=>d.op==='snapshot') : windowData.snapshots;
  const keys = {all:'Все проверки',deny:'Блокировки',allow:'Разрешено',err:'Тех. ошибки'};
  if (snapshots.length || filter==='snapshot') keys.snapshot='Снимки';
  const filtered = k => k==='snapshot' ? snapshots : k==='all' ? decisions : decisions.filter(d=>match(d,k));
  const options = Object.entries(keys).map(([k,label]) =>
    btn('filter-'+k,label+' <b>'+filtered(k).length+'</b>',k===filter?'chosen':'')).join('');
  const note = history ?
    `<div class="graph-note">${ic('clock',15)}<span>Вся доступная история · ${esc(state.timezone)} · до 10 000 последних записей</span></div>`
    : rangeNote();
  return `<div class="between journalTools"><div class="filters">${options}</div>${history?'':period()}</div>
    <div class="between">${note}${btn('history',history?'К периоду':'Вся история')}</div>
    <div class="logbody">${table(filtered(filter),history)}</div>`;
}

paths.spark = 'M10 3c1 6 2 7 8 8-6 1-7 2-8 8-1-6-2-7-8-8 6-1 7-2 8-8ZM19 2v5m-2.5-2.5h5M19 15v6m-3-3h6';
async function askAssistant(p, proposal=false, sendNow=false) {
  if (p.busy || (proposal && !p.answer?.confirmation_id)) return;
  if (!proposal && !p.retention && p.answer?.saved_yandex?.retention && !p.answer.needs_retention) {
    p.answer = {...p.answer, source:'local', retention:null, needs_retention:true};
    p.failure = p.copied = '';
    return redrawDialog(false);
  }
  const body = {id:p.value,stage:proposal?'proposal':'local'};
  const opening = !p.answer && !p.failure;
  if (p.retention) body.retention = p.retention;
  if (proposal) {
    body.confirmation_id = p.answer.confirmation_id;
    delete p.answer.confirmation_id;
  } else if (!p.answer?.saved_yandex) p.answer = null;
  p.reading = !proposal;
  p.busy = true;
  p.failure = p.copied = '';
  redrawDialog(false);
  try {
    let data = await request('explain',body,proposal?29000:9500);
    if (p!==dialogPage) return;
    if (data.id!==p.value || !Array.isArray(data.issues)) throw new Error();
    // Только явная кнопка с ценой запускает обе стадии. История и опрос сюда не попадают.
    if (sendNow && data.provider==='live' && data.confirmation_id && !data.saved_yandex) {
      proposal = true;
      p.answer = data;
      p.reading = false;
      const ticket = data.confirmation_id;
      delete data.confirmation_id;
      redrawDialog(true);
      data = await request('explain',{...body,stage:'proposal',confirmation_id:ticket},29000);
      if (p!==dialogPage) return;
      if (data.id!==p.value || !Array.isArray(data.issues)) throw new Error();
    }
    p.answer = data;
    const current = state.events.find(e=>e.id===p.value);
    if (current && data.saved_yandex) current.ai='saved';
    else if (current && data.request_id && data.model && data.provider!=='simulation' &&
             data.source!=='simulation' && data.model!=='busy' && proposal && sendNow)
      current.ai='attempted';
    if (Object.hasOwn(data,'retention')) p.retention = data.retention;
  } catch (e) {
    if (p!==dialogPage) return;
    if (e.status===401) return signIn('Сеанс завершён. Войдите заново.');
    if (e.status===403 || e.status===404) p.answer = null;
    else if (p.answer?.saved_yandex) {
      p.retention = Object.hasOwn(p.answer,'retention') ? p.answer.retention : p.answer.saved_yandex.retention;
    }
    p.failure = e.status===404 ? 'Событие недоступно.' :
      e.status===403 ? 'Нет доступа или истекло подтверждение.' :
      proposal ? 'Не удалось подтвердить результат. Откройте событие заново, чтобы проверить историю. Автоматического повтора нет.' :
      'Не удалось получить разбор. Проверьте состояние службы ContainerGuard.';
  } finally {
    p.busy = p.reading = false;
    if (p===dialogPage) {
      redrawDialog(opening);
      if (document.activeElement===document.body) dlg.querySelector('.close').focus({preventScroll:true});
    }
  }
}

function assistantRecommendation(p, a) {
  const choose = a.needs_retention;
  const choice = p.retention==='persistent' ? 'Да, сохранить' : 'Нет, файлы временные';
  const actions = choose ? `<div class="ai-question">
    <span class="ai-caption">Уточнение · R04</span>
    <h3>Необходимо ли сохранять данные после удаления контейнера?</h3>
    ${btn('ai-temporary','Нет, файлы временные','control primary')}
    ${btn('ai-persistent','Да, сохранить','control')}
    <details class="ai-help"><summary>Пока не знаю</summary>
      <p>Должен ли следующий контейнер прочитать эти файлы? Если да, их нужно сохранить. Если это только промежуточные расчёты, подойдёт временное хранилище.</p></details></div>` :
    p.retention ? `<div class="between ai-choice"><span>${choice}</span>${p.busy?'':btn('ai-change','Изменить ответ')}</div>` : '';
  const heading = 'Локальная рекомендация';
  return `<section class="ai-fix"><div class="flex">${ic('ok',18)}<h3>${heading}</h3></div>
    ${a.issues.map(r=>`<p>${a.issues.length>1?'<b>'+esc(r.code)+'</b> · ':''}${esc(
      choose && r.code==='R04' ? 'Уберите прямое подключение каталога хоста. Выбор хранилища зависит от назначения данных.' : r.advice)}</p>`).join('')}
    ${actions}${!choose && a.verify ? '<p class="ai-verify">'+esc(a.verify)+'</p>' : ''}
  </section>`;
}
function modelCommand(p) {
  const a=p.answer, cmd=a.launch_preview;
  if (a.command_source==='yandex_review' && a.command_review)
    return `<div class="ai-review">
      <b>Команда YandexGPT · не прошла проверку</b>
      <p>Не запускайте эту команду. Параметры расходятся с правилами или исходным запросом. Копирование отключено.</p>
      <pre><code>${esc(a.command_review)}</code></pre></div>`;
  if (a.command_source==='local_fallback')
    return '<p class="ai-warning">В ответе нет команды, прошедшей проверку. Сверьте рекомендации с исходными параметрами ниже.</p>';
  if (a.command_source!=='yandex'||!cmd) return '';
  const masked=cmd.includes('***');
  return `<div class="ai-corrected">
    <div class="between"><b>Команда YandexGPT${masked?' · черновик':''}</b>
      ${masked?'':btn('ai-copy',ic(p.copied==='ok'?'ok':'copy',15)+(p.copied==='ok'?'Скопировано':'Копировать'),'ai-copy')}</div>
    <pre tabindex="0"><code>${esc(cmd)}</code></pre>
    <p role="status" class="ai-note">${p.copied==='manual'?'Команда выделена. Нажмите Ctrl+C. ':''}
      Параметры проверены по R01–R08 без запуска. Используйте контекст containerguard.
      ${masked?'Замените *** своими значениями перед запуском.':''}
      ${cmd.includes('--publish ')?'Порты ограничены адресом 127.0.0.1.':''}
      ${a.model_input?.includes('type=bind')?'Файлы из каталога хоста автоматически не переносятся.':''}</p>
  </div>`;
}
function originalCommand(d,a) {
  const original=a.model_input||a.original_preview;
  if (!original) return d.out==='deny' && d.op==='create' && state.role==='admin' ?
    '<p class="ai-note">Параметры этого запроса не сохранены. Восстановить команду по одному коду правила нельзя.</p>' : '';
  return `<section class="ai-terminal ai-original">
    <div class="between"><h3>Отклонённый запрос Docker · восстановленные параметры</h3></div>
    <pre tabindex="0"><code>${esc(original)}</code></pre>
    <p class="ai-note">${a.model_input?(a.saved_yandex?'Эта версия передана в YandexGPT. ':'При запросе модель получит эту версию. '):''}
      Показаны сохранённые параметры Docker. Строка из терминала не записывается.</p>
  </section>`;
}
const r07Disclosure = 'Для R07 при наличии данных передаются два признака — задан ли сброс ALL и добавлены ли права.';
const commandDisclosure = 'Если параметры сохранены, модель получит восстановленный docker run, разрешённый UID, известные образы, порты и точки подключения в контейнере. Значения переменных, пути на хосте и неизвестные имена скрыты как ***. Строка терминала и ID события не передаются.';
const reasons = {
  disconnected:'YandexGPT не подключён в этом сеансе. В настройках проверьте доступ и нажмите «Подключить».',
  owner:'Отправить запрос может только владелец панели.',
  direct:'Для отправки откройте панель на самой ВМ по адресу http://127.0.0.1:8765/.',
  unsupported:'Для ИИ нужен отказ при создании контейнера в учебном Docker в Enforce без пропусков проверки.',
  attempted:'Попытка уже зарегистрирована. Подтверждённого ответа пока нет. Повторная отправка заблокирована.',
  retention:'Чтобы запросить разбор R04, выберите срок хранения файлов.'
};
function proposalBody(p,a) {
  if (p.busy) return '<p role="status" class="ai-warning">Ожидаю ответ модели… Повторно нажимать не нужно.</p>';
  if (p.failure) return '<p class="ai-warning">'+esc(p.failure)+'</p>';
  const outcome = a.model || a.previous_failure?.reason;
  if (outcome && outcome!=='verified') {
    const message = {rejected:'Ответ модели отклонён. Подробная причина не сохранилась.',
      rejected_text:'Текст YandexGPT не прошёл проверку содержимого или формата.',
      rejected_fix:'Выбранная моделью правка не совпала с правилами этого отказа.',
      timeout:'Время ожидания модели истекло.',
      limited:'Достигнут лимит запросов.', busy:'Помощник занят.', forbidden:'Доступ к модели запрещён.',
      unauthenticated:'Yandex Cloud отклонил ключ. Проверьте подключение в настройках.',
      invalid_request:'Yandex Cloud не принял формат запроса.',
      incomplete_response:'Генерация не завершена.',invalid_response:'Не удалось прочитать формат ответа YandexGPT.'}[outcome] || 'Модель недоступна.';
    const id = a.previous_failure?.request_id ?? (p.answer?.provider==='simulation' ? null : a.request_id);
    return '<p class="ai-warning">'+(id?'Запись №'+esc(id)+'. ':'')+message+
      (a.previous_failure?' Повторная отправка отключена.':'')+
      ' Показана локальная рекомендация.'+'</p>';
  }
  if (!a.confirmation_id) return reasons[a.unavailable_reason] ?
    '<p class="ai-note">'+esc(reasons[a.unavailable_reason])+'</p>' : '';
  const live = a.provider==='live';
  return `<div class="ai-consent">
    <details><summary>Что получит модель</summary>
      <p>${esc(a.engine)} · ${esc(a.mode)} · ${a.issues.map(r=>esc(r.code)).join(', ')} · Пробелы проверки: ${a.gaps.map(esc).join(', ')||'нет'} · Хранение: ${esc(p.retention||'не указано')}</p>
      <p>${a.model_input?commandDisclosure:'Восстановленная команда не передаётся.'} ${a.issues.some(r=>r.code==='R07')?r07Disclosure:''}</p></details>
    ${btn('ai-propose',ic('spark',16)+(live?'Отправить в YandexGPT · 1 платный запрос':'Показать ответ имитатора'),'control')}
  </div>`;
}
function savedYandexBody(saved,d,a,p) {
  if (!saved) return '';
  const names = {tmpfs:'Временное хранилище tmpfs', named_volume:'Именованный том',
    disable_privileged:'Убрать --privileged', private_network:'Убрать --network host',
    private_pid:'Убрать --pid host', numeric_uid:'Задать --user с разрешённым UID',
    no_new_privileges:'Добавить --security-opt no-new-privileges=true',
    drop_all:'Задать --cap-drop ALL без --cap-add', default_seccomp:'Убрать --security-opt seccomp=unconfined'};
  if (a.launch_preview && a.issues.some(r=>r.code==='R07'))
    names.drop_all=a.issues.find(r=>r.code==='R07').advice;
  const choices = Object.entries(saved.selected ?? {})
    .map(([code,choice]) => `<li><b>${esc(code)}</b> · ${esc(names[choice] || choice)}</li>`);
  const time = dateTime(saved.timestamp);
  const timeLabel = choices.length ? 'Ответ получен' : 'Время записи';
  const text = saved.text;
  const withCommand = a.command_source==='yandex'||a.command_source==='yandex_review';
  const denied = d.op==='create' && d.out==='deny' && d.source==='docker';
  const claimsRun = text && /(?:^|[.!?])\s*контейнер\s+(?:(?:был|уже|успешно)\s+)?(?:запущен|создан|работает|запустился)(?![а-яё])/i.test(text.cause);
  const fact = text && denied ? `<p class="${claimsRun?'ai-warning':'ai-note'} ai-outcome">
    <b>По журналу ContainerGuard</b> · Создание заблокировано (${d.rs.map(n=>code(n-1)).join(', ')}).
    Контейнер не создан и не запускался по этому запросу.
    ${claimsRun?'Модель ошибочно сообщила о запуске. Ниже сохранён её исходный ответ.':''}</p>` : '';
  return fact+`<section class="ai-saved">
    <div class="between"><h3>${text?'Ответ YandexGPT Pro 5.1':'Сохранённый ответ YandexGPT'}</h3>
      <span class="muted">№${esc(saved.request_id)} · ${timeLabel} ${esc(time)} · ${esc(state.timezone)}</span></div>
    ${a.text_review?'<p class="ai-warning">Пояснение YandexGPT требует сверки. Команда проверена отдельно.</p>':''}
    ${text ? `<div class="ai-generated">
      <p><b>Почему сработала защита</b> ${esc(text.cause)}</p>
      <p><b>Как изменить запуск</b> ${esc(text.advice)}</p>
      <p><b>Как проверить</b> ${esc(text.check)}</p>
    </div>` : withCommand?'<p class="ai-note">Пояснение модели недоступно для безопасного показа. Ниже приведено пояснение ContainerGuard.</p>':
      choices.length?'<p>Сохранился только выбор модели. Текста объяснения в этой записи нет.</p>':''}
    ${text||withCommand?modelCommand(p):''}
    ${choices.length && !a.command_source ? `<p class="ai-note">Выбор модели · параметры из справочника ContainerGuard</p><ul aria-label="Подтверждённый выбор модели">${choices.join('')}</ul>` :
      choices.length?'':'<p>Текст и выбранный вариант не сохранились. В журнале есть источник, время записи и результат проверки.</p>'}
    <p class="ai-note">Повторная отправка отключена. Просмотр истории бесплатный.</p>
  </section>`;
}

function explanationBody(p,d) {
  const a = p.answer;
  if (!a) return `<div role="status" class="ai-note">${p.busy?'Читаю запись журнала…':esc(p.failure)}
    ${p.failure?btn('ai-retry','Повторить'):''}</div>`;
  const saved = savedYandexBody(a.saved_yandex,d,a,p);
  const showOriginal = a.saved_yandex?.text||a.command_source;
  const foldLocal = a.saved_yandex?.text && a.command_source!=='yandex_review' && !a.text_review;
  if (!a.issues.length) return saved+'<p>'+esc(a.note||'Подтверждённых нарушений нет.')+'</p>';
  const verified = a.model==='verified' && a.selected;
  const sourceLabel = saved && !a.saved_yandex.selected ? 'Источник истории' : 'Источник ответа';
  const source = saved ? 'YandexGPT' :
    verified && a.source==='yandex' ? 'YandexGPT Pro 5.1' :
    verified && a.source==='simulation' ? 'Имитатор модели' : a.original_preview ? 'Журнал ContainerGuard' : 'Локальный справочник';
  const title = d.out==='deny'?'Причина блокировки':'Нарушение в режиме Audit';
  return `<div class="ai-result" aria-live="polite">
    <div class="between ai-meta"><div class="flex">${badge(d)} <span>${esc(d.source)} · ${mode(d.mode)} · ${fmt(d.ts)}</span></div>
      <span class="ai-source">${sourceLabel} <b>${esc(source)}</b></span></div>
    ${proposalBody(p,a)}
    ${saved}
    ${showOriginal?originalCommand(d,a):''}
    ${foldLocal?'<details class="ai-reference"><summary>Локальный справочник и проверка правки</summary>':
      a.command_source?'<h3>Пояснение ContainerGuard</h3>':''}
    <div class="ai-columns">
      <section class="ai-facts"><h3>${title}</h3>
      ${a.issues.map(r=>`<div class="ai-rule"><div class="flex"><code>${esc(r.code)}</code><b>${esc(fullNames[Number(r.code.slice(1))-1])}</b></div>
        <p>${esc(r.reason)}</p>
        <h3 class="flex">${ic('warn',17)}Риск</h3><p>${esc(r.risk)}</p></div>`).join('')}
      ${a.gaps?.length?'<p>Не удалось проверить '+a.gaps.map(esc).join(', ')+'</p>':''}</section>
      ${assistantRecommendation(p,a)}
    </div>
    ${foldLocal?'</details>':''}
    ${verified && !saved?'<p class="ai-verified">'+ic('ok',16)+'Выбор проверен по локальным правилам. Текст рекомендации взят из справочника.</p>':''}
    ${showOriginal?'':originalCommand(d,a)}
  </div>`;
}
async function copyCorrected(p) {
  const command = p.answer?.launch_preview;
  if (p.answer?.command_source!=='yandex' || !command || command.includes('***')) return;
  try {
    await navigator.clipboard.writeText(command);
    p.copied = 'ok';
  } catch {
    if (p!==dialogPage) return;
    const field = dlg.querySelector('.ai-corrected pre');
    if (!field) return;
    field.focus();
    window.getSelection().selectAllChildren(field);
    try { p.copied = document.execCommand('copy') ? 'ok' : 'manual'; }
    catch { p.copied = 'manual'; }
  }
  if (p===dialogPage) redrawDialog(false);
}
function assistantAction(k) {
  if (dialogPage?.kind==='event' && ['ai-pick-temporary','ai-pick-persistent'].includes(k)) {
    dialogPage.retention=k.slice(8);
    return redrawDialog(false);
  }
  if ((k==='explain'||k==='ai-live') && dialogPage?.kind==='event') {
    const live=k==='ai-live', choice=dialogPage.retention;
    const d=state.events.find(e=>e.id===dialogPage.value);
    if (!d || (live && (!canSend(d) || (d.rs.includes(4) && !choice)))) return;
    openDialog('explanation',dialogPage.value,dialogPage);
    if (choice) dialogPage.retention=choice;
    return askAssistant(dialogPage,false,live);
  }
  const p = dialogPage;
  if (p?.kind!=='explanation' || p.busy) return;
  const d = state.events.find(e=>e.id===p.value);
  if (!d) return;
  if (k==='ai-copy') return copyCorrected(p);
  if (k==='ai-propose') return askAssistant(p,true);
  if (['ai-change','ai-persistent','ai-temporary','ai-retry'].includes(k)) {
    if (k!=='ai-retry') p.retention = k==='ai-change'?null:k.slice(3);
    return askAssistant(p);
  }
}

function canSend(d) {
  return d.ai==='eligible' && maySettings() && state.aiSettings.connected;
}
function assistantEntry(d) {
  const saved=d.ai==='saved';
  if (!canSend(d)) {
    const reason = saved ? 'Запрос уже выполнен. Повторного списания не будет.' :
      reasons[d.ai] || (state.role!=='admin'?reasons.owner:!maySettings()?reasons.direct:reasons.disconnected);
    return `<div class="between ai-entry">
      <div><b>${saved?'История YandexGPT':'Локальный справочник'}</b><p>${esc(reason)}</p></div>
      ${btn('explain',saved?'Открыть ответ':'Локальный разбор','control')}
      ${maySettings() && !saved && d.ai==='eligible' ? btn('settings','Настройки ИИ') : ''}
    </div>`;
  }
  const storage=d.rs.includes(4), choice=dialogPage.retention;
  const pick=(key,label)=>`<button class="control ${choice===key?'primary':''}" aria-pressed="${choice===key}" data-go="ai-pick-${key}">${label}</button>`;
  return `<section class="ai-entry">
    <div class="between"><b>YandexGPT Pro 5.1</b><span class="muted">Один запрос на событие</span></div>
    ${storage?`<div class="ai-storage"><p>Нужны ли файлы после удаления контейнера?</p>
      <div class="flex wrap">${pick('temporary','Нет, временные')}${pick('persistent','Да, сохранить')}</div></div>`:''}
    <details class="ai-help"><summary>Что получит модель</summary>
      <p>Docker · Enforce · ${d.rs.map(n=>code(n-1)).join(', ')} · без пропусков проверки${storage?' · выбранный срок хранения':''}. ${d.rs.includes(7)?r07Disclosure:''} ${commandDisclosure}</p></details>
    <div class="between flex wrap"><button class="control primary" data-go="ai-live" ${storage&&!choice?'disabled':''}>
      ${ic('spark',17)}Разобрать с ИИ · 1 платный запрос</button>${btn('explain','Локальный разбор')}</div>
  </section>`;
}
function eventBody(d) {
  const snapshot = d.op==='snapshot';
  const reason = d.error==='incomplete' ? 'Недостаточно данных для проверки запроса' : 'Нет данных';
  const issue = d.out==='err' ? `<div class="details"><h3>Причина технического отказа</h3><p>${reason}</p></div>
    <div class="logcard"><div class="between logtitle"><span class="mini">${ic('term',16)}Фрагмент лога</span></div>
    ${d.log ? `<div class="logrow highlight"><time>${fmt(d.ts)}</time><b>ERROR</b><span>${esc(d.log)}</span></div>` : '<div style="padding-inline:16px">Нет данных</div>'}</div>
    <div class="fixbox explain"><h3>Что проверить</h3><p>Проверьте параметры запроса и состояние журнала. Технический отказ учитывается отдельно от блокировок по правилам.</p></div>` : '';
  const remedies = d.rs.map(n=>`<div class="details">
    ${btn('rule'+n,code(n-1)+' · '+fullNames[n-1]+' '+ic('arr',15))}
    <p class="sub">${summary[n-1]} ${fixes[n-1]}</p></div>`).join('');
  const launched = d.started==null ? 'Нет данных' : 'Подтверждён · '+dateTime(d.started);
  const policy = d.enabled ? listCodes(d.enabled)||'Нет включённых правил' : 'Нет данных';
  return `<div class="between snapmeta">${badge(d)} <span class="muted">${dateTime(d.ts)} · ${esc(state.timezone)}</span></div>
    ${d.rs.length && d.out!=='err' ? assistantEntry(d) : ''}
    <div class="history">ID · <code>${esc(d.id)}</code></div>
    ${step('Операция',esc(d.source)+' · '+(operations[d.op] || 'Нет данных'))}
    ${step('Политика при проверке',mode(d.mode)+' · '+esc(d.version))}
    ${step('Включено при проверке',policy)}
    ${d.gaps?.length ? step('Не удалось проверить',listCodes(d.gaps)) : ''}
    ${issue}${remedies}
    ${step(snapshot?'Наблюдение':'Решение',outcomes[d.out][1])}
    ${snapshot?'':step('Ответ Docker',d.status==null?'Нет данных':'HTTP '+esc(d.status),d.status>=400?'no':'')}
    ${snapshot?'':step('Запуск',launched,d.started==null?'':'ok')}
    ${d.exitCode==null?'':step('Код выхода',esc(d.exitCode))}
    ${step('Результат',esc(d.result))}
    <div class="tail">${dialogPage.parent?'':btn('events','Весь журнал')}</div>`;
}

function confirmBody(k) {
  const rules = k === 'set-rules';
  const name = rules ? 'Применить изменения' : namesOp[k];
  const prompt = rules ? 'Отключить '+disabledRules().join(', ')+'?' : name+' ContainerGuard?';
  const warning = rules ? 'Отключённые правила перестанут защищать от соответствующих нарушений. Решение повлияет на новые запросы.'
    : 'Доступ к учебному Docker прервётся. Завершите задачи перед остановкой. После операции проверьте связь с Docker.';
  const note = rules ? 'Изменения вступят в силу без перезапуска.'
    : 'Новые проверки на время остановки недоступны. Черновик правил не применяется.';
  return [prompt, `<div class="confirmbody"><p>${note}</p><p class="warn">${warning}</p>
    <div class="flex wrap">${btn('close','Отмена','control')}${btn('yes-'+k,name,'control '+(k==='restart'?'primary':'stop'))}</div></div>`];
}

// Сохраняем элементы формы, фокус и прокрутку при обновлении журнала.
function updateNode(target,source) {
  // Раскрытие подсказки принадлежит пользователю, а не фоновому опросу.
  if (target.nodeName==='DETAILS' && source.nodeName==='DETAILS' &&
      target.open && target.className===source.className &&
      target.querySelector('summary')?.textContent===source.querySelector('summary')?.textContent)
    source.open = true;
  if (target.isEqualNode(source)) return;
  if (target.nodeName!==source.nodeName || target.nodeType!==1 ||
      ['svg','SELECT'].includes(target.nodeName) || target.dataset.go!==source.dataset.go) {
    target.replaceWith(source);
    return;
  }
  for (const attr of target.getAttributeNames()) if (!source.hasAttribute(attr)) target.removeAttribute(attr);
  for (const attr of source.attributes) if (target.getAttribute(attr.name)!==attr.value) target.setAttribute(attr.name,attr.value);
  const old = [...target.childNodes], next = [...source.childNodes];
  old.forEach((node,i) => next[i] ? updateNode(node,next[i]) : node.remove());
  target.append(...next.slice(old.length));
}
function update(root,html) {
  const box = root.cloneNode(false);
  box.innerHTML = html;
  updateNode(root,box);
}

// Пары из «ContainerGuard_16_команд». Все параметры относятся к учебному сокету.
const checks = [
  ['Привилегии', '--privileged', 'без привилегий', '--privileged'],
  ['Сеть', '--network host', '--network none'],
  ['Процессы', '--pid host', 'свои PID', '--pid host'],
  ['Каталог', 'bind · только чтение', '--tmpfs /work'],
  ['Пользователь', '--user 0:0', '--user 10001:10001'],
  ['Повышение прав', 'без no-new-privileges', 'no-new-privileges=true'],
  ['Права ядра', 'без сброса прав', '--cap-drop ALL'],
  ['Профиль seccomp', 'seccomp=unconfined', 'профиль Docker', '--security-opt seccomp=unconfined']
];

function checkCommand(i, deny) {
  const image = 'docker.io/library/busybox:1.36.1@sha256:b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f';
  return [
    'docker --host=unix:///run/cg10-control/client.sock',
    deny ? 'create' : 'run --rm',
    '--pull=never',
    deny && i===1 ? '--network host' : '--network none',
    deny && i===4 ? '--user 0:0' : '--user 10001:10001',
    deny && i===6 ? '' : '--cap-drop ALL',
    deny && i===5 ? '' : '--security-opt no-new-privileges=true',
    deny && i===3 ? '--mount "type=bind,src=$HOME/Documents/ContainerGuard/examples,dst=/work,readonly"'
      : '--tmpfs /work:rw,noexec,nosuid,nodev,size=1m,mode=1777',
    deny ? checks[i][3] : '',
    image,
    deny ? 'true' : `sh -c 'echo ${code(i)}_OK > /work/result && cat /work/result'`
  ].filter(Boolean).join(' ');
}

function checkButton(i, deny) {
  const variant = deny ? 'Отказ' : 'Запуск';
  const selected = checkCopy?.i===i && checkCopy.deny===deny;
  return `<button type="button" class="check-button ${deny ? 'deny' : 'allow'}"
    data-check="${i}" data-variant="${deny ? 'deny' : 'allow'}" aria-pressed="${selected}"
    aria-label="Скопировать · ${code(i)} · ${variant}"><strong>${esc(checks[i][deny ? 1 : 2])}</strong>${ic('copy',16)}</button>`;
}

function ruleCheck() {
  const rows = checks.map(([name],i) => `<div class="check-row">
    <div class="check-name"><b>${code(i)}</b>${name}</div>${checkButton(i,true)}${checkButton(i,false)}</div>`).join('');
  const result = checkCopy?.result;
  const expected = checkCopy && (checkCopy.deny
    ? 'Ожидается отказ '+code(checkCopy.i)
    : 'Ожидается '+code(checkCopy.i)+'_OK');
  const feedback = result === 'copied' ? ' · Скопировано'
    : result === 'manual' ? ' · Скопируйте выделенную команду (Ctrl+C или ⌘C)' : '';
  return `<div class="layout">${chartSide('rule-check')}<main class="rule-check">
    <h1>Проверка правил</h1>
    <p>Проверьте Enforce и 8 из 8 правил в «Состоянии». Нажмите на параметр, чтобы скопировать одну команду для терминала учебной ВМ.</p>
    <p>Для отдельного подсчёта событий в «Обзоре» выберите «С начала показа» и нажмите «Начать заново». Если вместо отказа появился ID контейнера, остановите проверку и не запускайте его.</p>
    <section class="box check-box" aria-label="Пары команд">
      <div class="check-row check-head"><span>Правило</span><span>1 · Проверить отказ</span><span>2 · Исправленный запуск</span></div>
      ${rows}
    </section>
    <section class="box check-preview" aria-label="Выбранная команда">
      <div role="status">${expected ? expected+feedback : 'Выберите параметр для копирования.'}</div>
      ${result === 'manual'
        ? `<textarea readonly aria-label="Команда для ручного копирования" rows="3">${esc(checkCopy.command)}</textarea>`
        : checkCopy ? `<pre>${esc(checkCopy.command)}</pre>` : ''}
    </section>
  </main></div>`;
}

async function copyCheck(button) {
  const i = Number(button.dataset.check), deny = button.dataset.variant==='deny';
  const attempt = {i, deny, command:checkCommand(i,deny)};
  checkCopy = attempt;
  let copied = false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(attempt.command);
      copied = true;
    }
  } catch {
    // При отказе пробуем обычное копирование выделенного текста.
  }
  if (checkCopy!==attempt || page()!=='rule-check' || offline) return;
  if (!copied) {
    const field = document.createElement('textarea');
    field.className = 'check-copy-buffer';
    field.readOnly = true;
    field.value = attempt.command;
    document.body.append(field);
    field.focus({preventScroll:true});
    field.select();
    try { copied = document.execCommand('copy'); } catch { copied = false; }
    field.remove();
    if (copied) button.focus({preventScroll:true});
  }
  attempt.result = copied ? 'copied' : 'manual';
  render();
  if (!copied) {
    const field = $('.check-preview textarea');
    field.focus();
    field.select();
  }
}

let settingsVisible = false, settingsKind = 'api_key', settingsStatus = '', settingsTicket = '';
let settingsBusy = false, settingsVisit = 0;
const maySettings = () => state?.role === 'admin' && state.aiSettings?.available &&
  location.protocol === 'http:' && location.hostname === '127.0.0.1';

function settingsPage() {
  const {connected, checked_at} = state.aiSettings;
  const eyeLabel = settingsVisible ? 'Скрыть токен' : 'Показать токен';
  return `<div class="layout">${chartSide('settings')}<main class="home">
    <div class="intro"><h1>Настройки</h1></div>
    <section class="box ai-settings">
      <div class="between"><h2>Yandex Cloud · YandexGPT Pro 5.1</h2>
        <span class="badge ${connected?'allow':'total'}">${connected?'Подключён':'Локальный режим'}</span></div>
      ${connected ? `<p>Проверено ${dateTime(checked_at)} · Без лимита на число событий в сеансе</p>
        <p>Каждый новый запрос оплачивается отдельно. Просмотр сохранённых ответов бесплатный.</p>
        ${btn('settings-disconnect','Отключить','control')}` : `
        <form id="ai-settings-form" autocomplete="off">
          <label for="ai-account">ID сервисного аккаунта</label>
          <input id="ai-account" name="service_account_id" autocomplete="off" maxlength="64" required ${settingsBusy?'disabled':''}
                 spellcheck="false" autocapitalize="off">
          <label for="ai-folder">ID каталога</label>
          <input id="ai-folder" name="folder_id" autocomplete="off" maxlength="64" required ${settingsBusy?'disabled':''}
                 spellcheck="false" autocapitalize="off">
          <label for="ai-kind">Тип доступа</label>
          <select id="ai-kind" name="credential_kind" ${settingsBusy?'disabled':''}>
            <option value="api_key" ${settingsKind==='api_key'?'selected':''}>API-ключ</option>
            <option value="iam_token" ${settingsKind==='iam_token'?'selected':''}>IAM-токен</option>
          </select>
          <label for="ai-credential">Токен</label>
          <div class="ai-secret">
            <input id="ai-credential" name="credential" type="${settingsVisible?'text':'password'}"
                   autocomplete="off" maxlength="1403" required spellcheck="false" autocapitalize="off"
                   ${settingsBusy?'disabled':''}>
            <button type="button" class="control" data-go="settings-eye" aria-label="${eyeLabel}"
                    title="${eyeLabel}" aria-pressed="${settingsVisible}" ${settingsBusy?'disabled':''}>
              ${ic(settingsVisible?'eyeOff':'eye',20)}</button>
          </div>
          <p class="muted">Проверка запрашивает только список моделей. Введённые данные останутся в форме
            до подключения или ухода из настроек. Генерация оплачивается отдельно в журнале.</p>
          <div class="flex wrap">
            <button class="control ${settingsTicket?'':'primary'}" type="submit"
                    ${settingsBusy?'disabled':''}>Проверить подключение</button>
            ${settingsTicket ? `<button class="control primary" type="button" data-go="settings-connect"
                              ${settingsBusy?'disabled':''}>Подключить</button>` : ''}
          </div>
        </form>`}
      <p class="muted">${commandDisclosure}</p>
      <p role="status">${esc(settingsStatus)}</p>
    </section>
  </main></div>`;
}

function hideSettingsToken(clear = false) {
  settingsVisible = false;
  const field = $('#ai-credential');
  if (!field) return;
  if (clear) field.value = '';
  field.type = 'password';
  const button = $('[data-go="settings-eye"]');
  button.setAttribute('aria-pressed','false');
  button.setAttribute('aria-label','Показать токен');
  button.title = 'Показать токен';
  button.innerHTML = ic('eye',20);
}

function leaveSettings() {
  hideSettingsToken(true);
  $('#ai-settings-form')?.reset();
  settingsKind = 'api_key';
  settingsTicket = settingsStatus = '';
  ++settingsVisit;
}

async function changeSettings(action, fields = {}) {
  if (!maySettings() || settingsBusy) return;
  const visit = settingsVisit;
  settingsBusy = true;
  settingsTicket = '';
  settingsStatus = action==='check' ? 'Проверяю доступ к списку моделей…' : '';
  render();
  try {
    const reply = await request('ai-settings',{action,...fields},12500);
    if (visit!==settingsVisit) return;
    if (action==='check') {
      settingsTicket = reply.check_id;
      settingsStatus = 'Модель найдена в каталоге'
        +(Number.isFinite(reply.checked_at) ? ' · '+dateTime(reply.checked_at) : '')
        +'. Подключение можно активировать.';
    } else {
      ++generation;
      if (action==='connect') {
        hideSettingsToken(true);
        $('#ai-settings-form')?.reset();
        settingsKind = 'api_key';
      }
      state.aiSettings = reply;
      settingsStatus = action==='disconnect' ? 'Помощник отключён.' : 'Помощник подключён на время сеанса.';
    }
  } catch (e) {
    if (visit===settingsVisit) settingsStatus = e.message;
  } finally {
    settingsBusy = false;
    if (visit===settingsVisit) {
      render();
      if (action!=='check') refresh();
    } else if (page()==='settings') render();
  }
}

document.addEventListener('submit',e=>{
  if (e.target.id!=='ai-settings-form') return;
  e.preventDefault();
  if (settingsBusy) return;
  const fields = Object.fromEntries(new FormData(e.target));
  hideSettingsToken();
  changeSettings('check',fields);
  delete fields.credential;
});

// Секрет остаётся только в поле ввода. Проверка относится к текущим реквизитам.
document.addEventListener('input',e=>{
  if (e.target.form?.id!=='ai-settings-form' || settingsBusy) return;
  if (e.target.id==='ai-kind') settingsKind = e.target.value;
  if (settingsTicket || settingsStatus) {
    settingsTicket = settingsStatus = '';
    render();
  }
});

document.addEventListener('visibilitychange',()=>{
  if (document.hidden) hideSettingsToken();
});

const pages = {home, charts, rules:rulesPage, 'rule-check':ruleCheck, status:health, settings:settingsPage};
const page = () => {
  const key = location.hash.slice(1);
  return Object.hasOwn(pages,key) && (key!=='settings' || maySettings()) ? key : 'home';
};
function render() {
  if (!state || offline) return;
  selectWindow();
  $('#clock').textContent = 'Время ВМ · '+dateTime(state.now)+' · '+state.timezone;
  $('#role').textContent = roles[state.role];
  $('#logout').disabled = !!task;
  update(view,pages[page()]());
  view.querySelectorAll('[data-enable]').forEach(el => {
    const value = selected(Number(el.dataset.enable));
    el.indeterminate = value == null;
    el.checked = value === true;
  });
  if (dialogPage) redrawDialog(false);
}

function closeDialog() {
  dialogPage = null;
  dlg.removeAttribute('aria-busy');
  dlg.close();
  dlg.replaceChildren();
}
function openDialog(kind,value,parent=null) {
  if (parent) {
    parent.scroll = dlg.scrollTop;
    parent.offset = dlg.querySelector('.logbody,.clip-log')?.scrollTop;
  }
  dialogPage = {kind,value,parent};
  if (!parent) maxRows = 100;
  // До первого ответа оставляем видимой карточку события.
  if (kind!=='explanation') redrawDialog(true);
}

function dialogContent(p) {
  if (p.kind==='explanation') {
    const d = state.events.find(e=>e.id===p.value);
    return ['Разбор события · '+esc(d?.name || 'Журнал'),d ? explanationBody(p,d) : 'Событие недоступно.'];
  }
  if (p.kind==='journal') return ['Журнал событий',journal(p.value,p.history)];
  if (p.kind==='confirm') return confirmBody(p.value);
  if (p.kind==='event') {
    const d = state.events.find(d=>d.id===p.value);
    if (!d) return ['Событие недоступно','Нет данных'];
    return [d.out==='err'?'Техническая ошибка · '+esc(d.name):esc(d.name)+' · '+fmt(d.ts),eventBody(d)];
  }
  if (p.kind==='bin') {
    const {n,b} = p.value;
    const prefix = b.missing ? 'Нет полных данных' : n ? 'Срабатывания · R0'+n : 'Блокировки';
    const note = b.missing ? '<p class="gapInfo">Есть пропуск в потоке событий или истории. Точное число неизвестно.</p>' : '';
    const list = hits(state.events.filter(d=>d.source==='docker' && d.ts>=b.from && d.ts<b.to),n);
    return [prefix+' · '+binTime(b), note+'<div class="clip-log">'+(list.length || !b.missing ? table(list) : 'Нет данных')+'</div>'];
  }
  return ['R0'+p.value+' · '+fullNames[p.value-1],ruleBody(p.value,p.kind==='plot')];
}

function redrawDialog(fresh) {
  // Не заменяем разбор маленьким окном загрузки даже при фоновом опросе.
  if (dialogPage.reading) {
    dlg.setAttribute('aria-busy','true');
    dlg.querySelectorAll('[data-go="explain"],[data-go^="ai-"]').forEach(el=>{el.disabled=true;});
    return;
  }
  dlg.removeAttribute('aria-busy');
  const [title,content] = dialogContent(dialogPage);
  const back = {journal:'Вернуться к журналу',rule:'Вернуться к правилу',
                event:'К событию',plot:'Вернуться к графику',bin:'К интервалу'}[dialogPage.parent?.kind];
  const tail = back ? btn('back',back) : dialogPage.kind==='bin' ? btn('close','К графикам') : '';
  const html = `<div class="between dialog-head"><h2 id="dialogTitle">${title}</h2>
    <button class="close" data-go="close" aria-label="Закрыть">${ic('x',20)}</button></div>
    <div class="dialog-inner">${content}${tail?'<div class="tail">'+tail+'</div>':''}</div>`;
  if (fresh) dlg.innerHTML = html;
  else update(dlg,html);
  if (offline) {
    dlg.querySelectorAll('button:not(.close)').forEach(el=>{el.disabled=true;});
    dlg.querySelector('.dialog-inner').insertAdjacentHTML('beforeend',
      '<p role="status" class="ai-warning">Нет связи с панелью. Показаны последние данные. Проверяем подключение…</p>');
  }
  if (!fresh) return;
  if (!dlg.open) dlg.showModal();
  dlg.querySelector('.close').focus({preventScroll:true});
  dlg.scrollTop = dialogPage.scroll || 0;
  const body = dlg.querySelector('.logbody,.clip-log');
  if (body) body.scrollTop = dialogPage.offset || 0;
}

function notice(message='',problem=false) {
  const bar = $('#notice');
  bar.classList.toggle('problem',problem);
  bar.hidden = !message;
  bar.textContent = message;
  if (message) bar.insertAdjacentHTML('beforeend',btn('dismiss','Закрыть',''));
}

async function request(path,data,timeout=8500) {
  const abort = new AbortController();
  const timer = setTimeout(()=>abort.abort(),timeout);
  const opts = {signal:abort.signal,cache:'no-store',credentials:'same-origin',redirect:'error',
                headers:{'X-CG-Panel':'1'}};
  if (data) {
    opts.method = 'POST';
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(data);
  }
  try {
    const res = await fetch('/api/'+path,opts);
    const body = await res.json().catch(()=>null);
    if (!res.ok || !body || body.ok===false) {
      const error = new Error(body?.error || 'Нет ответа от панели');
      error.status = res.status;
      throw error;
    }
    return body;
  } catch (e) {
    if (e.status) throw e;
    throw new Error(abort.signal.aborted ? 'Время ожидания истекло.' : 'Нет связи с панелью.');
  } finally { clearTimeout(timer); }
}

let generation = 0;
function signIn(message='') {
  leaveSettings();
  ++generation;
  clearTimeout(poll);
  closeDialog();
  state = windowData = draft = task = showFrom = null;
  checkCopy = null;
  periodMinutes = 60;
  shownLogs = 5;
  notice();
  view.replaceChildren();
  view.hidden = $('#session').hidden = true;
  $('#login').hidden = false;
  $('#clock').textContent = $('#role').textContent = '';
  $('#loginError').textContent = message;
  $('#code').value = '';
  $('#code').focus();
}

// Просроченный ответ не может перезаписать результат действия или смены роли.
async function refresh(begin=false) {
  if (task) return;
  const serial = ++generation;
  clearTimeout(poll);
  try {
    const next = await request('state');
    if (serial!==generation) return;
    if (state && next.role!==state.role) {
      leaveSettings();
      closeDialog();
      draft = null;
      notice();
    }
    if (state?.aiSettings?.available && !next.aiSettings?.available) leaveSettings();
    if (!state || state.timezone!==next.timezone) setClock(next.timezone);
    state = next;
    if (!admin()) draft = null;
    if (begin) { showFrom = state.now; periodMinutes = 0; }
    offline = false;
    $('#login').hidden = true;
    $('#session').hidden = view.hidden = false;
    render();
  } catch (e) {
    if (serial!==generation) return;
    if (e.status===401 || e.status===403) {
      signIn(state ? 'Сеанс завершён. Получите новый код.' : '');
      return;
    }
    offline = true;
    leaveSettings();
    if (dialogPage?.kind==='explanation') redrawDialog(false);
    else closeDialog();
    $('#login').hidden = true;
    view.hidden = false;
    $('#clock').textContent = 'Время ВМ · Нет данных';
    view.innerHTML = `<div class="box lost">${ic('warn',40)}<h2>Панель недоступна</h2>
      <p>${esc(e.status || e.constructor===Error ? e.message : 'Не удалось получить состояние службы.')}</p>
      <p>Проверка связи продолжится автоматически.</p>${btn('retry','Проверить сейчас')}</div>`;
  }
  if (serial===generation) poll = setTimeout(()=>refresh(),2000);
}

async function action(k) {
  if (!state || offline || busy()) return;
  const change = k==='set-rules';
  if (change ? !mayChange() || stale() || !draft : !mayOperate(k)) {
    closeDialog();
    notice('Состояние изменилось. Проверьте его перед повторной попыткой.',true);
    return;
  }
  const payload = change ? {action:k,version:draft.version,enabled:draft.enabled,confirm:disabledRules().length>0}
                         : {action:k,confirm:k!=='start'};
  ++generation;
  clearTimeout(poll);
  closeDialog();
  task = k;
  notice(change?'Применение правил…':serviceNames[k]);
  render();
  try {
    await request('action',payload,90000);
    if (change) draft = null;
    notice(change?'Правила применены.':'Команда выполнена. Проверьте состояние учебного Docker.');
  } catch (e) {
    if (e.status===401) { signIn('Сеанс завершён. Получите новый код.'); return; }
    notice(e.message+(!e.status?' Результат неизвестен. Проверьте состояние перед повтором.':''),true);
  }
  task = null;
  await refresh();
}

$('#login form').addEventListener('submit',async e=>{
  e.preventDefault();
  const button = e.target.querySelector('button');
  if (button.disabled) return;
  button.disabled = true;
  $('#loginError').textContent = '';
  try {
    const code = $('#code').value.trim();
    $('#code').value = '';
    await request('login',{code});
    await refresh();
  } catch (e) {
    $('#loginError').textContent = e.message;
    $('#code').focus();
  } finally { button.disabled = false; }
});
$('#logout').addEventListener('click',async ()=>{
  if (task) return;
  leaveSettings();
  ++generation;
  clearTimeout(poll);
  task = 'logout';
  $('#logout').disabled = true;
  try {
    await request('logout',{});
    signIn();
  } catch (e) {
    if (e.status===401) { signIn(); return; }
    task = null;
    $('#logout').disabled = false;
    notice('Сеанс не завершён. '+e.message,true);
    await refresh();
  }
});

function go(k) {
  if (k==='dismiss') return notice();
  if (k==='retry') return refresh();
  if (k==='close') return closeDialog();
  if (!state || offline) return;
  if (k.startsWith('settings-') && page()==='settings') {
    if (k==='settings-eye') {
      settingsVisible = !settingsVisible;
      return render();
    }
    if (k==='settings-disconnect') return changeSettings('disconnect');
    if (k==='settings-connect' && settingsTicket)
      return changeSettings('connect',{check_id:settingsTicket});
    return;
  }
  if (k==='explain' || k.startsWith('ai-')) return assistantAction(k);
  if (Object.hasOwn(pages,k)) {
    if (k==='settings' && !maySettings()) return;
    if (page()==='settings' && k!=='settings') leaveSettings();
    closeDialog();
    location.hash = k;
    window.scrollTo(0,0);
    return;
  }
  if (k==='back' && dialogPage?.parent) {
    dialogPage = dialogPage.parent;
    return redrawDialog(true);
  }
  if (k==='events') {
    if (page()==='settings') { leaveSettings(); render(); }
    return openDialog('journal','all');
  }
  if (k==='blocked') return openDialog('journal','deny');
  if (dialogPage?.kind==='journal' && (k==='history' || k.startsWith('filter-'))) {
    if (k==='history') dialogPage.history = !dialogPage.history;
    else dialogPage.value = k.slice(7);
    maxRows = 100;
    dialogPage.scroll = dialogPage.offset = 0;
    return redrawDialog(true);
  }
  if (k.startsWith('filter-')) return openDialog('journal',k.slice(7));
  if (k.startsWith('event-')) return openDialog('event',k.slice(6),dialogPage);
  if (/^rule[1-8]$/.test(k)) return openDialog('rule',Number(k.slice(4)),dialogPage);
  if (k==='more') { maxRows += 100; return redrawDialog(false); }
  if (k==='logsize') { shownLogs = shownLogs===5 ? 50 : 5; return render(); }
  if (task) return;
  if (k==='begin') return refresh(true);
  if (k==='undo') { draft = null; notice(); return render(); }
  if (k==='apply' && mayChange() && draft && !stale()) {
    return disabledRules().length ? openDialog('confirm','set-rules') : action('set-rules');
  }
  if (k.startsWith('op-') && mayOperate(k.slice(3))) {
    return k==='op-start' ? action('start') : openDialog('confirm',k.slice(3));
  }
  if (k.startsWith('yes-') && dialogPage?.kind==='confirm' && dialogPage.value===k.slice(4)) return action(k.slice(4));
}
document.addEventListener('change',e=>{
  if (!state || offline) return;
  const input = e.target;
  if (input.id==='ai-kind') settingsKind = input.value;
  if (input.matches('.timeRange')) {
    if (input.value==='0' && showFrom==null && !task) return refresh(true);
    periodMinutes = Number(input.value);
    if (!periodMinutes && showFrom==null) showFrom = state.now;
    maxRows = 100;
    render();
  }
  if (input.matches('[data-enable]') && mayChange() && !stale()) {
    draft ??= {version:state.version,base:state.enabled,enabled:{...state.enabled}};
    draft.enabled[code(Number(input.dataset.enable))] = input.checked;
    if (!changed().length) draft = null;
    notice();
    render();
  }
});
document.addEventListener('click',e=>{
  const button = e.target.closest('button');
  if (!button || button.disabled || !button.dataset) return;
  if (button.hasAttribute('data-check')) return copyCheck(button);
  if (button.dataset.go) go(button.dataset.go);
  if (button.dataset.graph) openDialog('plot',Number(button.dataset.graph));
  if (button.classList.contains('bar')) {
    const n = Number(button.dataset.code), b = bins(n)[Number(button.dataset.slot)];
    highlight(button,false);
    openDialog('bin',{n,b},dialogPage);
  }
});
for (const type of ['pointerover','pointerout','focusin','focusout']) document.addEventListener(type,e=>{
  const bar = e.target.closest('.bar');
  if (!bar || bar.contains(e.relatedTarget)) return;
  highlight(bar,type==='pointerover' || type==='focusin');
});
dlg.addEventListener('cancel',e=>{ e.preventDefault(); closeDialog(); });
dlg.addEventListener('click',e=>{
  const r = dlg.getBoundingClientRect();
  if (e.target===dlg && (e.clientX<r.left || e.clientX>r.right || e.clientY<r.top || e.clientY>r.bottom)) closeDialog();
});
window.addEventListener('hashchange',()=>{
  if (page()!=='settings') leaveSettings();
  checkCopy = null;
  closeDialog();
  render();
  window.scrollTo(0,0);
});
// История браузера не должна возвращать данные старого сеанса.
window.addEventListener('pagehide',e=>{ leaveSettings(); if (e.persisted) signIn(); });
window.addEventListener('pageshow',e=>{ if (e.persisted) refresh(); });
refresh();
