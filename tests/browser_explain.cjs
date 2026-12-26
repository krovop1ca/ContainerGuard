'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { chromium } = require('playwright');
const assets = path.join(__dirname, '../src/containerguard/panel/static');
const origin = 'http://127.0.0.1:8765';
const key = 'a'.repeat(32);
const event = {id:key, ts:Date.now()-4000, source:'docker', op:'create', out:'deny', mode:'enforce',
  rs:[4], gaps:[], name:'probe', version:'v1', enabled:[1,2,3,4,5,6,7,8], result:'Отказ'};
const now = Date.now();
const state = {now, timezone:'Europe/Moscow', role:'admin', service:'on', mode:'enforce',
  version:'v1', enabled:Object.fromEntries(event.enabled.map(i=>['R0'+i,true])), events:[event],
  docker:true, sqlite:true, monitor:true, authz:true, started:now-3600000, gaps:[], logs:[]};

(async()=>{
  const browser = await chromium.launch({executablePath:process.env.CG10_CHROME});
  try {
    const page = await browser.newPage({viewport:{width:1280, height:800},timezoneId:'Pacific/Honolulu'});
    page.setDefaultTimeout(2600);
    const errors = [], sent = [], unexpected = [];
    let wait = 0, reject = false, history, generate = false, preview;
    page.on('pageerror', e=>errors.push(e.message));
    await page.addInitScript(()=>{
      window.copies = [];
      Object.defineProperty(navigator,'clipboard',{value:{writeText:s=>window.copies.push(s)}});
    });
    await page.route('**/*',async r=>{
      const req = r.request(), url = new URL(req.url()), p = url.pathname;
      if(url.origin===origin && req.method()==='GET') {
        if(p==='/api/state') return r.fulfill({json:state});
        if(['/','/mask.png','/app.js','/style.css'].includes(p))
          return r.fulfill({path:path.join(assets,p==='/'?'index.html':p.slice(1))});
      }
      if(url.origin===origin && p==='/api/explain' && req.method()==='POST' && req.headers()['x-cg-panel']==='1'){
        const data=req.postDataJSON();
        sent.push(data);
        const retention=data.retention ?? history?.retention;
        const temporary=retention==='temporary', proposed=data.stage==='proposal';
        const json={id:key,source:'local',mode:'enforce',action:'deny',engine:'docker',gaps:[],
          issues:[{code:'R04',reason:'Bind <img src=x>',risk:'Доступ к узлу',
            advice:temporary?'Используйте tmpfs':'Именованный том'}], needs_retention:!retention};
        if(generate && proposed) {
          history={source:'yandex',request_id:72,timestamp:now,retention,selected:{R04:'tmpfs'},
            text:{cause:'Контейнер запущен. Тестовый ответ <img src=x>',advice:'Выберите tmpfs.',check:'Прочитайте файл.'}};
          event.ai='saved';
        }
        if(history) Object.assign(json,{saved_yandex:history,retention});
        else if(proposed) Object.assign(json,reject ? {model:'rejected'} :
          {model:'verified',source:'yandex',selected:{R04:temporary?'tmpfs':'named_volume'}});
        else if(data.retention && state.role==='admin')
          Object.assign(json,{provider:'live',confirmation_id:'b'.repeat(32)});
        if(preview) Object.assign(json,preview);
        if(wait) await new Promise(resolve=>setTimeout(resolve,wait));
        return r.fulfill({json});
      }
      unexpected.push(req.url());
      return r.abort();
    });
    const go=k=>page.locator('#dialog [data-go="'+k+'"]').click();
    const see=t=>page.locator('#dialog').getByText(t).first().waitFor();
    const count=k=>page.locator('#dialog [data-go="'+k+'"]').count();
    await page.goto(origin);
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain');
    await see(/сохранять данные/);
    await page.locator('#dialog .ai-help summary').click();
    await see(/следующий контейнер/);
    assert.equal(await count('ai-propose'),0);
    assert.equal(await count('ai-copy'),0);
    assert.deepEqual(sent,[{id:key,stage:'local'}]);
    assert.equal(await page.locator('#dialog img').count(),0);
    await go('ai-persistent');
    await see(/Именованный том/);
    assert.equal(await count('ai-copy'),0);
    await go('ai-change');
    await go('ai-temporary');
    await see(/Используйте tmpfs/);
    assert.equal(await count('ai-copy'),0);
    assert.equal(await count('ai-confirm'),0);
    await page.locator('#dialog .ai-consent summary').click();
    await see(/Восстановленная команда не передаётся/);
    assert.ok(!(await page.locator('#dialog .ai-consent').innerText()).includes(key));
    assert.equal(sent.filter(d=>d.stage==='proposal').length,0);
    // Второе нажатие в том же такте и очередной опрос не должны повторить расход.
    wait=300;
    await page.locator('#dialog [data-go="ai-propose"]').evaluate(el=>{el.click();el.click();});
    await see(/Ожидаю ответ модели/);
    await see(/YandexGPT Pro 5.1/);
    wait=0;
    await page.waitForTimeout(2200);
    assert.equal(await count('ai-propose'),0);
    assert.equal(sent.filter(d=>d.stage==='proposal').length,1);
    assert.deepEqual(sent.at(-1),{id:key,retention:'temporary',stage:'proposal',confirmation_id:'b'.repeat(32)});
    await go('back');
    await go('close');
    await page.locator('button[data-go="rule-check"]').first().click();
    await page.locator('[data-check="3"][data-variant="deny"]').click();
    event.ts=now+1200; state.now=now+1400;
    await page.locator('button[data-go="home"]').first().click();
    await page.waitForFunction(t=>state.now===t,state.now,{timeout:5500});
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain'); await go('ai-temporary');
    assert.equal(await count('ai-confirm'),0);
    assert.equal(await count('ai-copy'),0);
    const template=(await fs.readFile(path.join(__dirname,'rule_check_commands.txt'),'utf8')).split(/\r?\n/);
    assert.deepEqual(await page.evaluate(()=>window.copies),template.slice(6,7));
    reject=true;
    await go('ai-propose'); await see(/отклонён/);
    assert.equal(await count('ai-copy'),0);
    await go('ai-change'); await go('ai-persistent'); await see(/Именованный том/);
    assert.equal(await count('ai-copy'),0);
    wait=300;
    await go('ai-propose'); await go('back');
    await page.waitForTimeout(420);
    assert.equal(await count('explain'),1);
    await go('close');
    // После входа с ролью рецензента проверяем только локальное объяснение.
    const before = sent.filter(d=>d.stage==='proposal').length;
    state.role='reviewer';
    wait=0;
    reject=false;
    await page.reload();
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain'); await go('ai-persistent');
    await see(/Именованный том/);
    await see(/Локальный справочник/);
    assert.equal(await count('ai-propose'),0);
    assert.equal(await count('ai-copy'),0);
    assert.equal(sent.filter(d=>d.stage==='proposal').length,before);
    await go('close');
    state.role='admin';
    const meta={source:'yandex',request_id:45,timestamp:Date.parse('2026-12-25T22:31:02Z')};
    history=meta;
    await page.reload();
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain');
    await see(/Сохранённый ответ YandexGPT/);
    await see(/26\.12\.2026 01:31:02/);
    await see(/Текст и выбранный вариант не сохранились/);
    assert.match(await page.locator('#dialog .ai-source').innerText(),/Источник истории YandexGPT/);
    assert.equal(await count('ai-propose'),0);
    assert.equal(await page.locator('#dialog .ai-saved').getByText(/tmpfs|Именованный том/i).count(),0);
    await go('ai-temporary');
    await see(/Используйте tmpfs/);
    await see(/Локальная рекомендация/);
    await see(/26\.12\.2026 01:31:02/);
    await go('close');
    history={...meta,request_id:57,retention:'persistent',selected:{R04:'named_volume'}};
    await page.reload();
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain');
    await page.locator('#dialog .ai-saved').getByText(/Именованный том/i).waitFor();
    assert.match(await page.locator('#dialog .ai-source').innerText(),/Источник ответа YandexGPT/);
    await see(/Ответ получен 26\.12\.2026 01:31:02/);
    assert.equal(await count('ai-persistent'),0);
    assert.equal(await count('ai-propose'),0);
    await go('ai-change');
    await go('ai-temporary');
    await see(/Используйте tmpfs/);
    await page.locator('#dialog .ai-saved').getByText(/Именованный том/i).waitFor();
    assert.equal(sent.filter(d=>d.stage==='proposal').length,before);
    await go('close');
    history=null;
    generate=true;
    preview={original_preview:"docker create --mount 'type=bind,source=***,target=/work' nginx",
      model_input:"docker run --mount 'type=bind,source=***,target=/work' nginx", command_source:'yandex',
      launch_preview:"docker run --user 10001 --security-opt no-new-privileges=true --cap-drop ALL --tmpfs /work:rw,noexec,nosuid,nodev nginx"};
    event.ai='eligible';
    state.aiSettings={available:true,connected:false};
    await page.reload();
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await see(/не подключён в этом сеансе/);
    assert.equal(await count('ai-live'),0);
    state.aiSettings={available:true,connected:true};
    await page.evaluate(()=>refresh());
    const live=page.locator('#dialog [data-go="ai-live"]');
    assert.ok(await live.isDisabled());
    await go('ai-pick-temporary');
    await page.locator('#dialog .ai-entry summary').click();
    await see(/Значения переменных/);
    await page.evaluate(()=>refresh());
    assert.ok(await live.isEnabled());
    assert.equal(sent.filter(d=>d.stage==='proposal').length,before);
    await live.evaluate(el=>{el.click();el.click();});
    await see(/Тестовый ответ/);
    await see(/Модель ошибочно сообщила о запуске/);
    await see(/Команда YandexGPT/);
    assert.equal(await page.locator('.ai-saved .ai-corrected code').count(),1);
    assert.equal(await page.locator('#dialog .ai-terminal').count(),1);
    assert.doesNotMatch(await page.locator('#dialog').innerText(),/Исправленный запуск/);
    await see(/Отклонённый запрос Docker · восстановленные параметры/);
    assert.equal(await page.locator('.ai-original code').textContent(),preview.model_input);
    assert.match(await page.locator('.ai-generated').innerText(),/Контейнер запущен/);
    assert.match(await page.locator('.ai-outcome').innerText(),/Контейнер не создан/);
    assert.equal(await page.locator('.ai-generated img').count(),0);
    assert.equal(await page.locator('.ai-corrected code').textContent(),preview.launch_preview);
    await go('ai-copy');
    assert.equal(await page.evaluate(()=>window.copies.at(-1)),preview.launch_preview);
    await go('close');
    await page.reload();
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await see(/Повторного списания/);
    assert.equal(await count('ai-live'),0);
    await go('explain');
    await see(/Тестовый ответ/);
    assert.equal(sent.filter(d=>d.stage==='proposal').length,before+1);
    assert.equal(await page.locator('.ai-corrected code').textContent(),preview.launch_preview);
    await go('close');
    preview={original_preview:"docker create --privileged --env 'TOKEN=***' nginx",launch_preview:"docker run --env 'TOKEN=***' nginx",command_source:'local_fallback'};
    event.rs=[1];
    history={...history,retention:null,selected:{R01:'disable_privileged'}};
    await page.evaluate(()=>refresh());
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain');
    assert.equal(await page.locator('.ai-original code').textContent(),preview.original_preview);
    await see(/нет команды, прошедшей проверку/);
    assert.equal(await page.locator('.ai-corrected code').count(),0);
    assert.equal(await count('ai-copy'),0);
    await go('close');
    preview={...preview,command_source:'yandex_review',command_review:'docker run --privileged nginx',text_review:true};
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain');
    await see(/Не запускайте эту команду/);
    await see(/Пояснение YandexGPT требует сверки/);
    await see(/Пояснение ContainerGuard/);
    assert.equal(await page.locator('.ai-saved .ai-review code').textContent(),preview.command_review);
    assert.equal(await count('ai-copy'),0);
    assert.equal(await page.locator('.ai-generated').count(),1);
    await go('close');
    const withText=history;
    history={...history,text:null};
    preview={...preview,command_source:'yandex',text_review:false,launch_preview:'docker run --user 10001 --security-opt no-new-privileges=true --cap-drop ALL nginx'};
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain');
    await see(/Пояснение ContainerGuard/);
    assert.equal(await page.locator('.ai-saved .ai-corrected code').textContent(),preview.launch_preview);
    assert.equal(await count('ai-copy'),1);
    await go('close');
    history=withText;
    preview=null;
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain');
    await see(/Восстановить команду/);
    assert.equal(await page.locator('.ai-terminal').count(),0);
    assert.equal(sent.filter(d=>d.stage==='proposal').length,before+1);
    await go('close');
    history=null;
    event.rs=[7];
    event.ai='attempted';
    const r07 = {
      issues:[{code:'R07',reason:'В запросе нет --cap-drop ALL.',risk:'Лишние права.',
               advice:'Добавьте --cap-drop ALL перед именем образа.'}],
      needs_retention:false,
      original_preview:'docker create --network none busybox true',
      launch_preview:'docker run --network none --cap-drop ALL busybox true'
    };
    preview={...r07, previous_failure:{request_id:128,reason:'rejected'}};
    await page.evaluate(()=>refresh());
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain');
    await see(/Запись №128/);
    await see(/Добавьте --cap-drop ALL/);
    assert.equal(await page.locator('.ai-corrected code').count(),0);
    assert.equal(await page.locator('.ai-original code').textContent(),r07.original_preview);
    assert.equal(await page.locator('.ai-generated').count(),0);
    assert.equal(await count('ai-propose'),0);
    assert.equal(await count('ai-copy'),0);
    assert.doesNotMatch(await page.locator('#dialog').innerText(),/--cap-add|копировали пример/);
    await go('close');
    preview=r07;
    event.ai='saved';
    history={...meta,request_id:141,retention:null,selected:{R07:'drop_all'},
      text:{cause:'Набор прав не сброшен.',advice:'Добавьте --cap-drop ALL.',check:'Проверьте журнал.'}};
    await page.evaluate(()=>refresh());
    await page.locator('[data-go="event-'+key+'"]').first().click();
    await go('explain');
    await see(/Набор прав не сброшен/);
    assert.doesNotMatch(await page.locator('#dialog').innerText(),/--cap-add|копировали пример/);
    assert.equal(await page.locator('.ai-corrected code').count(),0);
    assert.equal(await count('ai-copy'),0);
    assert.equal(sent.filter(d=>d.stage==='proposal').length,before+1);
    assert.deepEqual(errors,[]);
    assert.deepEqual(unexpected,[]);
    console.log('PASS production UI, R04, API, source, copy, stale reply, rejection, double-click, refresh, reviewer, no extra requests');
  } finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
