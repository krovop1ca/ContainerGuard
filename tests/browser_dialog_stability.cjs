'use strict';
// A real browser, local assets and intercepted requests only. No token or network.
const assert = require('node:assert/strict');
const path = require('node:path');
const { chromium } = require('playwright');
const assets = path.join(__dirname, '../src/containerguard/panel/static');
const origin = 'http://127.0.0.1:8765';
const key = 'f'.repeat(32);
const event = {id:key, ts:Date.now()-4000, source:'docker', op:'create', out:'deny', mode:'enforce',
  rs:[4], gaps:[], name:'probe', version:'v1', enabled:[1,2,3,4,5,6,7,8], result:'Отказ'};
const status = {timezone:'Europe/Moscow', role:'admin', service:'on', mode:'enforce',
  version:'v1', enabled:Object.fromEntries(event.enabled.map(i=>['R0'+i,true])), events:[event],
  docker:true, sqlite:true, monitor:true, authz:true, started:Date.now()-3600000, gaps:[], logs:[]};

(async()=>{
  const browser = await chromium.launch({executablePath:process.env.CG10_CHROME});
  try {
    const page = await browser.newPage({viewport:{width:1150,height:690}});
    const errors = [], sent = [], unexpected = [];
    let release, blocked, failed = false;
    page.on('pageerror', e=>errors.push(e.message));
    page.setDefaultTimeout(4500);
    await page.route('**/*',async r=>{
      const req=r.request(), url=new URL(req.url()), p=url.pathname;
      if(url.origin===origin && req.method()==='GET') {
        if(p==='/api/state') return failed ? r.fulfill({status:503,json:{ok:false}}) :
          r.fulfill({json:{...status,now:Date.now()}});
        if(['/','/mask.png','/app.js','/style.css'].includes(p))
          return r.fulfill({path:path.join(assets,p==='/'?'index.html':p.slice(1))});
      }
      if(url.origin===origin && p==='/api/explain' && req.method()==='POST'){
        const data=req.postDataJSON();
        sent.push(data.stage);
        const json={id:key,source:'local',mode:'enforce',action:'deny',engine:'docker',gaps:[],
          issues:[{code:'R04',reason:'Bind',risk:'Доступ к узлу',advice:'Используйте tmpfs'}],
          needs_retention:!data.retention};
        if(data.stage==='proposal') Object.assign(json,{model:'verified',source:'yandex',selected:{R04:'tmpfs'}});
        else if(data.retention) Object.assign(json,{provider:'live',confirmation_id:'c'.repeat(32)});
        if(blocked) await blocked;
        return r.fulfill({json});
      }
      unexpected.push(req.url());
      return r.abort();
    });
    const go=k=>page.locator('#dialog [data-go="'+k+'"]').click();
    const poll=()=>page.evaluate(()=>refresh());
    const visible=selector=>page.locator('#dialog[open] '+selector).first().isVisible();
    await page.goto(origin);
    await page.locator('[data-go="event-'+key+'"]').first().click();
    blocked=new Promise(done=>{release=done;});
    await go('explain');
    await poll();
    assert.ok(await visible('[data-go="explain"]'),'До прихода ответа карточка события должна оставаться видимой');
    release(); blocked=null;
    const help=page.locator('.ai-help summary');
    await help.click();
    await poll();
    assert.ok(await visible('.ai-help p'),'Пока не знаю закрылось при обновлении');
    await help.click();
    await poll();
    assert.equal(await visible('.ai-help p'),false);
    blocked=new Promise(done=>{release=done;});
    await go('ai-temporary');
    await poll();
    assert.ok(await visible('.ai-facts'),'Пропала причина во время ожидания');
    release(); blocked=null;
    await page.locator('.ai-consent summary').click();
    await poll();
    assert.ok(await visible('.ai-consent p'),'Свернулись сведения, передаваемые модели');
    blocked=new Promise(done=>{release=done;});
    await go('ai-propose');
    await poll();
    assert.ok(await visible('.ai-facts'));
    release(); blocked=null;
    await page.locator('#dialog .ai-verified').waitFor();
    failed=true;
    await poll();
    assert.ok(await visible('.ai-verified'),'Временная недоступность статуса скрыла ответ');
    assert.ok(await visible('.ai-warning'));
    assert.ok(await page.locator('#dialog [data-go="ai-change"]').isDisabled());
    failed=false;
    await poll();
    assert.ok(await visible('.ai-verified'));
    assert.ok(await page.locator('#dialog [data-go="ai-change"]').isEnabled());
    assert.deepEqual(sent,['local','local','proposal']);
    status.role='reviewer';
    await poll();
    assert.equal(await page.locator('#dialog').isVisible(),false);
    assert.deepEqual(unexpected,[]);
    assert.deepEqual(errors,[]);
    console.log('PASS dialog: help, disclosure, delayed replies, polling, outage, role change, one proposal');
  } finally { await browser.close(); }
})().catch(err=>{console.error(err);process.exitCode=1;});
