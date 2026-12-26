'use strict';
// Контракт следующего выпуска. Настоящие сеть, реквизиты и платный API не используются.
const assert = require('node:assert/strict');
const path = require('node:path');
const { chromium } = require('playwright');
const root = path.join(__dirname, '../src/containerguard/panel/static');
const local = 'http://127.0.0.1:8765';
const dummy = 'TEST_ONLY_' + 'Z'.repeat(35);
const account = 'aje' + 'x'.repeat(17);
const folder = 'b1g' + 'y'.repeat(17);

async function scenario(browser, role, origin, mode) {
  const page = await browser.newPage({viewport:{width:1280,height:840}});
  page.setDefaultTimeout(3200);
  const errors = [], actions = [], problems = [];
  let connected = false;
  const enabled = Object.fromEntries(Array.from({length:8},(_,i)=>['R0'+(i+1),true]));
  const stamp = Date.now();
  const state = {now:stamp, timezone:'Europe/Moscow', role, service:'on', mode:'enforce',
    version:'cfg', enabled, docker:true, sqlite:true, monitor:true, authz:true,
    started:stamp-3600000, gaps:[], events:[], logs:[]};
  const source = () => ({available:true, connected, model:'yandexgpt-5.1'});
  page.on('pageerror',()=>errors.push('pageerror'));
  page.on('console',m=>{ if(m.text().includes(dummy)) problems.push('console'); });
  await page.route('**/*',async r=>{
    const req=r.request(), url=new URL(req.url()), p=url.pathname;
    if(url.origin!==origin || url.search || url.hash){
      problems.push('unexpected origin or URL parameters'); return r.abort();
    }
    if(req.method()==='GET') {
      if(p==='/api/state') return r.fulfill({json:{...state,aiSettings:source()}});
      if(['/','/app.js','/style.css','/mask.png'].includes(p))
        return r.fulfill({path:path.join(root,p==='/'?'index.html':p.slice(1))});
    }
    if(role!=='admin' || origin!==local || p!=='/api/ai-settings' ||
       req.method()!=='POST' || req.headers()['x-cg-panel']!=='1') {
      problems.push('unexpected operation'); return r.abort();
    }
    const data=req.postDataJSON();
    actions.push(data.action);
    if(data.action==='check'){
      if(data.credential!==dummy || data.service_account_id!==account || data.folder_id!==folder ||
          data.credential_kind!==(actions.length===1?'api_key':'iam_token') ||
          Object.keys(data).length!==5) problems.push('check body');
      await new Promise(resolve=>setTimeout(resolve,180));
      if(mode==='denied') return r.fulfill({status:403,json:{error:'Нет доступа к модели'}});
      return r.fulfill({json:{ok:true,check_id:'c'.repeat(32),status:'available',model:'yandexgpt-5.1'}});
    }
    if(data.action==='connect' && data.check_id==='c'.repeat(32) && Object.keys(data).length===2)
      connected=true;
    else if(data.action==='disconnect' && Object.keys(data).length===1) connected=false;
    else { problems.push('connection body'); return r.abort(); }
    return r.fulfill({json:{ok:true,...source()}});
  });
  const clean=async(allowField=false)=>{
    assert.equal(await page.evaluate(marker=>[document.body.innerText,document.body.innerHTML,
      document.cookie,location.href,JSON.stringify(localStorage),JSON.stringify(sessionStorage),
      ...Array.from(document.querySelectorAll(marker.allowField?'input:not(#ai-credential),textarea':'input,textarea'),x=>x.value)]
      .some(x=>x.includes(marker.dummy)),{dummy,allowField}),false,'Секрет остался в странице или хранилище');
    assert.deepEqual(errors,[]);
    assert.deepEqual(problems,[]);
  };
  try {
    await page.goto(origin);
    await page.locator('aside.side').waitFor();
    const settings=page.locator('aside.side').getByRole('button',{name:'Настройки',exact:true});
    const button=name=>page.getByRole('button',{name,exact:true});
    if(role!=='admin'||origin!==local){
      assert.equal(await settings.count(),0);
      await page.goto(origin+'/#settings');
      await page.waitForTimeout(120);
      assert.equal(await page.locator('#view main input[type="password"]').count(),0);
      assert.deepEqual(actions,[]);
      return await clean();
    }
    assert.equal(await settings.count(),1,'Ожидается раздел «Настройки» слева');
    await settings.click();
    const secret=page.locator('main input[name="credential"]');
    assert.equal(await secret.getAttribute('type'),'password');
    assert.equal(await secret.getAttribute('autocomplete'),'off');
    await page.locator('main [name="service_account_id"]').fill(account);
    await page.locator('main [name="folder_id"]').fill(folder);
    const hidden=async()=>{
      assert.equal(await secret.getAttribute('type'),'password');
      assert.equal(await button('Показать токен').getAttribute('aria-pressed'),'false');
    };
    await hidden();
    await secret.fill(dummy);
    await button('Показать токен').click();
    assert.equal(await secret.getAttribute('type'),'text');
    assert.equal(await button('Скрыть токен').getAttribute('aria-pressed'),'true');
    assert.ok(await secret.evaluate((e,s)=>e.value===s,dummy));
    await button('Скрыть токен').click();
    await hidden();
    await button('Показать токен').click();
    await button('Скрыть токен').press('Enter');
    await hidden();
    assert.ok(await secret.evaluate((e,s)=>e.value===s,dummy));
    await button('Показать токен').press('Space');
    assert.equal(await secret.getAttribute('type'),'text');
    await page.evaluate(()=> {
      Object.defineProperty(document,'hidden',{value:true,configurable:true});
      document.dispatchEvent(new Event('visibilitychange'));
      delete document.hidden;
    });
    await hidden();
    await button('Показать токен').press('Space');
    await page.locator('aside.side [data-go="home"]').click();
    await settings.click();
    await hidden();
    await clean();
    await page.locator('main [name="service_account_id"]').fill(account);
    await page.locator('main [name="folder_id"]').fill(folder);
    await secret.fill(dummy);
    await page.waitForTimeout(2200);
    assert.deepEqual(actions,[],'Опрос состояния не отправляет реквизиты');
    assert.ok(await secret.evaluate((e,s)=>e.value===s,dummy),'Опрос стёр ввод');
    await button('Показать токен').click();
    await button('Проверить подключение').evaluate(el=>{el.click();el.click();});
    const retained=async()=>{
      await page.evaluate(()=>refresh());
      await hidden();
      assert.equal(await page.inputValue('#ai-account'),account);
      assert.equal(await page.inputValue('#ai-folder'),folder);
      assert.ok(await secret.evaluate((e,s)=>e.value===s,dummy),'Проверка стёрла ключ');
      await clean(true);
    };
    if(mode==='denied'){
      await page.getByText(/Нет доступа/).first().waitFor();
      await hidden();
      assert.deepEqual(actions,['check']);
      assert.equal(await button('Подключить').isEnabled({timeout:300}).catch(()=>false),false);
      await retained();
      await page.locator('aside.side [data-go="home"]').click();
      return await clean();
    }
    await button('Подключить').waitFor();
    await retained();
    await page.selectOption('#ai-kind','iam_token');
    assert.equal(await button('Подключить').count(),0);
    await button('Проверить подключение').click();
    await button('Подключить').waitFor();
    await retained();
    assert.equal(await page.inputValue('#ai-kind'),'iam_token');
    await page.locator('#ai-folder').fill(folder+'z');
    assert.equal(await button('Подключить').count(),0);
    await page.locator('#ai-folder').fill(folder);
    await button('Проверить подключение').click();
    await button('Подключить').click();
    await button('Отключить').waitFor();
    await clean();
    await page.reload();
    await page.locator('aside.side').waitFor();
    await button('Отключить').waitFor();
    await clean();
    await button('Отключить').click();
    await button('Проверить подключение').waitFor();
    assert.deepEqual(actions,['check','check','check','connect','disconnect']);
    await page.setViewportSize({width:390,height:844});
    assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1));
    await clean();
  } finally {await page.close();}
}

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CG10_CHROME});
  try {
    for(const mode of ['ok','denied']) await scenario(browser,'admin',local,mode);
    for(const role of ['operator','reviewer']) await scenario(browser,role,local,'denied');
    await scenario(browser,'admin','http://panel.example.test','denied');
    console.log('PASS settings, owner, session, denial, disconnect, eye toggle, private input, no generation');
  } finally {await browser.close();}
})().catch(err=>{console.error(err.message.replaceAll(dummy,'[hidden]'));process.exitCode=1;});
