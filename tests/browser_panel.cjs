'use strict';
// node tests/browser_panel.cjs. Запускать только с tests/browser_fixture.py.
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const origin = 'http://127.0.0.1:18765';
let step = 'startup', checks = 0, pageErrors = 0;
const group = title => { step = title; console.log('TEST', title); };
const ok = condition => { assert.ok(condition); checks++; };
const eq = (actual, expected) => { assert.deepEqual(actual, expected); checks++; };

async function test(browser, codes) {
  const pageFor = async (role) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 980 },
      locale: 'ru-RU', timezoneId: 'Pacific/Honolulu', serviceWorkers: 'block' });
    const p = await context.newPage();
    p.setDefaultTimeout(7500);
    p.on('pageerror', () => { pageErrors++; });
    await context.route('**/*', route => new URL(route.request().url()).origin === origin
      ? route.continue() : route.abort());
    await p.goto(origin + '/#compare');
    await p.locator('#code').fill(codes[role]);
    await p.locator('#code').press('Enter');
    await p.waitForSelector('main.home');
    // Любое изменение разрешено только после сверки с текущей временной БД.
    await p.waitForSelector('[data-go="event-' + codes.anchor + '"]');
    return p;
  };
  group('login + role checks');
  ok(/^[0-9a-f]{32}$/.test(codes.anchor));
  const [p, reviewer] = await Promise.all([pageFor('admin'), pageFor('reviewer')]);
  const loc = selector => p.locator(selector);
  const click = selector => loc(selector).click();
  const go = (key, container = '') => click(container + ' [data-go="' + key + '"]');
  const dialog = key => go(key, '#dialog');
  const visible = selector => loc(selector).waitFor({ state: 'visible' });
  const hasText = (selector, text) => loc(selector).filter({ hasText: text }).first().waitFor();
  const text = selector => loc(selector).innerText();
  const close = async () => {
    await click('#dialog button.close');
    await loc('#dialog').waitFor({ state: 'hidden' });
  };
  const nav = async key => {
    await go(key, '.side');
    await visible(key === 'events' ? '#dialog .journalTools' : 'main.' + ({status:'health',rules:'rules-page'}[key] || key));
  };
  const period = async (n, parent = '#view') => {
    const select = parent + ' .timeRange';
    await loc(select).selectOption(String(n));
    await p.waitForFunction(([selector, value]) => document.querySelector(selector)?.value === value,
      [select, String(n)]);
    if (!n) await visible(parent + ' [data-go=begin]');
  };
  const state = () => p.evaluate(async () => (await fetch('/api/state', { headers: { 'X-CG-Panel': '1' } })).json());
  const tick = i => '[data-enable="' + (i-1) + '"]';
  const event = id => '[data-go="event-' + id + '"]';
  const count = selector => loc(selector).count();
  const totals = () => loc('.summary b').allTextContents();
  eq(await text('#role'), 'Администратор');
  eq(await reviewer.locator('#role').innerText(), 'Наблюдатель');
  await reviewer.locator('.side [data-go=rules]').click();
  await reviewer.waitForSelector('.rules-page');
  eq(await reviewer.locator('[data-enable]:disabled').count(), 8);
  await reviewer.locator('.side [data-go=status]').click();
  await reviewer.waitForSelector('.health');
  eq(await reviewer.locator('.controls button:disabled').count(), 3);
  const denied = await reviewer.evaluate(async () => (await fetch('/api/action', {
    method: 'POST', headers: { 'X-CG-Panel': '1', 'Content-Type': 'application/json' },
    body: JSON.stringify({ action: 'restart', confirm: true }) })).status);
  eq(denied, 403);
  await reviewer.locator('#logout').click();
  await reviewer.waitForSelector('#login');
  await reviewer.close();

  group('overview + clock + four periods');
  eq(await count('.side button'), 6);
  eq(await count('[data-go=compare]'), 0);
  ok(!/До и после|Деморежим/.test(await text('#view')));
  ok(await loc('.shieldArt').evaluate(img => img.naturalWidth > 0));
  const before = await state();
  eq(before.events.length, 107);
  eq(before.events[0].id, codes.anchor);
  ok((await text('#clock')).includes(before.timezone));
  const clock = new Intl.DateTimeFormat('ru-RU', { timeZone: before.timezone, timeStyle: 'medium', hourCycle: 'h23' });
  const denies = before.events.filter(e => e.out === 'deny' && e.rs.includes(4));
  eq(denies.length, 2);
  eq(denies[0].ts - denies[1].ts, 75000);
  for (const n of [60, 15, 5, 0]) {
    await period(n);
    eq(await totals(), ({ 60: ['≥106','≥102','≥3','≥1'], 15: ['≥6','≥2','≥3','≥1'],
      5: ['5','2','2','1'], 0: ['0','0','0','0'] })[n]);
  }
  await go('begin');
  await p.waitForResponse(r => r.url().endsWith('/api/state'));
  eq((await state()).events.length, before.events.length);
  await period(5);
  eq(await count('.home .item'), 3);
  await click('.reco button');
  eq(await text('#dialog .history code'), codes.anchor);
  await p.keyboard.press('Escape');
  await loc('#dialog').waitFor({ state: 'hidden' });
  for (const [k, n] of Object.entries({ all: 5, allow: 2, deny: 2, err: 1 })) {
    await go('filter-' + k, '.summary');
    eq(await count('#dialog .item'), n);
    await close();
  }

  group('journal + timestamps + results + error evidence');
  await go('events', '.boxhead');
  for (const d of denies) eq(await text('#dialog ' + event(d.id) + ' .time'), clock.format(d.ts));
  await dialog('filter-deny');
  await click('#dialog ' + event(codes.anchor));
  eq(await count('#dialog .details button'), 2);
  await dialog('rule4');
  await hasText('#dialog .fixbox', 'tmpfs');
  await dialog('back');
  await dialog('back');
  await p.waitForResponse(r => r.url().endsWith('/api/state'));
  eq(await loc('.filters .chosen').getAttribute('data-go'), 'filter-deny');
  await dialog('filter-allow');
  for (const [status, result] of [[409, 'Ошибка 409'], [201, 'Запуск подтверждён']]) {
    const item = before.events.find(d => d.status === status);
    await click('#dialog ' + event(item.id));
    await hasText('#dialog', 'HTTP ' + status);
    await hasText('#dialog', result);
    if (status === 201) await hasText('#dialog', 'Код выхода');
    await dialog('back');
  }
  await dialog('filter-err');
  await click('#dialog .item');
  await hasText('#dialog .logcard', 'incomplete');
  await dialog('back');
  await dialog('filter-snapshot');
  await click('#dialog .item');
  await hasText('#dialog', 'podman');
  await hasText('#dialog', 'Не удалось проверить');
  await dialog('back');
  await dialog('filter-all');
  await dialog('history');
  eq(await count('#dialog .item'), 100);
  await dialog('more');
  eq(await count('#dialog .item'), 106);
  await dialog('history');
  eq(await count('#dialog .item'), 5);
  await period(60, '#dialog');
  eq(await count('#dialog .item'), 100);
  await dialog('more');
  eq(await count('#dialog .item'), 106);
  await period(15, '#dialog');
  eq(await count('#dialog .item'), 6);
  await period(0, '#dialog');
  eq(await count('#dialog .item'), 0);
  await close();

  group('charts + per-rule hits + intervals');
  await nav('charts');
  for (const range of [60, 15, 0, 5]) {
    await period(range);
    eq(await count('[data-graph]'), 8);
    if (range === 15) {
      await click('main .bar.missing >> nth=0');
      await hasText('#dialog .gapInfo', 'пропуск');
      await close();
    }
  }
  eq(await loc('.kpi strong').allTextContents(), ['2','3','5']);
  eq(await loc('.spark .num').allTextContents(), ['0','0','0','2','1','0','0','0']);
  await go('blocked');
  eq(await count('#dialog .item'), 2);
  await close();
  await loc('main .bar:has(.z)').first().click();
  eq(await count('#dialog .item'), 0);
  await close();
  await loc('main .bar:has(.barval)').first().hover();
  await hasText('.chart-caption', 'Блокировок');
  await loc('main .bar:has(.barval)').first().click();
  await loc('#dialog .item').first().click();
  await dialog('back');
  await hasText('#dialogTitle', 'Блокировки');
  await close();
  for (let i=1; i<=8; i++) {
    await click('[data-graph="' + i + '"]');
    await hasText('#dialogTitle', 'R0' + i);
    eq(await count('#dialog .bar'), 5);
    if (i === 4) {
      await loc('#dialog .bar:has(.barval)').first().click();
      await dialog('back');
      await visible('#dialog .dplot');
    }
    await close();
  }

  group('rules + draft + undo + concurrent edits');
  await nav('rules');
  for (let i=1; i<=8; i++) {
    await go('rule' + i);
    await hasText('#dialogTitle', 'R0' + i);
    await hasText('#dialog .fixbox', 'Как исправить');
    eq(await count('#dialog .item'), i === 4 ? 2 : i === 5 ? 1 : 0);
    await close();
    await click(tick(i));
    ok(!await loc(tick(i)).isChecked());
  }
  await go('undo');
  eq(await count('[data-enable]:checked'), 8);
  await click(tick(8));
  const other = await p.context().newPage();
  other.setDefaultTimeout(7500);
  await other.goto(origin + '/#rules');
  await other.locator(tick(1)).click();
  await other.locator(tick(2)).click();
  await other.locator('[data-go=apply]').click();
  await other.locator('[data-go=yes-set-rules]').click();
  await other.locator('.ruleMeter').filter({ hasText: '6 из 8' }).waitFor();
  await hasText('.prep', 'Версия изменилась');
  ok(await loc('[data-go=apply]').isDisabled());
  await other.close();
  await go('undo');
  await click(tick(1));
  await go('apply');
  await hasText('.ruleMeter', '7 из 8');
  await click(tick(2));
  await go('apply');
  await hasText('.ruleMeter', '8 из 8');
  await click(tick(4));
  await go('apply');
  await hasText('#dialogTitle', 'R04');
  await click('#dialog .confirmbody [data-go=close]');
  eq((await state()).version, before.version);
  await go('apply');
  await dialog('yes-set-rules');
  await hasText('.ruleMeter', '7 из 8');
  ok((await state()).version !== before.version);
  await p.reload();
  await hasText('.ruleMeter', '7 из 8');
  ok(!await loc(tick(4)).isChecked());
  await nav('events');
  await click('#dialog ' + event(codes.anchor));
  await hasText('#dialog .step', before.version);
  await hasText('#dialog .step', 'R01, R02, R03, R04');
  await close();
  await click(tick(4));
  await go('apply');
  await hasText('.ruleMeter', '8 из 8');
  eq((await state()).version, before.version);

  group('service + repeated click + independent panel + timeout');
  await click(tick(7));
  await nav('status');
  await hasText('.policy', 'R07');
  await click('.lastCheck');
  eq(await text('.history code'), codes.anchor);
  await close();
  eq(await count('.svclog .logrow'), 5);
  await go('logsize');
  ok(await count('.svclog .logrow') > 5);
  await go('logsize');
  eq(await count('.svclog .logrow'), 5);
  await go('op-stop');
  await click('#dialog .confirmbody [data-go=close]');
  await hasText('.stateCard', 'Служба работает');
  await go('op-restart');
  await hasText('.confirmbody', 'Docker');
  let submitted = 0;
  p.on('request', req => { if (req.url().endsWith('/api/action')) submitted++; });
  await loc('#dialog [data-go=yes-restart]').evaluate(button => { button.click(); button.click(); });
  await hasText('#notice', 'Команда выполнена');
  await hasText('.policy', 'R07');
  eq(submitted, 1);
  eq((await state()).version, before.version);
  await go('dismiss');
  await go('op-stop');
  await dialog('yes-stop');
  await hasText('.stateCard', 'Служба остановлена');
  eq((await state()).service, 'off');
  await go('rules', '.health');
  await hasText('.ruleMeter', 'недоступна');
  ok(await loc('[data-go=apply]').isDisabled());
  await go('undo');
  await nav('status');
  await go('op-start');
  await hasText('.stateCard', 'Служба работает');
  await go('op-restart');
  await dialog('yes-restart');
  await visible('#notice.problem');
  await hasText('.stateCard', 'Служба работает');
  await go('dismiss');
  const end = await state();
  eq(end.service, 'on');
  eq(end.enabled, before.enabled);
  eq(end.mode, 'enforce');
  eq(end.events, before.events);

  group('offline + retry + keyboard + narrow layout + logout');
  await p.context().setOffline(true);
  await hasText('.lost', 'Панель недоступна');
  await p.context().setOffline(false);
  await go('retry');
  await visible('main.health');
  await p.setViewportSize({width: 390, height: 844});
  for (const section of ['home','charts','rules','rule-check','status','events']) {
    await nav(section);
    ok(await p.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
  }
  await p.keyboard.press('Escape');
  await loc('.side [data-go=home]').press('Enter');
  await visible('main.home');
  await click('#logout');
  await visible('#login');
  eq(await count('.item'), 0);
  eq(pageErrors, 0);
  console.log('PASS', checks, 'assertions', 'R04', denies.map(d => clock.format(d.ts)).reverse().join(' / '),
    before.timezone, 'Docker responses 201/409, 106 checks + 1 snapshot');
}

(async () => {
  const codes = JSON.parse(process.env.CG10_TEST_CODES || '{}');
  delete process.env.CG10_TEST_CODES;
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CG10_CHROME });
  try {
    await test(browser, codes);
  } finally {
    await browser.close();
  }
})().catch(error => {
  // Исключаем из отчёта сетевые запросы, текст формы входа и значения переменных.
  const source = error.stack?.match(/browser_panel\.cjs:\d+:\d+/g) || [];
  console.error('FAIL', step, error.name, source.join(' '));
  process.exitCode = 1;
});
