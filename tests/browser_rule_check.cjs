'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { chromium } = require('playwright');

const assets = path.join(__dirname, '../src/containerguard/panel/static');
const types = { '.js': 'text/javascript', '.css': 'text/css', '.html': 'text/html', '.png': 'image/png' };

async function check(browser, expected, origin, mode) {
  const page = await browser.newPage({ viewport: { width: 1440, height: 980 } });
  page.setDefaultTimeout(2500);
  const errors = [];
  const requests = [];
  const enabled = Object.fromEntries(Array.from({ length: 8 }, (_, i) => ['R0' + (i + 1), true]));
  const state = {
    now: Date.now(), timezone: 'Europe/Moscow', role: 'admin', service: 'on', mode: 'enforce',
    version: 'test-policy', enabled, docker: true, sqlite: true, monitor: true, authz: true,
    started: Date.now() - 3_600_000, gaps: [], events: [], logs: []
  };
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', async route => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin !== origin || req.method() !== 'GET') {
      requests.push([req.method(), req.url()]);
      return route.abort();
    }
    if (url.pathname === '/api/state') return route.fulfill({ json: state });
    const asset = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    const type = types[path.extname(asset)];
    if (!type || path.basename(asset) !== asset) {
      requests.push([req.method(), req.url()]);
      return route.abort();
    }
    try {
      await route.fulfill({ body: await fs.readFile(path.join(assets, asset)),
        contentType: type + (type === 'image/png' ? '' : '; charset=utf-8') });
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      requests.push([req.method(), req.url()]);
      await route.abort();
    }
  });
  await page.addInitScript(mode => {
    // Перехватываем обе записи. Системный буфер обмена не используется.
    window.testWrites = [];
    Object.defineProperty(navigator, 'clipboard', {
      value: mode === 'legacy' ? undefined : {
        async writeText(value) {
          window.testWrites.push(['api', value]);
          if (mode === 'manual') throw new Error('clipboard denied');
        }
      }
    });
    document.execCommand = action => {
      window.testWrites.push([action, document.activeElement.value]);
      return mode === 'legacy';
    };
  }, mode);

  try {
    await page.goto(origin);
    await page.locator('main.home').waitFor();
    assert.equal(await page.evaluate(() => isSecureContext), mode !== 'legacy');
    const tab = page.locator('.side').getByRole('button', { name: 'Проверка правил', exact: true });
    assert.equal(await tab.count(), 1, 'В левой панели должна появиться вкладка «Проверка правил»');
    await tab.click();
    await page.getByRole('heading', { name: 'Проверка правил', exact: true }).waitFor();
    assert.match(await tab.getAttribute('class'), /active/);
    const actions = page.locator('main').getByRole('button', { name: /^Скопировать · R0[1-8] · (Отказ|Запуск)$/ });
    const feedback = page.locator('main').getByRole('status');
    assert.equal(await actions.count(), 16);
    for (let i = 0; i < 8; i++) {
      const id = 'R0' + (i + 1);
      await page.getByText(id, { exact: true }).last().waitFor();
      for (const [j, variant] of ['Отказ', 'Запуск'].entries()) {
        const button = page.getByRole('button', { name: 'Скопировать · ' + id + ' · ' + variant, exact: true });
        const command = expected[2 * i + j];
        assert.match(command, j ? /^docker --host=unix:\/\/\/run\/cg10-control\/client\.sock run / :
          /^docker --host=unix:\/\/\/run\/cg10-control\/client\.sock create /);
        const previous = await page.evaluate(() => window.testWrites.length);
        await button.click();
        const result = 'Ожидается ' + (j ? id + '_OK' : 'отказ ' + id) + ' · ';
        await feedback.filter({ hasText: result + (mode === 'manual' ? 'Скопируйте' : 'Скопировано') }).waitFor();
        if (mode === 'manual') {
          const field = page.getByRole('textbox', { name: 'Команда для ручного копирования' });
          assert.equal(await field.inputValue(), command);
          assert.deepEqual(await field.evaluate(e => [e === document.activeElement, e.selectionStart, e.selectionEnd]),
            [true, 0, command.length]);
          if (i === 0 && j === 0) {
            await page.waitForResponse(r => r.url().endsWith('/api/state'));
            assert.equal(await field.inputValue(), command);
          }
        }
        const writes = await page.evaluate(n => window.testWrites.slice(n), previous);
        const methods = { api: ['api'], legacy: ['copy'], manual: ['api', 'copy'] }[mode];
        assert.deepEqual(writes, methods.map(method => [method, command]));
      }
    }
    await page.setViewportSize({ width: 390, height: 844 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
    await page.locator('.side').getByRole('button', { name: 'Обзор', exact: true }).click();
    await page.locator('main.home').waitFor();
    await page.goBack();
    await actions.first().waitFor();
    assert.equal(await page.getByRole('textbox', { name: 'Команда для ручного копирования' }).count(), 0);
    await page.locator('.side').getByRole('button', { name: 'Журнал', exact: true }).click();
    await page.getByRole('heading', { name: 'Журнал событий', exact: true }).waitFor();
    await page.keyboard.press('Escape');
    await page.locator('.side').getByRole('button', { name: 'Графики', exact: true }).click();
    await page.locator('main.charts').waitFor();
    await page.locator('.side').getByRole('button', { name: /^Правила/ }).click();
    const rule = page.locator('[data-enable="3"]');
    await rule.uncheck();
    await tab.click();
    await actions.first().waitFor();
    await page.locator('.side').getByRole('button', { name: /^Правила/ }).click();
    assert.ok(!await rule.isChecked());
    await page.locator('[data-go="undo"]').click();
    assert.ok(await rule.isChecked());
    await page.locator('.side').getByRole('button', { name: 'Состояние', exact: true }).click();
    await page.locator('main.health').waitFor();
    await page.locator('[data-go="op-restart"]').click();
    await page.getByRole('heading', { name: 'Перезапустить ContainerGuard?', exact: true }).waitFor();
    await page.getByRole('button', { name: 'Отмена', exact: true }).click();
    assert.ok(await page.locator('main.health').isVisible());
    assert.deepEqual(requests, []);
    assert.deepEqual(errors, []);
    console.log('PASS', mode, origin, '16 commands, navigation, no side effects');
  } finally {
    await page.close();
  }
}

(async () => {
  const expected = (await fs.readFile(path.join(__dirname, 'rule_check_commands.txt'), 'utf8')).trim().split(/\r?\n/);
  assert.equal(new Set(expected).size, 16);
  const browser = await chromium.launch({ executablePath: process.env.CG10_CHROME });
  try {
    await check(browser, expected, 'https://panel.example.test', 'api');
    await check(browser, expected, 'http://127.0.0.1:8765', 'api');
    await check(browser, expected, 'http://panel.example.test', 'legacy');
    await check(browser, expected, 'http://127.0.0.1:8765', 'manual');
  } finally {
    await browser.close();
  }
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
