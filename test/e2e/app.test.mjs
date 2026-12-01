// End-to-end security checks in a real browser (Playwright + Chromium).
// Run: npm run test:e2e
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';

const { chromium } = createRequire(import.meta.url)('playwright');
const PORT = 8571;
const URL = `http://localhost:${PORT}/`;
const MASTER = 'Orbit-Falcon-Velvet-Canyon-77';
let server, browser;

before(async () => {
  server = spawn(process.execPath, ['tools/serve.mjs', String(PORT)], { stdio: 'ignore' });
  await new Promise((r) => setTimeout(r, 600));
  browser = await chromium.launch();
});
after(async () => { await browser?.close(); server?.kill(); });

async function register(page) {
  await page.goto(URL);
  await page.fill('input[aria-label="Master password"]', MASTER);
  await page.fill('input[aria-label="Confirm master password"]', MASTER);
  await page.check('#ack');
  await page.click('button[type=submit]');
  await page.waitForSelector('.recovery-key', { timeout: 20000 });
  const key = await page.textContent('.recovery-key');
  await page.check('#kitdone');
  await page.click('text=Continue to my vault');
  await page.waitForSelector('.hero');
  return key;
}

async function addLogin(page, title, url, user, pw) {
  await page.click('.add-btn');
  await page.fill('input[placeholder="e.g. Gmail"]', title);
  await page.fill('input[placeholder="https://"]', url);
  await page.fill('input[placeholder="name@example.com"]', user);
  await page.fill('.modal .secret input', pw);
  await page.click('.modal-foot >> text=Save');
  await page.waitForFunction(() => !document.querySelector('.modal-wrap'));
}

async function dumpStorage(page) {
  return page.evaluate(async () => {
    const db = await new Promise((r) => { const q = indexedDB.open('guypro-vault'); q.onsuccess = () => r(q.result); });
    const all = (s) => new Promise((r) => { const t = db.transaction(s).objectStore(s).getAll(); t.onsuccess = () => r(t.result); });
    return JSON.stringify([await all('meta'), await all('records'), { ...localStorage }, { ...sessionStorage }]);
  });
}

test('weak master passwords are refused at registration', async () => {
  const page = await (await browser.newContext()).newPage();
  await page.goto(URL);
  for (const weak of ['password123', 'qwertyuiop', 'Summer2024!']) {
    await page.fill('input[aria-label="Master password"]', weak);
    await page.fill('input[aria-label="Confirm master password"]', weak);
    await page.check('#ack');
    await page.click('button[type=submit]');
    await page.waitForTimeout(150);
    assert.ok(await page.isVisible('.error'), `accepted weak master password ${weak}`);
    assert.equal(await page.isVisible('.recovery-key'), false);
  }
});

test('nothing readable is stored in the browser, and XSS payloads render as text', async () => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const dialogs = [];
  page.on('dialog', (d) => { dialogs.push(d.message()); d.dismiss(); });
  await register(page);
  await addLogin(page, 'Stanbic Bank', 'https://stanbic.example', 'gayira@example.com', 'Kq9#vL2!xR7@pZ4$mW');
  await addLogin(page, '<img src=x onerror=alert(1)>', 'javascript:alert(2)', '<script>alert(3)</script>', 'T7#kd92!LmQ0zP');
  await page.click('.sidebar >> text=My Vault');
  await page.click('.item-row:has-text("img src")');
  await page.waitForSelector('.modal');
  assert.equal(await page.$('.modal .value-row button[aria-label="Open website"]'), null, 'javascript: URL must not be openable');
  await page.click('.modal-head .icon-btn');
  await page.waitForTimeout(300);
  assert.deepEqual(dialogs, []);
  assert.equal(await page.$('img[src="x"]'), null);
  const dump = await dumpStorage(page);
  for (const s of ['Stanbic', 'gayira', 'Kq9#vL2', MASTER, 'onerror']) assert.ok(!dump.includes(s), `found "${s}" in browser storage`);
  await ctx.close();
});

test('lock, wrong password, unlock; passwords hidden by default', async () => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await register(page);
  await addLogin(page, 'Gmail', 'https://mail.google.com', 'me@gmail.com', 'Zr8$Lq2#Vm9!Tp4&Hx');
  await page.click('.lock-btn');
  await page.waitForSelector('text=Welcome back');
  assert.equal(await page.$('.item-row'), null);
  assert.ok(!(await page.content()).includes('me@gmail.com'));
  await page.fill('input[aria-label="Master password"]', 'not-the-password');
  await page.click('button[type=submit]');
  await page.waitForSelector('.error:has-text("Wrong master password")');
  await page.fill('input[aria-label="Master password"]', MASTER);
  await page.click('button[type=submit]');
  await page.waitForSelector('.hero');
  await page.click('.sidebar >> text=My Vault');
  await page.click('.item-row:has-text("Gmail")');
  const shown = await page.textContent('.modal .secret-text');
  assert.ok(!shown.includes('Zr8$'), 'password must be hidden until revealed');
  await page.click('.modal button[aria-label="Show Password"]');
  assert.equal(await page.textContent('.modal .secret-text'), 'Zr8$Lq2#Vm9!Tp4&Hx');
  await ctx.close();
});

test('throttling after repeated wrong master passwords', async () => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await register(page);
  await page.click('.lock-btn');
  await page.waitForSelector('text=Welcome back');
  for (let i = 0; i < 5; i++) {
    await page.fill('input[aria-label="Master password"]', 'wrong-guess-' + i);
    await page.click('button[type=submit]');
    await page.waitForFunction(() => !document.querySelector('button[type=submit]').textContent.includes('Unlocking'));
  }
  await page.waitForSelector('.error:has-text("Too many wrong attempts")');
  assert.equal(await page.isDisabled('button[type=submit]'), true);
  await ctx.close();
});

test('recovery key resets a forgotten master password', async () => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const key = await register(page);
  await addLogin(page, 'Bank', 'https://bank.example', 'u', 'Kq9#vL2!xR7@pZ4$mW');
  await page.click('.lock-btn');
  await page.click('text=Forgot master password?');
  await page.fill('input[aria-label="Recovery key"]', key);
  const pws = await page.$$('.secret input');
  await pws[0].fill('Brand-New-Master-Passphrase-9');
  await pws[1].fill('Brand-New-Master-Passphrase-9');
  await page.click('button[type=submit]');
  await page.waitForSelector('.recovery-key');
  assert.notEqual(await page.textContent('.recovery-key'), key);
  await ctx.close();
});

test('auto-lock after inactivity', async () => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.clock.install();
  await register(page);
  await page.clock.fastForward(6 * 60_000); // default auto-lock is 5 minutes
  await page.clock.runFor(6000);
  await page.waitForSelector('text=Welcome back', { timeout: 5000 });
  assert.ok(await page.isVisible('text=without activity'));
  await ctx.close();
});
