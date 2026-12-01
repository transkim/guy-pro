import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as G from '../app/js/core/generator.mjs';
import * as A from '../app/js/core/analysis.mjs';
import * as I from '../app/js/core/importers.mjs';
import * as H from '../app/js/core/hibp.mjs';
import { sha1Hex } from '../app/js/core/crypto.mjs';

A.setEstimator(createRequire(import.meta.url)('../app/js/vendor/zxcvbn.js'));

test('generator honours length limits and character classes', () => {
  for (let len = G.MIN_LENGTH; len <= G.MAX_LENGTH; len++) {
    const p = G.generatePassword({ length: len });
    assert.equal(p.length, len);
    assert.match(p, /[A-Z]/); assert.match(p, /[a-z]/); assert.match(p, /[0-9]/); assert.match(p, /[^A-Za-z0-9]/);
  }
  assert.equal(G.generatePassword({ length: 3 }).length, 8);
  assert.equal(G.generatePassword({ length: 500 }).length, 64);
  assert.match(G.generatePassword({ length: 30, upper: false, symbols: false }), /^[a-z0-9]+$/);
  assert.throws(() => G.generatePassword({ upper: false, lower: false, digits: false, symbols: false }));
});

test('generator excludes ambiguous characters when asked', () => {
  for (let i = 0; i < 200; i++) {
    const p = G.generatePassword({ length: 64, noAmbiguous: true });
    for (const c of G.AMBIGUOUS) assert.ok(!p.includes(c), `found ${c}`);
  }
});

test('generator output is uniform (no modulo bias, chi-square sanity check)', () => {
  const counts = new Array(10).fill(0);
  const N = 50000;
  for (let i = 0; i < N; i++) counts[G.randomInt(10)]++;
  const exp = N / 10;
  const chi = counts.reduce((s, c) => s + (c - exp) ** 2 / exp, 0);
  assert.ok(chi < 30, 'chi-square ' + chi); // df=9, p≈0.0004
});

test('passphrases use the EFF list and report entropy', () => {
  assert.equal(G.WORD_COUNT, 7776);
  const p = G.generatePassphrase({ words: 6, separator: '.', capitalize: true, addNumber: true });
  assert.equal(p.split('.').length, 6);
  assert.match(p, /[0-9]/);
  assert.ok(G.passphraseEntropyBits({ words: 6, addNumber: true }) > 77);
  assert.ok(G.passwordEntropyBits({ length: 20, upper: true, lower: true, digits: true, symbols: true }) > 120);
});

test('strength: common passwords are weak, generated ones are strong', () => {
  assert.ok(A.strength('password123').score <= 1);
  assert.ok(A.strength('Summer2024!').score <= 2);
  assert.equal(A.strength(G.generatePassword({ length: 20 })).score, 4);
  assert.equal(A.strength(G.generatePassphrase({ words: 5 })).score, 4);
});

test('analysis finds weak, reused, old and compromised passwords and scores them', () => {
  const now = Date.UTC(2026, 11, 1);
  const day = 86_400_000;
  const items = [
    { id: 'a', type: 'login', title: 'A', password: 'password1', created: now, passwordChanged: now },
    { id: 'b', type: 'login', title: 'B', password: 'Reused-Strong-Passw0rd!x', created: now, passwordChanged: now },
    { id: 'c', type: 'login', title: 'C', password: 'Reused-Strong-Passw0rd!x', created: now, passwordChanged: now },
    { id: 'd', type: 'login', title: 'D', password: 'Kq9#vL2!xR7@pZ4$', created: now - 400 * day, passwordChanged: now - 400 * day, breach: { count: 3, pw: now - 400 * day } },
    { id: 'e', type: 'login', title: 'E', password: G.generatePassword({ length: 24 }), created: now, passwordChanged: now },
    { id: 'n', type: 'note', title: 'Note' },
  ];
  const r = A.analyze(items, { now, masterScore: 4, breachChecked: now });
  assert.deepEqual(r.weak.map((i) => i.id), ['a']);
  assert.equal(r.reusedGroups.length, 1);
  assert.deepEqual([...r.reusedIds].sort(), ['b', 'c']);
  assert.deepEqual(r.compromised.map((i) => i.id), ['d']);
  assert.deepEqual(r.old.map((i) => i.id), ['d']);
  assert.deepEqual(r.secure.map((i) => i.id), ['e']);
  assert.equal(r.notes, 1);
  assert.ok(r.score > 0 && r.score < 70);
  const perfect = A.analyze([items[4]], { now, masterScore: 4, breachChecked: now });
  assert.equal(perfect.score, 100);
  assert.ok(A.analyze([items[4]], { now, masterScore: 1, breachChecked: now }).score < 100);
});

test('stale breach result (password changed since check) does not count', () => {
  const r = A.analyze([{ id: 'x', type: 'login', title: 'x', password: 'Kq9#vL2!xR7@pZ4$', passwordChanged: 2, breach: { count: 5, pw: 1 } }]);
  assert.equal(r.compromised.length, 0);
  assert.equal(r.unchecked.length, 1);
});

test('CSV parser handles quotes, commas, newlines and BOM', () => {
  const rows = I.parseCsv('﻿name,notes\r\n"Acme, Inc","line1\nline2 ""quoted"""\r\nplain,x\n');
  assert.deepEqual(rows, [['name', 'notes'], ['Acme, Inc', 'line1\nline2 "quoted"'], ['plain', 'x']]);
});

test('imports Chrome, Bitwarden, LastPass, Firefox and KeePass CSVs', () => {
  const chrome = I.importCsv('name,url,username,password,note\ngoogle.com,https://accounts.google.com,me@gmail.com,pw1,\n');
  assert.equal(chrome.format, 'Chrome / Edge');
  assert.deepEqual(chrome.items[0], { type: 'login', title: 'google.com', url: 'https://accounts.google.com', username: 'me@gmail.com', password: 'pw1', notes: '', category: '' });

  const bw = I.importCsv('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nBanking,,login,Bank,,,,https://bank.com,u,p,JBSWY3DP\nNotes,,note,Wifi,ssid: x,,,,,,\n');
  assert.equal(bw.format, 'Bitwarden');
  assert.equal(bw.items[0].category, 'Banking');
  assert.match(bw.items[0].notes, /JBSWY3DP/);
  assert.equal(bw.items[1].type, 'note');

  const lp = I.importCsv('url,username,password,totp,extra,name,grouping,fav\nhttps://x.com,u,p,,,X,Social,0\nhttp://sn,,,,secret text,My note,,0\n');
  assert.equal(lp.format, 'LastPass');
  assert.equal(lp.items[1].type, 'note');

  const ff = I.importCsv('"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\n"https://www.github.com","me","pw",,"https://github.com","{x}","1","1","1"\n');
  assert.equal(ff.format, 'Firefox');
  assert.equal(ff.items[0].title, 'github.com');

  const kp = I.importCsv('"Account","Login Name","Password","Web Site","Comments"\n"Mail","me","pw","https://mail.com","c"\n');
  assert.equal(kp.format, 'KeePass');
  assert.equal(kp.items[0].username, 'me');
});

test('CSV export neutralises spreadsheet formulas and round-trips through import', () => {
  const items = [{ type: 'login', title: '=HYPERLINK("http://evil")', url: 'https://a.com', username: '+cmd', password: '=1+1', notes: 'a,b\n"c"', category: 'banking', created: 0, modified: 0 }];
  const csv = I.toCsv(I.exportCsvRows(items, [{ id: 'banking', name: 'Banking & Finance' }]));
  assert.ok(!/(^|,)=/.test(csv.split('\r\n')[1]));
  const back = I.importCsv(csv);
  assert.equal(back.format, 'GUY PRO');
  assert.equal(back.items[0].password, '=1+1');
  assert.equal(back.items[0].username, '+cmd');
  assert.equal(back.items[0].title, '=HYPERLINK("http://evil")');
  assert.equal(back.items[0].notes, 'a,b\n"c"');
  assert.equal(back.items[0].category, 'Banking & Finance');
});

test('Bitwarden JSON import; encrypted exports are refused', () => {
  const j = { encrypted: false, folders: [{ id: 'f', name: 'Work' }], items: [{ type: 1, name: 'Jira', folderId: 'f', login: { username: 'u', password: 'p', uris: [{ uri: 'https://jira' }] } }, { type: 2, name: 'Codes', notes: '123' }] };
  const r = I.importAny(JSON.stringify(j), 'x.json');
  assert.equal(r.items.length, 2);
  assert.equal(r.items[0].category, 'Work');
  assert.throws(() => I.importBitwardenJson(JSON.stringify({ encrypted: true })), /encrypted/);
});

test('breach check sends only a 5-character hash prefix (k-anonymity)', async () => {
  const pw = 'P@ssw0rd';
  const full = await sha1Hex(pw);
  const calls = [];
  const fakeFetch = async (url, opts) => {
    calls.push({ url, opts });
    return { ok: true, text: async () => `0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n${full.slice(5)}:42\r\nFFFFF00000000000000000000000000000:0` };
  };
  assert.equal(await H.pwnedCount(pw, fakeFetch), 42);
  assert.equal(calls[0].url, H.RANGE_URL + full.slice(0, 5));
  assert.ok(!calls[0].url.includes(full.slice(5)));
  assert.ok(!JSON.stringify(calls).includes(pw));
  assert.equal(calls[0].opts.headers['Add-Padding'], 'true');
  const res = await H.checkAll([{ id: '1', password: pw }, { id: '2', password: pw }, { id: '3', password: 'other-one' }], { fetchFn: fakeFetch, delayMs: 0 });
  assert.equal(calls.length, 3); // 1 + one per distinct password
  assert.equal(res.get('2'), 42);
  assert.equal(res.get('3'), 0);
});
