/*
 * Tests for the "check anything" box, the emergency guide and the
 * "protect my accounts" checklist.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const triage = require('../js/triage.js');
const emergency = require('../js/emergency.js');
const accounts = require('../js/accounts.js');
const { STRINGS } = require('../js/i18n.js');

test('check-anything box sends each kind of text to the right tool', () => {
  const cases = [
    ['', 'empty'],
    ['   ', 'empty'],
    ['https://bac-hn-seguridad.xyz/login', 'url'],
    ['bit.ly/3xYz ', 'url'],
    ['www.banco-atlantida-hn.com', 'url'],
    ['steamcommunity.com.trade-offer.ru/x', 'url'],
    ['juan.perez@gmail.com', 'address'],
    ['+504 9999-9999', 'phone'],
    ['98765432', 'phone'],
    ['Juan2024!', 'password'],
    ['maria.lopez', 'password'],
    ['correcthorsebatterystaple', 'password'],
    ['Hola mamá, cambié de número. Mandame 2,000 por Tigo Money', 'message'],
    ['BAC: Su cuenta fue bloqueada. Ingrese a https://bac-hn.xyz para activarla', 'message'],
    ['From: a@b.com\nTo: c@d.com\nSubject: hola\n\nTexto del correo', 'message'],
    ['Received: from mx.example\nFrom: "BAC" <alerta@bac-hn.xyz>\nSubject: Aviso\nDate: Tue, 11 Nov 2026', 'email'],
    ['Return-Path: <x@y.ru>\nAuthentication-Results: spf=fail\nFrom: x@y.ru\nSubject: hi', 'email'],
  ];
  for (const [text, type] of cases) assert.equal(triage.classify(text).type, type, JSON.stringify(text));
});

test('an email address is checked by its domain', () => {
  assert.equal(triage.classify('soporte@Bac-Seguridad.xyz').value, 'bac-seguridad.xyz');
});

test('a link pasted with spaces around it is cleaned', () => {
  const r = triage.classify('\n  https://example.com/a  \n');
  assert.equal(r.type, 'url');
  assert.equal(r.value, 'https://example.com/a');
});

test('every emergency step, scenario and contact has text in both languages', () => {
  for (const lang of ['es', 'en']) {
    const S = STRINGS[lang];
    for (const sc of emergency.SCENARIOS) {
      assert.ok(S['ur.sc.' + sc.id], lang + ' scenario ' + sc.id);
      assert.ok(sc.steps.length >= 5, sc.id + ' has enough steps');
      for (const step of sc.steps) {
        assert.ok(S['ur.s.' + step], `${lang} step ${step}`);
        assert.ok(S['ur.s.' + step + '.d'], `${lang} step detail ${step}`);
      }
      for (const l of sc.links) assert.ok(S['ur.l.' + l] && emergency.LINKS[l], `${lang} link ${l}`);
    }
    for (const c of emergency.CONTACTS) assert.ok(S['ur.c.' + c.id] && S['ur.c.' + c.id + '.d'], `${lang} contact ${c.id}`);
    for (const s of emergency.SOURCES) assert.ok(S['ur.src.' + s.id], `${lang} source ${s.id}`);
  }
});

test('emergency progress points to the first step not done yet', () => {
  assert.deepEqual(emergency.progress('money', {}), { done: 0, total: 7, next: 'blockCard' });
  assert.deepEqual(emergency.progress('money', { blockCard: true }), { done: 1, total: 7, next: 'callBank' });
  const all = {};
  emergency.find('whatsapp').steps.forEach((s) => { all[s] = true; });
  assert.equal(emergency.progress('whatsapp', all).next, null);
  assert.deepEqual(emergency.progress('nope', {}), { done: 0, total: 0, next: null });
});

test('money scenario starts by blocking the card and tells you to keep the claim number', () => {
  const steps = emergency.find('money').steps;
  assert.equal(steps[0], 'blockCard');
  assert.ok(steps.indexOf('claimNumber') > steps.indexOf('callBank'));
  assert.ok(steps.includes('reportDpi') && steps.includes('cnbs'));
});

test('all outside links are https and only go to official sites or the cited news', () => {
  const allowed = /^https:\/\/(faq\.whatsapp\.com|www\.facebook\.com|www\.instagram\.com|www\.meta\.com|accounts\.google\.com|myaccount\.google\.com|support\.google\.com|newsroom\.tiktok\.com|en\.help\.roblox\.com|(www\.)?cnbs\.gob\.hn|tramites\.diger\.gob\.hn|www\.laprensa\.hn|www\.elheraldo\.hn)\//;
  const urls = Object.values(emergency.LINKS)
    .concat(emergency.SOURCES.map((s) => s.url))
    .concat(accounts.APPS.flatMap((a) => [a.help, a.go].filter(Boolean)));
  for (const u of urls) assert.match(u, allowed, u);
});

test('Honduras phone numbers match the cited sources', () => {
  const phones = Object.fromEntries(emergency.CONTACTS.map((c) => [c.id, c.phone]));
  assert.equal(phones.emergency, '911');
  assert.equal(phones.dpi, '2236-1200');
  assert.equal(phones.bank, null, 'bank: always the number on the card, never one from us');
});

test('account checklist has instructions for every app and task in both languages', () => {
  for (const lang of ['es', 'en']) {
    const S = STRINGS[lang];
    for (const app of accounts.APPS) {
      assert.ok(S['ac.app.' + app.id], lang + ' app ' + app.id);
      for (const task of accounts.TASKS) assert.ok(S['ac.' + app.id + '.' + task], `${lang} ${app.id}.${task}`);
    }
    for (const task of accounts.TASKS) assert.ok(S['ac.t.' + task]);
  }
});

test('account score: nothing, 2FA on email first, everything', () => {
  const none = accounts.score({});
  assert.equal(none.level, 'none');
  assert.equal(none.done, 0);
  assert.equal(none.total, 18);
  assert.deepEqual(none.next, { app: 'gmail', task: 'twofa' });

  const some = accounts.score({ 'gmail.twofa': true });
  assert.deepEqual(some.next, { app: 'gmail', task: 'recovery' });
  assert.ok(some.score > accounts.score({ 'roblox.twofa': true }).score, 'email counts more than a game');
  assert.ok(accounts.score({ 'gmail.twofa': true }).score > accounts.score({ 'gmail.sessions': true }).score, '2FA counts double');

  const all = {};
  accounts.APPS.forEach((a) => accounts.TASKS.forEach((t) => { all[accounts.key(a.id, t)] = true; }));
  const full = accounts.score(all);
  assert.equal(full.score, 100);
  assert.equal(full.level, 'good');
  assert.equal(full.next, null);
});

test('account progress from storage cannot inject unknown keys or values', () => {
  const clean = accounts.sanitize({ 'gmail.twofa': true, 'gmail.recovery': 'yes', '__proto__.x': true, 'evil.twofa': true, 'tiktok.sessions': 1 });
  assert.deepEqual(clean, { 'gmail.twofa': true });
  assert.deepEqual(accounts.sanitize(null), {});
  assert.deepEqual(accounts.sanitize('[]'), {});
});
