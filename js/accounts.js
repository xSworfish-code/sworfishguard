/*!
 * SworfishGuard — "Protect my accounts" checklist
 *
 * For the apps people in Honduras use the most, three tasks each:
 *   twofa    -> turn on 2-step verification
 *   recovery -> make sure you can get back in (email / phone / PIN email)
 *   sessions -> close sessions and devices you don't recognize
 * The menu paths are in i18n.js ("ac." keys) and were checked against each
 * service's help pages in December 2026. Menus change, so every app also has
 * a link to its official help page.
 *
 * Progress can be remembered on this device (localStorage) only if the person
 * ticks "remember". Only known ids are ever stored or loaded.
 *
 * SworfishGuard — github.com/xSworfish-code/sworfishguard — MIT License
 */
(function (root) {
  'use strict';

  var TASKS = ['twofa', 'recovery', 'sessions'];
  // weight: how bad it is to lose this account (email is the key to all the others).
  var APPS = [
    { id: 'gmail', emoji: '📧', weight: 3, help: 'https://support.google.com/accounts/answer/185839',
      go: 'https://myaccount.google.com/signinoptions/two-step-verification' },
    { id: 'whatsapp', emoji: '💬', weight: 3, help: 'https://faq.whatsapp.com/1131652977717250',
      go: null },
    { id: 'facebook', emoji: '👍', weight: 2, help: 'https://www.meta.com/help/policies/539039418231124/',
      go: 'https://www.facebook.com/settings' },
    { id: 'instagram', emoji: '📸', weight: 2, help: 'https://www.meta.com/help/policies/539039418231124/',
      go: null },
    { id: 'tiktok', emoji: '🎵', weight: 1, help: 'https://newsroom.tiktok.com/introducing-tiktok-security-checkup?lang=en',
      go: null },
    { id: 'roblox', emoji: '🎮', weight: 1, help: 'https://en.help.roblox.com/hc/articles/212459863',
      go: null }
  ];
  var STORAGE_KEY = 'sg-accounts-v1';

  function key(app, task) { return app + '.' + task; }

  /** Only "app.task" keys we know, with value true, survive. */
  function sanitize(obj) {
    var clean = {};
    if (!obj || typeof obj !== 'object') return clean;
    APPS.forEach(function (a) {
      TASKS.forEach(function (t) { if (obj[key(a.id, t)] === true) clean[key(a.id, t)] = true; });
    });
    return clean;
  }

  /**
   * @param {Object<string,boolean>} done e.g. { 'gmail.twofa': true }
   * @param {string[]} [using] app ids the person uses (default: all)
   */
  function score(done, using) {
    var d = sanitize(done);
    var apps = APPS.filter(function (a) { return !using || using.indexOf(a.id) !== -1; });
    var max = 0, got = 0, count = 0, total = 0;
    var perApp = {};
    apps.forEach(function (a) {
      var n = 0;
      TASKS.forEach(function (t) {
        // 2-step verification counts double: it is what stops most account takeovers.
        var w = a.weight * (t === 'twofa' ? 2 : 1);
        max += w; total++;
        if (d[key(a.id, t)]) { got += w; n++; count++; }
      });
      perApp[a.id] = n;
    });
    var pct = max ? Math.round(got / max * 100) : 0;
    // Next most useful thing to do: heaviest app first, 2FA first inside it.
    var next = null;
    apps.slice().sort(function (x, y) { return y.weight - x.weight; }).some(function (a) {
      return TASKS.some(function (t) {
        if (!d[key(a.id, t)]) { next = { app: a.id, task: t }; return true; }
        return false;
      });
    });
    return { score: pct, done: count, total: total, perApp: perApp, next: next,
      level: count === 0 ? 'none' : pct >= 80 ? 'good' : pct >= 50 ? 'fair' : 'poor' };
  }

  function load() {
    try { return sanitize(JSON.parse(root.localStorage.getItem(STORAGE_KEY) || '{}')); }
    catch (e) { return {}; }
  }
  function save(done) {
    try { root.localStorage.setItem(STORAGE_KEY, JSON.stringify(sanitize(done))); return true; }
    catch (e) { return false; }
  }
  function clear() {
    try { root.localStorage.removeItem(STORAGE_KEY); } catch (e) { /* ignore */ }
  }

  var api = { APPS: APPS, TASKS: TASKS, key: key, sanitize: sanitize, score: score, load: load, save: save, clear: clear };
  root.SworfishGuard = root.SworfishGuard || {};
  root.SworfishGuard.accounts = Object.freeze(api);
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
