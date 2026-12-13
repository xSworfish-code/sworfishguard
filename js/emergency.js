/*!
 * SworfishGuard — "I fell for it / I got hacked" emergency guide
 *
 * Step-by-step checklists for the most common situations. The order of the
 * steps matters: first the things that stop more damage right now (block the
 * card, take the account back), then evidence and reporting, then prevention.
 * The text of every step lives in i18n.js ("ur." keys); this file only has
 * the structure and the official links, so they can be tested.
 *
 * Honduras contacts were checked in December 2026 (see SOURCES). Checklist
 * progress is kept in memory only: this is sensitive, nothing is saved.
 *
 * SworfishGuard — github.com/xSworfish-code/sworfishguard — MIT License
 */
(function (root) {
  'use strict';

  // Official help pages. Only https links to the services' own domains.
  var LINKS = {
    whatsappHacked: 'https://faq.whatsapp.com/1131652977717250',
    facebookHacked: 'https://www.facebook.com/hacked',
    instagramHacked: 'https://www.instagram.com/hacked',
    metaRecovery: 'https://www.meta.com/account-recovery-support/',
    googleRecovery: 'https://accounts.google.com/signin/recovery',
    googleSecurity: 'https://myaccount.google.com/security',
    tiktokSecurity: 'https://newsroom.tiktok.com/introducing-tiktok-security-checkup?lang=en',
    robloxSecurity: 'https://en.help.roblox.com/hc/articles/212459863',
    cnbs: 'https://www.cnbs.gob.hn/',
    dpi: 'https://tramites.diger.gob.hn/landingPage/DetalleTramite/89'
  };

  // first: steps to do in the next minutes. Each id maps to "ur.s.<id>" (title) and "ur.s.<id>.d" (detail).
  var SCENARIOS = [
    { id: 'password', emoji: '🔑',
      steps: ['changePass', 'reuse', 'sessions', 'twofa', 'codesNever', 'watch'],
      links: ['googleSecurity', 'metaRecovery'] },
    { id: 'money', emoji: '💳',
      steps: ['blockCard', 'callBank', 'claimNumber', 'evidence', 'reportDpi', 'cnbs', 'noRecovery'],
      links: ['cnbs', 'dpi'] },
    { id: 'whatsapp', emoji: '💬',
      steps: ['waReregister', 'waWarn', 'waTwoStep', 'waDevices', 'codesNever'],
      links: ['whatsappHacked'] },
    { id: 'social', emoji: '📸',
      steps: ['metaHacked', 'metaEmailUndo', 'changePass', 'sessions', 'warnFriends', 'twofa'],
      links: ['facebookHacked', 'instagramHacked', 'metaRecovery'] },
    { id: 'email', emoji: '📧',
      steps: ['googleRecover', 'changePass', 'emailRules', 'resetOthers', 'twofa'],
      links: ['googleRecovery', 'googleSecurity'] },
    { id: 'app', emoji: '📱',
      steps: ['offline', 'uninstall', 'accessibility', 'updateScan', 'changeFromOther', 'bankWatch'],
      links: [] },
    { id: 'threat', emoji: '🛑',
      steps: ['noPay', 'noReply', 'keepEvidence', 'tellAdult', 'report911', 'reportPlatform'],
      links: ['dpi'] }
  ];

  // Shown with every scenario: where to report in Honduras.
  var CONTACTS = [
    { id: 'emergency', phone: '911' },
    { id: 'dpi', phone: '2236-1200', link: 'dpi' },
    { id: 'bank', phone: null },
    { id: 'cnbs', phone: null, link: 'cnbs' }
  ];

  // Where each fact comes from (shown in Expert mode and in the README).
  var SOURCES = [
    { id: 'dpiPortal', url: 'https://tramites.diger.gob.hn/landingPage/DetalleTramite/89' },
    { id: 'dpiSteps', url: 'https://www.laprensa.hn/sanpedro/pasos-tarjetas-clonacion-dpi-estafas-IN31875148' },
    { id: 'cnbsFaq', url: 'https://cnbs.gob.hn/atencion-usuario-financiero/wp-content/uploads/2021/09/PREGUNTAS-FRECUENTES-VERSION-FINAL.pdf' },
    { id: 'cnbsRule', url: 'https://www.elheraldo.hn/economia/responsabilidad-transacciones-no-reconocidas-tarjetas-honduras-FN20964067' },
    { id: 'meta', url: 'https://www.meta.com/help/policies/539039418231124/' }
  ];
  var CHECKED = '2026-12';

  function find(id) {
    for (var i = 0; i < SCENARIOS.length; i++) if (SCENARIOS[i].id === id) return SCENARIOS[i];
    return null;
  }

  /** Progress of a checklist: done = set of step ids already ticked. */
  function progress(id, done) {
    var s = find(id);
    if (!s) return { done: 0, total: 0, next: null };
    var d = done || {};
    var count = 0, next = null;
    s.steps.forEach(function (step) { if (d[step]) count++; else if (next === null) next = step; });
    return { done: count, total: s.steps.length, next: next };
  }

  var api = { SCENARIOS: SCENARIOS, CONTACTS: CONTACTS, LINKS: LINKS, SOURCES: SOURCES, CHECKED: CHECKED,
    find: find, progress: progress };
  root.SworfishGuard = root.SworfishGuard || {};
  root.SworfishGuard.emergency = Object.freeze(api);
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
