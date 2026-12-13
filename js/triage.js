/*!
 * SworfishGuard — "Check anything" box
 *
 * People don't always know if what they have is a link, a scam message or an
 * email. This module looks at the pasted text and decides which tool should
 * check it. It only classifies; the real analysis is done by the other tools.
 *
 *   email    -> raw email headers (Received:, From:, Authentication-Results:...)
 *   url      -> one link with nothing else
 *   address  -> an email address alone (we check its domain like a link)
 *   phone    -> a phone number alone (we can't check numbers, we explain why)
 *   password -> one short word without spaces that is not a link
 *   message  -> anything else with words (SMS, WhatsApp, email body)
 *
 * SworfishGuard — github.com/xSworfish-code/sworfishguard — MIT License
 */
(function (root) {
  'use strict';

  var HEADER_NAMES = ['received', 'from', 'to', 'subject', 'date', 'return-path', 'authentication-results',
    'dkim-signature', 'message-id', 'reply-to', 'received-spf', 'arc-authentication-results', 'x-mailer',
    'mime-version', 'content-type', 'delivered-to', 'x-originating-ip'];
  // Headers that only appear in real raw headers, not in a copied email body.
  var TRANSPORT = ['received', 'return-path', 'authentication-results', 'dkim-signature', 'received-spf',
    'arc-authentication-results', 'delivered-to'];
  var MAX_PASSWORD = 128;

  function phishing() {
    if (root.SworfishGuard && root.SworfishGuard.phishing) return root.SworfishGuard.phishing;
    if (typeof require === 'function') return require('./phishing-detector.js');
    return null;
  }

  function headerCount(text) {
    var seen = {};
    text.split(/\r?\n/).forEach(function (line) {
      var m = /^([A-Za-z][A-Za-z0-9-]{1,40}):[ \t]/.exec(line);
      if (m && HEADER_NAMES.indexOf(m[1].toLowerCase()) !== -1) seen[m[1].toLowerCase()] = true;
    });
    var names = Object.keys(seen);
    return { total: names.length, transport: names.filter(function (n) { return TRANSPORT.indexOf(n) !== -1; }).length };
  }

  function isLink(token) {
    var P = phishing();
    var clean = token.replace(/[.,;:!?)\]]+$/, '');
    if (/^(https?:\/\/|www\.)/i.test(clean)) return true;
    if (!P) return false;
    var found = P.extractUrls(clean);
    return found.length === 1 && found[0] === clean;
  }

  /**
   * @param {string} input whatever the person pasted
   * @returns {{type:string, value:string, reason:string}}
   */
  function classify(input) {
    var text = String(input || '').replace(/^\s+|\s+$/g, '');
    if (!text) return { type: 'empty', value: '', reason: 'empty' };

    var h = headerCount(text);
    if (h.total >= 3 && h.transport >= 1) return { type: 'email', value: text, reason: 'headers' };

    if (!/\s/.test(text)) {
      var mail = /^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)$/.exec(text);
      if (mail && /[A-Za-z]{2,}$/.test(mail[1])) return { type: 'address', value: mail[1].toLowerCase(), reason: 'address' };
      if (isLink(text)) return { type: 'url', value: text, reason: 'link' };
      if (/^\+?[\d()-]{7,20}$/.test(text) && (text.match(/\d/g) || []).length >= 7) return { type: 'phone', value: text, reason: 'phone' };
      if (Array.from(text).length <= MAX_PASSWORD) return { type: 'password', value: text, reason: 'oneWord' };
      return { type: 'message', value: text, reason: 'long' };
    }

    // A link pasted with a space or line break around it still counts as a link.
    var parts = text.split(/\s+/);
    if (parts.length === 1 && isLink(parts[0])) return { type: 'url', value: parts[0], reason: 'link' };
    // A phone number written with spaces ("+504 9999 9999").
    if (/^\+?[\d\s()-]{7,24}$/.test(text) && (text.match(/\d/g) || []).length >= 7) return { type: 'phone', value: text, reason: 'phone' };
    return { type: 'message', value: text, reason: 'words' };
  }

  var api = { classify: classify, MAX_PASSWORD: MAX_PASSWORD };
  root.SworfishGuard = root.SworfishGuard || {};
  root.SworfishGuard.triage = Object.freeze(api);
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
