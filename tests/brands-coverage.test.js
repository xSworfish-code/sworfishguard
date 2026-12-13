/*
 * Checks for the big list of official domains (js/brands.js):
 *  - every official domain is recognized as official and never as a copy of another brand
 *  - normal sites that are not on the list don't get false alarms
 *  - fakes of banks and services from many countries are caught
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const P = require('../js/phishing-detector.js');
const { BRANDS } = require('../js/brands.js');

const BAD = /^(lookalike|domainInSubdomain|brandIn|homograph|financeOnCheapTld)/;

test('the list covers many brands and countries', () => {
  assert.ok(BRANDS.length >= 200, 'at least 200 brands, got ' + BRANDS.length);
  const countries = new Set(BRANDS.map((b) => b.country).filter(Boolean));
  for (const c of ['HN', 'GT', 'SV', 'CR', 'PA', 'DO', 'MX', 'CO', 'PE', 'CL', 'AR', 'BR', 'EC', 'US', 'ES', 'GB']) {
    assert.ok(countries.has(c), 'missing country ' + c);
  }
});

test('brand data is well formed', () => {
  const names = new Set();
  for (const b of BRANDS) {
    assert.ok(!names.has(b.name), 'duplicate brand ' + b.name);
    names.add(b.name);
    assert.ok(b.keywords.length && b.domains.length, b.name);
    for (const k of b.keywords) assert.match(k, /^[a-z0-9]+$/, `${b.name} keyword "${k}" must be lowercase without accents`);
    for (const d of b.domains) assert.match(d, /^[a-z0-9-]+(\.[a-z0-9-]+)+$/, `${b.name} domain "${d}"`);
  }
});

test('every official domain is recognized as official, with no false alarm from another brand', () => {
  for (const b of BRANDS) {
    for (const d of b.domains) {
      for (const url of ['https://' + d + '/', 'https://www.' + d + '/login']) {
        const r = P.analyzeUrl(url);
        assert.equal(r.known, true, url + ' should be known');
        const bad = r.findings.filter((f) => BAD.test(f.id));
        assert.deepEqual(bad, [], url + ' flagged as a copy: ' + JSON.stringify(bad));
        assert.notEqual(r.level, 'high', url);
      }
    }
  }
});

test('normal sites that are not on the list get no alarm (and are "unknown", not "official")', () => {
  const normal = [
    'https://www.wikipedia.org', 'https://elheraldo.hn', 'https://www.laprensa.hn', 'https://unah.edu.hn',
    'https://stackoverflow.com/questions', 'https://www.nytimes.com', 'https://www.bbc.co.uk/news',
    'https://elpais.com', 'https://www.clarin.com', 'https://www.eltiempo.com', 'https://www.gob.mx',
    'https://www.w3schools.com', 'https://www.khanacademy.org', 'https://www.duolingo.com',
    'https://orangecounty.gov', 'https://www.purchase.com', 'https://www.targetedtherapy.org',
    'https://www.zoominfo.com', 'https://bookingpartner.example.org', 'https://www.ledgerwood.edu',
    'https://www.applebees.com', 'https://www.visitguatemala.com', 'https://www.correosdelecuador.example.ec',
    'https://www.nationwidechildrens.org', 'https://www.personalcapital.com', 'https://www.wisewords.org',
  ];
  for (const url of normal) {
    const r = P.analyzeUrl(url);
    assert.equal(r.level, 'low', url + ' -> ' + r.level + ' ' + JSON.stringify(r.findings));
    assert.equal(r.known, false, url);
  }
});

test('fakes of banks and services from many countries are caught', () => {
  const fakes = [
    'https://santander-es-verificar.com/login', 'https://bancolombia-personas.top/',
    'https://www.mercadolibre.com.mx-ofertas.shop/', 'https://chase.com.secure-login.xyz/',
    'https://nubank-app.click', 'https://banco-popular-seguro.top', 'https://wellsfarg0.com',
    'https://bancoagricola-sv.xyz', 'https://bncr-fi-cr.online/acceso', 'https://viabcp-pe.top',
    'https://bancoestado-cl.site/login', 'https://bizum-reembolso.com', 'https://agenciatributaria-devolucion.com',
    'https://usps-redelivery.top', 'https://royalmail-fee.click', 'https://dhl-paquete.xyz',
    'https://coinbase-wallet-verify.com', 'https://netflix-pago.info', 'https://microsoft365-login.shop',
    'https://mi-banco-online.xyz/acceso', 'https://banca-en-linea-segura.top',
  ];
  for (const url of fakes) {
    const r = P.analyzeUrl(url);
    assert.ok(r.level === 'high' || r.level === 'medium', url + ' -> ' + r.level + ' ' + JSON.stringify(r.findings));
    assert.equal(r.known, false, url);
  }
});
