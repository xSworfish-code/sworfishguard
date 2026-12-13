<div align="center">

<img src="icons/icon.svg" width="72" alt="SworfishGuard logo">

# SworfishGuard

**A free cybersecurity kit that checks scam messages, fake links, passwords, QR codes and emails, and helps you step by step if you already fell for one. Everything runs in your browser.**

[![Tests](https://github.com/xSworfish-code/sworfishguard/actions/workflows/tests.yml/badge.svg)](https://github.com/xSworfish-code/sworfishguard/actions/workflows/tests.yml)
[![CodeQL](https://github.com/xSworfish-code/sworfishguard/actions/workflows/codeql.yml/badge.svg)](https://github.com/xSworfish-code/sworfishguard/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-0075DE.svg)](LICENSE)
![Version](https://img.shields.io/badge/version-1.2.0-111)
![Languages](https://img.shields.io/badge/idioma-español%20%7C%20English-555)

**[Open the live app →](https://xsworfish-code.github.io/sworfishguard/)** · [Leer en español](#español) · [Report a problem](../../issues/new/choose)

<img src="docs/screenshots/demo.gif" width="760" alt="Pasting a fake 'new number' WhatsApp message into SworfishGuard: it detects it is a message, marks the suspicious phrases and says it is a family scam">

</div>

## Why I made this

In Honduras almost everyone I know has received a fake message: "your BAC account was blocked", "mom, this is my new number", "your package is held at customs, pay L 35". Most people don't have a way to check them, and when someone falls for one they don't know what to do next.

I'm a high school student from Honduras and I want to study computer science and specialize in cybersecurity. I built SworfishGuard to have one place where anyone (my family, my classmates, me) can paste something weird and get a clear answer, in Spanish, without sending their data to anyone.

**Who it's for:** regular people who use WhatsApp, Facebook and online banking, and students who want to learn how these attacks work. Basic mode explains everything in simple words; Expert mode shows the math and the raw data.

## Contents

- [Screenshots](#screenshots)
- [What it can do](#what-it-can-do)
- [How to use it](#how-to-use-it)
- [How accurate is it](#how-accurate-is-it)
- [Which sites it knows (and what it can't detect)](#which-sites-it-knows-and-what-it-cant-detect)
- [Where the Honduras information comes from](#where-the-honduras-information-comes-from)
- [Privacy and security](#privacy-and-security)
- [Running it and project structure](#running-it-and-project-structure)
- [What I want to add](#what-i-want-to-add)
- [Getting help and contributing](#getting-help-and-contributing)
- [How I made it](#how-i-made-it)
- [Credits and license](#credits-and-license)
- [Español](#español)

## Screenshots

| Paste anything on the home page | It detects a bank scam message |
|---|---|
| <img src="docs/screenshots/hero.png" alt="Home page with the check-anything box"> | <img src="docs/screenshots/scam-message.png" alt="Scam message checker marking a fake Banco Atlántida message as a probable scam"> |
| **It shows the real owner of a link** | **It thinks like a password cracker** |
| <img src="docs/screenshots/fake-link.png" alt="Link checker showing that bancatlan.hn.verificar-cuenta.top really belongs to verificar-cuenta.top"> | <img src="docs/screenshots/password.png" alt="Password analyzer splitting Honduras2024! into pieces"> |
| **Step-by-step help if you already fell for it** | **Turn on 2-step verification app by app** |
| <img src="docs/screenshots/urgent-help.png" alt="Emergency guide with the steps to follow after giving card details"> | <img src="docs/screenshots/protect-accounts.png" alt="Account protection checklist with WhatsApp tasks"> |

<p align="center">
  <img src="docs/screenshots/mobile-dark-home.png" width="260" alt="Home page on a phone in dark mode">
  &nbsp;&nbsp;
  <img src="docs/screenshots/mobile-dark-result.png" width="260" alt="Scam result on a phone in dark mode">
</p>

## What it can do

**Start here**
- **Check anything box (new in 1.2):** paste a link, a message, an email's headers or a password on the home page. It figures out what it is and sends it to the right tool. If it guessed wrong, one click checks it as something else. Phone numbers get an explanation of why no website can tell you who owns a number.

**If something already happened**
- **I fell for it / I got hacked (new in 1.2):** pick what happened (gave a password or a code, gave card details or sent money, WhatsApp stolen, Facebook or Instagram hacked, email hacked, installed a strange app, being threatened) and follow a checklist in order: first what stops the damage, then evidence and reporting, then prevention. It includes where to get help in Honduras (911, DPI, your bank, CNBS) with the sources. Nothing you tick is saved.

**Check messages, links, QR codes and emails**
- **Message checker:** marks the suspicious phrases inside the message, says what type of scam it looks like (family "new number", stolen WhatsApp code, fake parcel, fake job, fake bank...) and what to do. It understands tricks like "c0dig0" or "p.i.n." and Honduran ways of writing ("sos vos", "ocupo", "pisto").
- **Link checker:** looks at a link without opening it, splits it into parts so you see the real domain, and warns about fake bank domains, typos, letters from other alphabets, shorteners and risky endings. It knows the official sites of 232 banks, stores, social networks, shipping companies and governments from Latin America, the US, Europe and worldwide (new in 1.2). If a site isn't on its list it says **"I don't know this site"** instead of pretending it's safe.
- **QR code checker:** reads a QR from a photo, a screenshot or the camera and shows what's inside before you open it (links, Wi-Fi networks, payments, 2FA setup codes, contacts).
- **Email checker:** paste an email's headers and see if it passed SPF, DKIM and DMARC, and whether the sender name, the "reply to" address or the domain don't match.

**Passwords**
- **Password analyzer:** splits the password into the pieces an attacker would try (leaked passwords, Spanish and English words, names, Honduran words like "catracho" or "olimpia", years, dates, keyboard rows, "a→4" swaps...) and shows how many guesses each piece costs.
- **Breach checker:** tells you if a password appeared in a real data breach using [Have I Been Pwned](https://haveibeenpwned.com/Passwords). Only the first 5 characters of its SHA-1 hash leave your browser.
- **Generator:** passphrases from big word lists (4,096 Spanish words or the EFF's 7,776 English words), random passwords, and PINs that skip the predictable ones (1234, years, dates, 2580...).

**Protect myself**
- **Protect my accounts (new in 1.2):** for Gmail, WhatsApp, Facebook, Instagram, TikTok and Roblox, three tasks each: turn on 2-step verification, have a way to recover the account, and close unknown sessions. It tells you where each option is, links to the official help, and recommends what to do next (email first, because it can reset all your other accounts).
- **Personal checkup:** 12 questions about your habits and a list of what to fix first.

**Files and photos**
- **Photo metadata:** shows if a photo has the GPS location, the phone model or the date, and gives you a clean copy without re-compressing it.
- **File fingerprint:** checks that a downloaded file wasn't modified by comparing its SHA-256.

**Learn**
- **Real or scam? quiz:** 14 practice cases with explanations.
- **Glossary:** security words explained in a simple way and in a technical way.

It's in Spanish and English, has light and dark mode, and you can install it on your phone like an app. It works without internet (except the breach check).

## How to use it

**If you just want to use it:**

1. Open **[xsworfish-code.github.io/sworfishguard](https://xsworfish-code.github.io/sworfishguard/)** on your phone or computer.
2. Copy the message, link or email you're not sure about and paste it in the big box. Press **Revisar** (Check).
3. Read the result and the "what to do" advice. If you already clicked or paid, press **🆘 Ya caí / me hackearon** and follow the steps.

To have it like an app: on Android open the browser menu and choose "Install app" or "Add to Home screen"; on iPhone use Share → "Add to Home Screen".

**If you're a developer:** see [Running it](#running-it-and-project-structure).

## How accurate is it

I wanted to know if my changes really made the detectors better, so I wrote a test set: 81 messages (scams and normal ones, including tricky cases like real bank codes or friends talking about money), 50 passwords and 20 links. `npm run benchmark` measures it.

I also wrote a second, separate set of 30 messages and 20 passwords **before** changing the code and didn't use it to adjust anything, because adjusting rules to the same examples you measure with gives numbers that look better than reality. That second set is the honest result:

| | Version 1.0 | Version 1.1 |
|---|---|---|
| Messages, unseen set | 70% | **90%** |
| Passwords, unseen set | 65% | **100%** |
| Messages, main set (false alarms) | 80.5% (5 false alarms) | 100% (0) |
| Passwords, main set | 84% | 100% |
| Links, main set | 95% | 100% |

The main set was used while improving the rules, so its 100% is expected. The tests fail if accuracy on it ever drops below 95%. These are still my own examples, not a scientific study, and scammers keep inventing new messages. Version 1.2 didn't change the detectors, so these numbers still apply.

**Limitations:** the checkers use rules, so they can make mistakes. A link with no warnings isn't guaranteed to be safe; if you're not sure, type the official address yourself. The photo cleaner reads JPEG and PNG; other formats (like HEIC) get a re-saved JPEG copy instead. App menus change often, so the account checklist always links to the official help page too.

## Which sites it knows (and what it can't detect)

The link, message and email checkers know the **official domains of 232 brands** (new in 1.2; version 1.1 knew 36, mostly from Honduras):

| Region | Examples |
|---|---|
| Honduras | Banco Atlántida, BAC, Ficohsa, Banpaís, Occidente, Davivienda, LAFISE, Tigo, Claro, SAR, RNP, ENEE, Honducor |
| Central America and the Caribbean | Banrural, Banco Industrial, BAM, Banco Agrícola, Cuscatlán, Banco Nacional (CR), Banco General, Banistmo, Banreservas, Popular Dominicano |
| Mexico | BBVA, Banamex, Santander, Banorte, HSBC, BanCoppel, Banco Azteca, SAT, IMSS, Telcel, Estafeta |
| South America | Bancolombia, Nequi, Daviplata, BCP, Interbank, Yape, Banco de Chile, BancoEstado, Banco Nación, Galicia, Pichincha, Nubank, Mercado Libre, Mercado Pago |
| United States | Chase, Bank of America, Wells Fargo, Citi, Capital One, Zelle, Venmo, Cash App, IRS, USPS, AT&T, Verizon, Walmart |
| Europe | CaixaBank, Sabadell, ING, Bizum, Agencia Tributaria, Correos, NatWest, Barclays, Royal Mail, Revolut, Deutsche Bank, La Poste, Poste Italiane |
| Worldwide | Google, Microsoft, Apple, Amazon, PayPal, Visa, Mastercard, Facebook, Instagram, WhatsApp, TikTok, Netflix, Steam, Roblox, Binance, Coinbase, DHL, FedEx, UPS |

The full list, with notes on where each group was confirmed, is in [`js/brands.js`](js/brands.js). Bank domains come from each country's "Top Banking Websites" ranking on Semrush (the real domains people visit), plus the Chilean regulator's own list for Chile. The list of risky domain endings comes from the Interisle *Phishing Landscape 2025* report and from Spamhaus.

It can also catch fakes of banks that are **not** on the list: a domain with words like "banco", "bank", "wallet" or "crédito" on a cheap ending (.top, .xyz, .shop...) is marked as dangerous, because real banks don't use those endings.

**What it can't detect.** No list can have every website in the world:

- A site that isn't on the list and has no known tricks shows as **"I don't know this site"**, never as "safe". That's on purpose.
- A fake page on a brand-new domain with a normal ending (like `.com`) and no brand name in it can pass without warnings.
- It checks the link, not the page. It doesn't open the site, so it can't see what the page asks for.
- Scammers register new domains every day, and companies sometimes change theirs.

If you're not sure, type the official address yourself or use the company's app.

<img src="docs/screenshots/unknown-site.png" width="640" alt="The link checker saying I don't know this site for a link that is not on its list">

## Where the Honduras information comes from

**Honduran banks and services:**

| Brand | Official domain |
|---|---|
| Banco Atlántida | `bancatlan.hn` |
| BAC Credomatic | `baccredomatic.com` |
| Ficohsa | `ficohsa.hn`, `ficohsa.com` |
| Banpaís | `banpais.hn`, `corporacionbi.com` |
| Banco de Occidente | `bancocci.hn` |
| Davivienda Honduras | `davivienda.com.hn` |
| Tigo / Claro | `tigo.com.hn`, `claro.com.hn` |
| Honducor | `honducor.gob.hn` |
| Banco LAFISE | `lafise.com` |
| SAR (taxes) | `sar.gob.hn` |
| RNP (ID cards) | `rnp.hn` |
| ENEE (electricity) | `enee.hn` |

They were checked in October and November 2026; [`js/brands.js`](js/brands.js) has a note with where I confirmed each one.

**Emergency guide** (checked in December 2026):

| What it says | Source |
|---|---|
| DPI takes reports 24/7 in its offices across the country, phone 2236-1200 | [Government services portal: Denuncia presencial en DPI](https://tramites.diger.gob.hn/landingPage/DetalleTramite/89) |
| Block the card, claim with the bank, report to the DPI with evidence, do it fast because camera footage gets erased | [La Prensa, Sep 1 2026: steps the DPI recommends](https://www.laprensa.hn/sanpedro/pasos-tarjetas-clonacion-dpi-estafas-IN31875148) |
| Claim with the bank first and keep the claim number; credit card charges within 30 business days after the statement; then the CNBS if the answer isn't good | [CNBS financial user FAQ (PDF)](https://cnbs.gob.hn/atencion-usuario-financiero/wp-content/uploads/2021/09/PREGUNTAS-FRECUENTES-VERSION-FINAL.pdf) |
| Rules about who pays for unrecognized card transactions | [El Heraldo, Aug 19 2024: CNBS resolution 500/18-07-2024](https://www.elheraldo.hn/economia/responsabilidad-transacciones-no-reconocidas-tarjetas-honduras-FN20964067) |
| facebook.com/hacked, instagram.com/hacked and the "undo email change" link | [Meta: if your account was hacked](https://www.meta.com/help/policies/539039418231124/) |

The guide never gives a bank phone number on purpose: it always says to call the number on the back of your card, because fake "bank numbers" are part of many scams.

**Account checklist:** menu paths from the official help of [Google](https://support.google.com/accounts/answer/185839), [Meta](https://www.meta.com/help/policies/539039418231124/), [WhatsApp](https://faq.whatsapp.com/1131652977717250), [TikTok](https://newsroom.tiktok.com/introducing-tiktok-security-checkup?lang=en) and [Roblox](https://en.help.roblox.com/hc/articles/212459863).

## Privacy and security

- No server, no cookies, no analytics. The fonts are inside the repo, so the page doesn't load anything from other sites.
- How the breach check keeps the password private:

```
password  ──SHA-1──▶  5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
                      └─┬─┘ └───────────────┬────────────────┘
                     sent to API      stays in your browser
```

- Text you type is always shown as plain text, never as HTML, and the page has a strict Content Security Policy with Trusted Types so the browser blocks code injection.
- If you paste a password in the check-anything box, it's moved to the password field and the box is cleared right away. Password fields clear themselves after 5 minutes without activity.
- The emergency checklist is never saved. The account checklist is only saved on your device if you tick "remember".
- The camera is only used to read QR codes, nothing is recorded, and it turns off as soon as it finds a code.
- The QR library ([jsQR](https://github.com/cozmo/jsQR)) is copied into the repo and a test checks its SHA-256.
- GitHub runs the tests and a CodeQL security scan on every push. A test also checks my own code for dangerous things like `innerHTML` or `eval`, and another one checks that every outside link in the help tools goes to an official site over HTTPS.

More details in [SECURITY.md](SECURITY.md).

## Running it and project structure

It's plain HTML, CSS and JavaScript with no build step. Open `index.html` in your browser, or serve the folder:

```bash
npm start           # serves the folder (npx serve)
npm test            # 122 tests, Node.js 22 or newer
npm run benchmark   # accuracy of the detectors
```

```
sworfishguard/
├── index.html                 # UI (Notion-inspired design)
├── css/styles.css             # Design tokens, light/dark, responsive
├── fonts/                     # Inter + Source Serif 4 (SIL OFL), self-hosted
├── js/
│   ├── triage.js              # Check-anything box: decides which tool to use
│   ├── emergency.js           # "I fell for it" scenarios, Honduras contacts, sources
│   ├── accounts.js            # "Protect my accounts" checklist and score
│   ├── password-analyzer.js   # Attacker-style estimate: matching + dynamic programming
│   ├── dictionaries.js        # Leaked passwords, words, names, Honduras list (generated)
│   ├── breach-check.js        # HIBP range API (k-anonymity)
│   ├── generator.js           # Passwords, passphrases and PINs
│   ├── wordlists.js           # 4096 Spanish / 7776 English words (generated)
│   ├── phishing-detector.js   # URL heuristics, punycode, homographs
│   ├── scam-detector.js       # Scam message heuristics
│   ├── brands.js              # Verified official domains, risky TLDs
│   ├── qr-scanner.js          # What a QR code contains (link, Wi-Fi, payment...)
│   ├── email-headers.js       # SPF / DKIM / DMARC and sender checks
│   ├── metadata.js            # EXIF/GPS reader and cleaner (JPEG, PNG)
│   ├── quiz.js                # "Real or scam?" cases
│   ├── vendor/jsQR.js         # QR decoder (Apache-2.0), pinned by hash
│   ├── file-hash.js           # SHA-256 / SHA-1 / SHA-512
│   ├── checkup.js             # Personal security checkup
│   ├── glossary.js            # Terms in two levels
│   ├── i18n.js                # Spanish / English strings
│   └── app.js                 # UI wiring
├── sw.js, manifest.webmanifest, icons/   # Offline mode / installable app
├── docs/                      # Screenshots, demo GIF and social preview
├── tools/build-dictionaries.py  # Builds the dictionaries from open data
├── tests/                     # node:test, incl. security and accuracy
├── .github/                   # Workflows, issue templates, Dependabot
└── .well-known/security.txt   # How to report vulnerabilities (RFC 9116)
```

## What I want to add

- [x] Offline mode (PWA)
- [x] QR code checker
- [x] Email header analyzer (SPF / DKIM / DMARC)
- [x] Check-anything box, emergency guide and account checklist (1.2)
- [ ] More banks and services from Central America
- [ ] Read QR codes and links inside PDF files
- [ ] More quiz cases, based on real messages people send me

## Getting help and contributing

- **Found a scam message it didn't catch?** [Send it here](../../issues/new?template=missed-scam.yml) (remove your personal data first). Real examples are the best way to improve the detector.
- **Something doesn't work?** [Report a bug](../../issues/new?template=bug-report.yml).
- **Found a security problem in the app itself?** Please don't open a public issue; follow [SECURITY.md](SECURITY.md).
- Want to help with code or translations? Read [CONTRIBUTING.md](CONTRIBUTING.md).

## How I made it

I used AI (Claude) as support while building this. It helped me write and review the code, search and check the sources for the Honduras information, and explained the security concepts behind each tool, like entropy, hashing and k-anonymity. I'm using the project to learn those ideas properly, and I'll keep improving it as I understand more.

## Credits and license

Made by Asaf Rojas (Sworfish Tech), Honduras. MIT License, see [LICENSE](LICENSE). Changes for each version are in [CHANGELOG.md](CHANGELOG.md).

Breach data from [Have I Been Pwned](https://haveibeenpwned.com) by Troy Hunt. The password analyzer follows the method of zxcvbn (Daniel Lowe Wheeler, USENIX Security 2016), written from scratch. Dictionaries and word lists come from open data; see [THIRD_PARTY.md](THIRD_PARTY.md). QR decoding with [jsQR](https://github.com/cozmo/jsQR) by Cosmo Wolfe (Apache License 2.0). Fonts: Inter and Source Serif 4 (SIL Open Font License).

---

## Español

**SworfishGuard es un kit de ciberseguridad gratis que revisa mensajes de estafa, links falsos, contraseñas, códigos QR y correos, y te ayuda paso a paso si ya caíste. Todo funciona dentro de tu navegador: no se envía nada a ningún servidor.**

**[Abrir la app →](https://xsworfish-code.github.io/sworfishguard/)**

### Por qué lo hice

En Honduras casi todos conocemos a alguien que recibió un mensaje falso: "su cuenta de BAC fue bloqueada", "mami, este es mi número nuevo", "su paquete está retenido, pague L 35". Mucha gente no tiene cómo revisarlos, y cuando alguien cae, no sabe qué hacer después.

Soy estudiante de colegio en Honduras y quiero estudiar computación con especialidad en ciberseguridad. Hice SworfishGuard para tener un solo lugar donde cualquier persona (mi familia, mis compañeros, yo) pueda pegar algo raro y recibir una respuesta clara, en español, sin entregar sus datos a nadie.

### Cómo usarlo

1. Entra a **[xsworfish-code.github.io/sworfishguard](https://xsworfish-code.github.io/sworfishguard/)** desde el teléfono o la computadora.
2. Copia el mensaje, link o correo que te parece raro, pégalo en la caja grande y presiona **Revisar**.
3. Lee el resultado y lo que te recomienda hacer. Si ya hiciste clic o pagaste, presiona **🆘 Ya caí / me hackearon** y sigue los pasos.

Para tenerlo como app: en Android, menú del navegador → "Instalar app" o "Agregar a la pantalla principal"; en iPhone, Compartir → "Agregar a inicio".

### Lo que tiene

- **Caja "revisar cualquier cosa" (nuevo en 1.2):** pegas lo que sea y detecta si es un link, un mensaje, un correo o una contraseña, y lo manda a la herramienta correcta.
- **Ya caí / me hackearon (nuevo en 1.2):** eliges qué pasó (diste tu contraseña o un código, diste datos de tu tarjeta o mandaste dinero, te robaron el WhatsApp, te hackearon Facebook, Instagram o el correo, instalaste una app rara, te están amenazando) y sigues una lista en orden. Incluye dónde pedir ayuda en Honduras (911, DPI, tu banco y la CNBS) con sus fuentes. Nada de lo que marques se guarda.
- **Proteger mis cuentas (nuevo en 1.2):** para Gmail, WhatsApp, Facebook, Instagram, TikTok y Roblox te dice dónde activar la verificación en 2 pasos, cómo asegurarte de poder recuperar la cuenta y cómo cerrar sesiones desconocidas, con el enlace a la ayuda oficial.
- **Revisor de mensajes:** marca las frases sospechosas, te dice qué tipo de estafa parece y qué hacer. Entiende trucos como "c0dig0" o "p.i.n." y cómo escribimos en Honduras.
- **Revisor de links:** conoce los sitios oficiales de 232 bancos, tiendas, redes, servicios de envío y gobiernos de Latinoamérica, Estados Unidos, Europa y del mundo, y detecta copias, letras de otros alfabetos y acortadores. Si un sitio no está en su lista, dice **"No conozco este sitio"** en vez de decir que es seguro. No lo detecta todo: un sitio falso nuevo, con terminación normal y sin nombre de marca, puede pasar sin alertas.
- **Revisor de códigos QR:** lee el QR de una foto, captura o la cámara y te dice a dónde lleva antes de abrirlo.
- **Revisor de correos:** pegas los encabezados y te dice si pasó SPF, DKIM y DMARC y si el remitente no cuadra.
- **Analizador de contraseñas, revisión de filtraciones y generador** de frases, contraseñas y PINs.
- **Metadatos de fotos, huella digital de archivos, chequeo personal, quiz "¿Real o fraude?" y glosario.**

Medí la precisión con mensajes y contraseñas que no usé para ajustar las reglas: los mensajes pasaron de 70 % a 90 % de aciertos y las contraseñas de 65 % a 100 % (detalles en "How accurate is it").

### Cómo lo hice

Usé IA (Claude) como apoyo: me ayudó a escribir y revisar el código, a buscar y comprobar las fuentes de la información de Honduras, y me explicó los conceptos de seguridad de cada herramienta. Estoy usando el proyecto para aprender esas ideas bien y lo voy a seguir mejorando.

### Ayuda

¿Te llegó una estafa que no detectó? [Mándala aquí](../../issues/new?template=missed-scam.yml) (borra tus datos personales antes). ¿Algo no funciona? [Reporta el error](../../issues/new?template=bug-report.yml).
