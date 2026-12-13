# Contributing

Thanks for wanting to help! This is a student project, so any help is welcome, from a scam example to a code fix. [Español abajo](#español).

## The easiest way to help

**Send a scam it didn't catch.** Open a [missed scam issue](../../issues/new?template=missed-scam.yml) and paste the message or link. Remove names, phone numbers, account numbers and codes first, because issues are public. Real messages from Honduras and Central America help the most.

## Other ways

- **Report a bug:** use the [bug report form](../../issues/new?template=bug-report.yml).
- **Add a bank or service:** official domains live in [`js/brands.js`](js/brands.js). Please include a link to where the domain is confirmed (the company's own site or app store page).
- **Fix a translation:** all text is in [`js/i18n.js`](js/i18n.js). Spanish and English must have the same keys (a test checks it).
- **Update the emergency guide:** contacts and links are in [`js/emergency.js`](js/emergency.js) and the steps are the `ur.` keys in `i18n.js`. Every phone number or rule needs a source (official site or a news report quoting the institution). Never add a bank phone number: the guide always says to use the number on the back of the card.
- **Security problems in the app:** please don't open a public issue. Follow [SECURITY.md](SECURITY.md).

## Working on the code

It's plain HTML, CSS and JavaScript with no build step and no dependencies.

```bash
npm test            # Node.js 22 or newer
npm run benchmark   # accuracy of the detectors
npm start           # serve the folder locally
```

A few rules the tests enforce:

- Never use `innerHTML`, `eval` or inline scripts/styles. Use `textContent` and create elements.
- No scripts, styles or fonts from other sites (the CSP blocks them anyway).
- `crypto.getRandomValues`, never `Math.random`.
- Outside links in the help tools must be `https://` and go to official sites.
- If you change a detector, run `npm run benchmark` and say in the pull request how the numbers changed.

When you add a new file in `js/`, also add it to `sw.js` so it works offline.

---

## Español

¡Gracias por querer ayudar! Es un proyecto de estudiante, así que toda ayuda cuenta.

- **Lo más fácil:** manda una estafa que no detectó en [este formulario](../../issues/new?template=missed-scam.yml). Borra nombres, números, cuentas y códigos antes, porque los reportes son públicos.
- **¿Algo no funciona?** Usa el [formulario de errores](../../issues/new?template=bug-report.yml).
- **Bancos y servicios:** los dominios oficiales están en `js/brands.js`. Agrega el enlace donde se confirma.
- **Guía de emergencia:** los contactos están en `js/emergency.js`. Todo número o regla necesita una fuente. Nunca se agregan números de bancos: la guía siempre dice usar el número que está atrás de la tarjeta.
- **Problemas de seguridad de la app:** no abras un reporte público; sigue [SECURITY.md](SECURITY.md).

Para el código: `npm test` (Node.js 22 o más nuevo). Nada de `innerHTML`, `eval`, scripts de otros sitios ni `Math.random`.
