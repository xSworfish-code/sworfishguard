/*!
 * SworfishGuard — Brand & threat data used by the phishing and scam detectors.
 *
 * Every "domains" entry is the brand's REAL official registered domain.
 * Honduran entries were verified in October 2026 against the brands' own
 * websites, Wikipedia infoboxes and app-store listings:
 *   - Banco Atlántida  -> bancatlan.hn            (www.bancatlan.hn, app.bancatlan.hn)
 *   - BAC Credomatic   -> baccredomatic.com       (www.baccredomatic.com/es-hn)
 *   - Ficohsa          -> ficohsa.hn, ficohsa.com (www.ficohsa.hn, ficohsa.com/hn/interbanca)
 *   - Banpaís          -> banpais.hn, corporacionbi.com (www.banpais.hn; owned by Banco Industrial)
 *   - Banco de Occidente -> bancocci.hn           (Wikipedia: Banco de Occidente (Honduras))
 *   - Davivienda Honduras -> davivienda.com.hn    (Wikipedia: Banco Davivienda Honduras)
 *   - Tigo Honduras    -> tigo.com.hn
 *   - Claro Honduras   -> claro.com.hn
 *   - Honducor (Correos de Honduras) -> honducor.gob.hn
 * Added in November 2026 (v1.1.0):
 *   - Banco LAFISE     -> lafise.com              (developer site of its App Store app "LAFISE Bancanet")
 *   - SAR (taxes)      -> sar.gob.hn              (the SAR's own published documents)
 *   - RNP (ID cards)   -> rnp.hn                  (developer of its App Store app "SIN RNP": app.rnp.hn)
 *   - ENEE (power)     -> enee.hn                 (Wikipedia: Empresa Nacional de Energía Eléctrica)
 *
 * Added in December 2026 (v1.2.0), so it works outside Honduras too:
 *   - Banks of GT, SV, PA, MX, CO, PE, CL, AR, EC, DO, US, ES and GB: the
 *     "Top Banking Websites" ranking of each country on Semrush
 *     (semrush.com/trending-websites/<country>/banking, Oct-Dec 2026), which
 *     lists the real domains people visit. Chile was also checked against the
 *     regulator's own list (CMF Chile, "¿Cómo tomo contacto con mi banco en una
 *     emergencia?"). Costa Rica: Semrush (bncr.fi.cr) and Wikipedia (bancobcr.com).
 *     Bancolombia: its own site (bancolombia.com).
 *   - Global companies (Google, Microsoft, Amazon, PayPal...), governments
 *     (irs.gov, sat.gob.mx, agenciatributaria.gob.es...) and shipping companies:
 *     the domains they use on their own sites and apps.
 *   - Brands whose name is an everyday word (Orange, Target, Zoom, Booking,
 *     Wise...) are marked wordOnly: their name only counts as a whole word, so
 *     sites like "orangecounty.gov" are not taken for them.
 *   This list will never be complete. A domain that isn't here is reported
 *   as "unknown", never as safe.
 *
 * Risky TLDs combine the Interisle "Phishing Landscape 2025" report (top
 * phishing scores: .xin, .bond, .help, .win, .cfd), Spamhaus domain reputation
 * updates (.top called out as an abuse hotspot) and TLDs long known for free
 * or very cheap abusive registrations.
 *
 * To add a brand: copy an entry, list its keywords (lowercase, no accents)
 * and its official domains. Keywords shorter than 6 characters only match a
 * whole word inside the domain (so "tigo" does not match "contigo").
 *
 * SworfishGuard — github.com/xSworfish-code/sworfishguard — MIT License
 */
(function (root) {
  'use strict';

  var BRANDS = [
    // ============================ HONDURAS ===================================
    // banks
    { name: 'Banco Atlántida', category: 'bank', country: 'HN', keywords: ['bancatlan', 'atlantida', 'bancoatlantida'], domains: ['bancatlan.hn', 'bancoatlantida.com.sv'] },
    { name: 'BAC Credomatic', category: 'bank', country: 'HN', keywords: ['baccredomatic', 'credomatic', 'bachonduras', 'bac', 'sucursalelectronica'], domains: ['baccredomatic.com', 'sucursalelectronica.com'] },
    { name: 'Ficohsa', category: 'bank', country: 'HN', keywords: ['ficohsa'], domains: ['ficohsa.hn', 'ficohsa.com'] },
    { name: 'Banpaís', category: 'bank', country: 'HN', keywords: ['banpais'], domains: ['banpais.hn', 'corporacionbi.com'] },
    { name: 'Banco de Occidente', category: 'bank', country: 'HN', keywords: ['bancocci', 'bancodeoccidente'], domains: ['bancocci.hn'] },
    { name: 'Davivienda', category: 'bank', country: 'HN', keywords: ['davivienda'], domains: ['davivienda.com.hn', 'davivienda.com', 'davivienda.com.sv'] },
    { name: 'Banco LAFISE', category: 'bank', country: 'HN', keywords: ['lafise', 'bancanet'], domains: ['lafise.com'] },
    // government & public services
    { name: 'SAR', category: 'government', country: 'HN', keywords: ['sar', 'sarhonduras'], domains: ['sar.gob.hn'] },
    { name: 'RNP', category: 'government', country: 'HN', keywords: ['rnp', 'registronacional'], domains: ['rnp.hn'] },
    { name: 'ENEE', category: 'utility', country: 'HN', keywords: ['enee'], domains: ['enee.hn'] },
    // telecom, mail
    { name: 'Tigo', category: 'telecom', country: 'HN', keywords: ['tigo', 'tigomoney', 'mitigo'], domains: ['tigo.com.hn', 'tigo.com', 'tigomoney.com', 'tigo.com.gt', 'tigo.com.sv', 'tigo.com.co', 'tigo.com.pa'] },
    { name: 'Claro', category: 'telecom', country: 'HN', keywords: ['claro', 'miclaro'], domains: ['claro.com.hn', 'claro.com', 'claro.com.gt', 'claro.com.sv', 'claro.com.ni', 'claro.cr', 'claro.com.pa', 'claro.com.do', 'claro.com.co', 'claro.com.pe', 'claro.com.ar', 'claro.cl', 'claro.com.br'], wordOnly: true },
    { name: 'Honducor', category: 'shipping', country: 'HN', keywords: ['honducor', 'correoshonduras'], domains: ['honducor.gob.hn'] },

    // ============================ CENTRAL AMERICA ============================
    // Guatemala
    { name: 'Banrural', category: 'bank', country: 'GT', keywords: ['banrural'], domains: ['banrural.com.gt'] },
    { name: 'Banco Industrial', category: 'bank', country: 'GT', keywords: ['bancoindustrial', 'bienlinea'], domains: ['bi.com.gt', 'corporacionbi.com'] },
    { name: 'Banco G&T Continental', category: 'bank', country: 'GT', keywords: ['gtcontinental', 'bancogt'], domains: ['gtc.com.gt'] },
    { name: 'BAM', category: 'bank', country: 'GT', keywords: ['bam', 'bancoagromercantil'], domains: ['bam.com.gt'] },
    { name: 'Banco Promerica', category: 'bank', country: 'GT', keywords: ['promerica', 'bancopromerica'], domains: ['bancopromerica.com.gt', 'promerica.com.sv'] },
    { name: 'Interbanco', category: 'bank', country: 'GT', keywords: ['interbanco'], domains: ['interbanco.com.gt'] },
    { name: 'SAT Guatemala', category: 'government', country: 'GT', keywords: ['satgt', 'portalsat'], domains: ['sat.gob.gt'] },
    // El Salvador
    { name: 'Banco Agrícola', category: 'bank', country: 'SV', keywords: ['bancoagricola', 'agricola'], domains: ['bancoagricola.com'] },
    { name: 'Banco Cuscatlán', category: 'bank', country: 'SV', keywords: ['cuscatlan', 'bancocuscatlan'], domains: ['bancocuscatlan.com'] },
    { name: 'Banco Hipotecario', category: 'bank', country: 'SV', keywords: ['bancohipotecario'], domains: ['bancohipotecario.com.sv'] },
    // Costa Rica
    { name: 'Banco Nacional de Costa Rica', category: 'bank', country: 'CR', keywords: ['bncr', 'bnonline', 'bancanacional'], domains: ['bncr.fi.cr', 'bnonline.fi.cr'] },
    { name: 'Banco de Costa Rica', category: 'bank', country: 'CR', keywords: ['bancobcr', 'bcr'], domains: ['bancobcr.com'] },
    // Panamá
    { name: 'Banco General', category: 'bank', country: 'PA', keywords: ['bgeneral', 'bancogeneral'], domains: ['bgeneral.com'] },
    { name: 'Banistmo', category: 'bank', country: 'PA', keywords: ['banistmo'], domains: ['banistmo.com'] },
    { name: 'Banco Nacional de Panamá', category: 'bank', country: 'PA', keywords: ['banconal'], domains: ['banconal.com.pa'] },
    { name: 'Caja de Ahorros', category: 'bank', country: 'PA', keywords: ['cajadeahorros'], domains: ['cajadeahorros.com.pa'] },
    { name: 'Global Bank', category: 'bank', country: 'PA', keywords: ['globalbank'], domains: ['globalbank.com.pa'] },
    { name: 'Banesco', category: 'bank', country: 'PA', keywords: ['banesco'], domains: ['banesco.com.pa', 'banesco.com'] },
    // República Dominicana
    { name: 'Banreservas', category: 'bank', country: 'DO', keywords: ['banreservas'], domains: ['banreservas.com', 'banreservas.com.do'] },
    { name: 'Banco Popular Dominicano', category: 'bank', country: 'DO', keywords: ['popularenlinea', 'bancopopular', 'bpd'], domains: ['popularenlinea.com', 'bpd.com.do'] },
    { name: 'Banco BHD', category: 'bank', country: 'DO', keywords: ['bhd', 'bancobhd'], domains: ['bhd.com.do'] },
    { name: 'Banco Santa Cruz', category: 'bank', country: 'DO', keywords: ['bancosantacruz', 'bsc', 'bscenlinea'], domains: ['bsc.com.do', 'bscenlinea.com.do'] },
    { name: 'APAP', category: 'bank', country: 'DO', keywords: ['apap'], domains: ['apap.com.do'] },

    // ============================ MÉXICO =====================================
    { name: 'BBVA', category: 'bank', country: 'MX', keywords: ['bbva', 'bbvanet', 'bancomer'], domains: ['bbva.mx', 'bbvanet.com.mx', 'bbva.com', 'bbva.es', 'bbva.pe', 'bbva.com.co', 'bbva.com.ar', 'bbva.com.uy', 'bbvanetcash.pe'] },
    { name: 'Banamex', category: 'bank', country: 'MX', keywords: ['banamex', 'citibanamex'], domains: ['banamex.com'] },
    { name: 'Santander', category: 'bank', country: 'MX', keywords: ['santander'], domains: ['santander.com.mx', 'santander.com', 'bancosantander.es', 'gruposantander.es', 'santander.cl', 'santander.com.ar', 'santander.co.uk', 'santanderbank.com', 'santander.com.br', 'santander.pt', 'santander.de', 'openbank.es'] },
    { name: 'Banorte', category: 'bank', country: 'MX', keywords: ['banorte'], domains: ['banorte.com'] },
    { name: 'HSBC', category: 'bank', country: 'MX', keywords: ['hsbc'], domains: ['hsbc.com.mx', 'hsbc.com', 'hsbc.co.uk', 'hsbc.cl'] },
    { name: 'BanCoppel', category: 'bank', country: 'MX', keywords: ['bancoppel', 'coppel'], domains: ['bancoppel.com', 'coppel.com'] },
    { name: 'Banco Azteca', category: 'bank', country: 'MX', keywords: ['bancoazteca'], domains: ['bancoazteca.com.mx'] },
    { name: 'Banxico', category: 'government', country: 'MX', keywords: ['banxico'], domains: ['banxico.org.mx'] },
    { name: 'SAT México', category: 'government', country: 'MX', keywords: ['sat', 'satmx'], domains: ['sat.gob.mx'] },
    { name: 'IMSS', category: 'government', country: 'MX', keywords: ['imss'], domains: ['imss.gob.mx'] },
    { name: 'Infonavit', category: 'government', country: 'MX', keywords: ['infonavit'], domains: ['infonavit.org.mx'] },
    { name: 'Telcel', category: 'telecom', country: 'MX', keywords: ['telcel', 'mitelcel'], domains: ['telcel.com', 'mitelcel.com'] },
    { name: 'Klar', category: 'bank', country: 'MX', keywords: ['klar'], domains: ['klar.mx'] },
    { name: 'Estafeta', category: 'shipping', country: 'MX', keywords: ['estafeta'], domains: ['estafeta.com'] },
    { name: 'Correos de México', category: 'shipping', country: 'MX', keywords: ['correosdemexico', 'sepomex'], domains: ['correosdemexico.gob.mx'] },
    { name: 'Liverpool', category: 'shopping', country: 'MX', keywords: ['liverpool'], domains: ['liverpool.com.mx'], wordOnly: true },

    // ============================ SOUTH AMERICA ==============================
    // Colombia
    { name: 'Bancolombia', category: 'bank', country: 'CO', keywords: ['bancolombia', 'grupobancolombia'], domains: ['bancolombia.com', 'grupobancolombia.com'] },
    { name: 'Nequi', category: 'payments', country: 'CO', keywords: ['nequi'], domains: ['nequi.com.co', 'nequi.com', 'nequi.co'] },
    { name: 'Daviplata', category: 'payments', country: 'CO', keywords: ['daviplata'], domains: ['daviplata.com'] },
    { name: 'Banco de Bogotá', category: 'bank', country: 'CO', keywords: ['bancodebogota'], domains: ['bancodebogota.com', 'bancodebogota.co'] },
    { name: 'Banco Caja Social', category: 'bank', country: 'CO', keywords: ['bancocajasocial', 'cajasocial'], domains: ['bancocajasocial.com'] },
    { name: 'Scotiabank', category: 'bank', country: 'CO', keywords: ['scotiabank', 'colpatria'], domains: ['scotiabank.com', 'scotiabankcolpatria.com', 'scotiabank.cl', 'scotiabankchile.cl', 'scotiabank.com.pe', 'scotiabank.com.mx'] },
    { name: 'PSE', category: 'payments', country: 'CO', keywords: ['pse', 'pagospse'], domains: ['pse.com.co'] },
    { name: 'DIAN', category: 'government', country: 'CO', keywords: ['dian'], domains: ['dian.gov.co'] },
    // Perú
    { name: 'BCP', category: 'bank', country: 'PE', keywords: ['viabcp', 'bcp', 'bancodecredito'], domains: ['viabcp.com'] },
    { name: 'Interbank', category: 'bank', country: 'PE', keywords: ['interbank'], domains: ['interbank.pe'] },
    { name: 'Yape', category: 'payments', country: 'PE', keywords: ['yape'], domains: ['yape.com.pe'] },
    { name: 'Banco de la Nación (Perú)', category: 'bank', country: 'PE', keywords: ['bancodelanacion'], domains: ['bn.com.pe'] },
    { name: 'SUNAT', category: 'government', country: 'PE', keywords: ['sunat'], domains: ['sunat.gob.pe'] },
    // Chile
    { name: 'Banco de Chile', category: 'bank', country: 'CL', keywords: ['bancochile', 'bancodechile'], domains: ['bancochile.cl'] },
    { name: 'BancoEstado', category: 'bank', country: 'CL', keywords: ['bancoestado'], domains: ['bancoestado.cl'] },
    { name: 'BCI', category: 'bank', country: 'CL', keywords: ['bci'], domains: ['bci.cl'] },
    { name: 'Itaú', category: 'bank', country: 'CL', keywords: ['itau'], domains: ['itau.cl', 'itau.com.br', 'itau.com.ar', 'itau.com.uy', 'itau.co'] },
    { name: 'Banco Falabella', category: 'bank', country: 'CL', keywords: ['bancofalabella', 'falabella'], domains: ['bancofalabella.cl', 'bancofalabella.pe', 'bancofalabella.com.co', 'falabella.com'] },
    { name: 'Banco Ripley', category: 'bank', country: 'CL', keywords: ['bancoripley', 'ripley'], domains: ['bancoripley.cl', 'ripley.cl', 'ripley.com.pe'], wordOnly: true },
    { name: 'SII', category: 'government', country: 'CL', keywords: ['sii'], domains: ['sii.cl'] },
    // Argentina
    { name: 'Banco Nación', category: 'bank', country: 'AR', keywords: ['bna', 'banconacion'], domains: ['bna.com.ar'] },
    { name: 'Banco Galicia', category: 'bank', country: 'AR', keywords: ['bancogalicia'], domains: ['bancogalicia.com.ar'] },
    { name: 'Banco Provincia', category: 'bank', country: 'AR', keywords: ['bancoprovincia'], domains: ['bancoprovincia.com.ar'] },
    { name: 'Naranja X', category: 'payments', country: 'AR', keywords: ['naranjax'], domains: ['naranjax.com'] },
    { name: 'ANSES', category: 'government', country: 'AR', keywords: ['anses'], domains: ['anses.gob.ar'] },
    { name: 'Personal', category: 'telecom', country: 'AR', keywords: ['personal'], domains: ['personal.com.ar'], wordOnly: true },
    // Brasil
    { name: 'Nubank', category: 'bank', country: 'BR', keywords: ['nubank'], domains: ['nubank.com.br', 'nu.com.mx', 'nu.com.co'] },
    { name: 'Banco do Brasil', category: 'bank', country: 'BR', keywords: ['bancodobrasil'], domains: ['bb.com.br'] },
    { name: 'Bradesco', category: 'bank', country: 'BR', keywords: ['bradesco'], domains: ['bradesco.com.br'] },
    { name: 'Caixa', category: 'bank', country: 'BR', keywords: ['caixa'], domains: ['caixa.gov.br'], wordOnly: true },
    // Ecuador
    { name: 'Banco Pichincha', category: 'bank', country: 'EC', keywords: ['pichincha', 'bancopichincha'], domains: ['pichincha.com'] },
    { name: 'Banco Guayaquil', category: 'bank', country: 'EC', keywords: ['bancoguayaquil'], domains: ['bancoguayaquil.com'] },
    { name: 'Produbanco', category: 'bank', country: 'EC', keywords: ['produbanco'], domains: ['produbanco.com', 'produbanco.com.ec'] },
    { name: 'Banco Bolivariano', category: 'bank', country: 'EC', keywords: ['bolivariano', 'bancobolivariano'], domains: ['bolivariano.com'] },
    { name: 'Banco del Pacífico', category: 'bank', country: 'EC', keywords: ['bancodelpacifico'], domains: ['bancodelpacifico.com'] },
    { name: 'BIESS', category: 'bank', country: 'EC', keywords: ['biess'], domains: ['biess.fin.ec'] },
    // Regional: shopping and payments
    { name: 'Mercado Libre', category: 'shopping', country: 'LATAM', keywords: ['mercadolibre', 'mercadolivre'], domains: ['mercadolibre.com', 'mercadolibre.com.mx', 'mercadolibre.com.ar', 'mercadolibre.com.co', 'mercadolibre.cl', 'mercadolibre.com.pe', 'mercadolibre.com.uy', 'mercadolibre.com.ve', 'mercadolibre.com.ec', 'mercadolivre.com.br'] },
    { name: 'Mercado Pago', category: 'payments', country: 'LATAM', keywords: ['mercadopago'], domains: ['mercadopago.com', 'mercadopago.com.mx', 'mercadopago.com.ar', 'mercadopago.com.co', 'mercadopago.cl', 'mercadopago.com.pe', 'mercadopago.com.br', 'mercadopago.com.uy'] },
    { name: 'Movistar', category: 'telecom', country: 'LATAM', keywords: ['movistar'], domains: ['movistar.es', 'movistar.com.mx', 'movistar.com.ar', 'movistar.cl', 'movistar.com.co', 'movistar.com.pe', 'movistar.com.ve', 'movistar.com.ec', 'movistar.com.uy', 'telefonica.com'] },
    { name: 'Entel', category: 'telecom', country: 'LATAM', keywords: ['entel'], domains: ['entel.cl', 'entel.pe'] },
    { name: 'Rappi', category: 'shopping', country: 'LATAM', keywords: ['rappi'], domains: ['rappi.com', 'rappi.com.mx', 'rappi.com.co'] },
    { name: 'PedidosYa', category: 'shopping', country: 'LATAM', keywords: ['pedidosya'], domains: ['pedidosya.com'] },

    // ============================ UNITED STATES ==============================
    { name: 'Chase', category: 'bank', country: 'US', keywords: ['chase', 'jpmorgan'], domains: ['chase.com', 'jpmorgan.com', 'jpmorganchase.com'] },
    { name: 'Bank of America', category: 'bank', country: 'US', keywords: ['bankofamerica', 'bofa'], domains: ['bankofamerica.com', 'bofa.com'] },
    { name: 'Wells Fargo', category: 'bank', country: 'US', keywords: ['wellsfargo'], domains: ['wellsfargo.com'] },
    { name: 'Citi', category: 'bank', country: 'US', keywords: ['citi', 'citibank'], domains: ['citi.com', 'citibank.com'] },
    { name: 'Capital One', category: 'bank', country: 'US', keywords: ['capitalone'], domains: ['capitalone.com'] },
    { name: 'U.S. Bank', category: 'bank', country: 'US', keywords: ['usbank'], domains: ['usbank.com'] },
    { name: 'American Express', category: 'payments', country: 'US', keywords: ['americanexpress', 'amex'], domains: ['americanexpress.com', 'aexp.com'] },
    { name: 'Zelle', category: 'payments', country: 'US', keywords: ['zelle', 'zellepay'], domains: ['zellepay.com'] },
    { name: 'Venmo', category: 'payments', country: 'US', keywords: ['venmo'], domains: ['venmo.com'] },
    { name: 'Cash App', category: 'payments', country: 'US', keywords: ['cashapp'], domains: ['cash.app', 'cash.me', 'squareup.com'] },
    { name: 'IRS', category: 'government', country: 'US', keywords: ['irs'], domains: ['irs.gov'] },
    { name: 'Social Security', category: 'government', country: 'US', keywords: ['ssa', 'socialsecurity'], domains: ['ssa.gov'] },
    { name: 'USPS', category: 'shipping', country: 'US', keywords: ['usps'], domains: ['usps.com', 'usps.gov'] },
    { name: 'AT&T', category: 'telecom', country: 'US', keywords: ['att'], domains: ['att.com', 'att.net'] },
    { name: 'Verizon', category: 'telecom', country: 'US', keywords: ['verizon'], domains: ['verizon.com', 'verizon.net'] },
    { name: 'T-Mobile', category: 'telecom', country: 'US', keywords: ['tmobile'], domains: ['t-mobile.com'] },
    { name: 'Walmart', category: 'shopping', country: 'US', keywords: ['walmart'], domains: ['walmart.com', 'walmart.com.mx', 'walmart.ca'] },
    { name: 'Target', category: 'shopping', country: 'US', keywords: ['target'], domains: ['target.com'], wordOnly: true },
    { name: 'Best Buy', category: 'shopping', country: 'US', keywords: ['bestbuy'], domains: ['bestbuy.com'] },
    { name: 'Costco', category: 'shopping', country: 'US', keywords: ['costco'], domains: ['costco.com', 'costco.com.mx'] },
    { name: 'The Home Depot', category: 'shopping', country: 'US', keywords: ['homedepot'], domains: ['homedepot.com', 'homedepot.com.mx'] },
    { name: 'Credit Karma', category: 'payments', country: 'US', keywords: ['creditkarma'], domains: ['creditkarma.com'] },

    // ============================ EUROPE =====================================
    // Spain
    { name: 'CaixaBank', category: 'bank', country: 'ES', keywords: ['caixabank', 'lacaixa'], domains: ['caixabank.es', 'caixabank.com'] },
    { name: 'Banco Sabadell', category: 'bank', country: 'ES', keywords: ['bancsabadell', 'sabadell'], domains: ['bancsabadell.com'] },
    { name: 'Bankinter', category: 'bank', country: 'ES', keywords: ['bankinter'], domains: ['bankinter.com'] },
    { name: 'ING', category: 'bank', country: 'ES', keywords: ['ing', 'ingdirect'], domains: ['ing.es', 'ingdirect.es', 'ing.com', 'ing.de', 'ing.nl', 'ing.be'] },
    { name: 'Unicaja', category: 'bank', country: 'ES', keywords: ['unicaja'], domains: ['unicajabanco.es'] },
    { name: 'Kutxabank', category: 'bank', country: 'ES', keywords: ['kutxabank'], domains: ['kutxabank.es'] },
    { name: 'Abanca', category: 'bank', country: 'ES', keywords: ['abanca'], domains: ['abanca.com'] },
    { name: 'Ibercaja', category: 'bank', country: 'ES', keywords: ['ibercaja'], domains: ['ibercaja.es'] },
    { name: 'Bizum', category: 'payments', country: 'ES', keywords: ['bizum'], domains: ['bizum.es'] },
    { name: 'Agencia Tributaria', category: 'government', country: 'ES', keywords: ['agenciatributaria', 'aeat', 'hacienda'], domains: ['agenciatributaria.gob.es', 'agenciatributaria.es'] },
    { name: 'DGT', category: 'government', country: 'ES', keywords: ['dgt'], domains: ['dgt.es'] },
    { name: 'Seguridad Social', category: 'government', country: 'ES', keywords: ['segsocial', 'seguridadsocial'], domains: ['seg-social.es'] },
    { name: 'Correos', category: 'shipping', country: 'ES', keywords: ['correos'], domains: ['correos.es', 'correos.cl'], wordOnly: true },
    // United Kingdom
    { name: 'NatWest', category: 'bank', country: 'GB', keywords: ['natwest'], domains: ['natwest.com'] },
    { name: 'Lloyds Bank', category: 'bank', country: 'GB', keywords: ['lloydsbank', 'lloyds'], domains: ['lloydsbank.com', 'lloydsbank.co.uk'] },
    { name: 'Barclays', category: 'bank', country: 'GB', keywords: ['barclays'], domains: ['barclays.co.uk', 'barclays.com'] },
    { name: 'Nationwide', category: 'bank', country: 'GB', keywords: ['nationwide'], domains: ['nationwide.co.uk'], wordOnly: true },
    { name: 'Monzo', category: 'bank', country: 'GB', keywords: ['monzo'], domains: ['monzo.com'] },
    { name: 'Royal Mail', category: 'shipping', country: 'GB', keywords: ['royalmail'], domains: ['royalmail.com', 'royalmail.co.uk'] },
    { name: 'HMRC', category: 'government', country: 'GB', keywords: ['hmrc'], domains: ['gov.uk'] },
    { name: 'Evri', category: 'shipping', country: 'GB', keywords: ['evri', 'hermes'], domains: ['evri.com'] },
    // Rest of Europe
    { name: 'Revolut', category: 'bank', country: 'EU', keywords: ['revolut'], domains: ['revolut.com'] },
    { name: 'N26', category: 'bank', country: 'EU', keywords: ['n26'], domains: ['n26.com'] },
    { name: 'Wise', category: 'payments', country: 'EU', keywords: ['wise', 'transferwise'], domains: ['wise.com', 'transferwise.com'], wordOnly: true },
    { name: 'Deutsche Bank', category: 'bank', country: 'DE', keywords: ['deutschebank'], domains: ['deutsche-bank.de', 'db.com'] },
    { name: 'Sparkasse', category: 'bank', country: 'DE', keywords: ['sparkasse'], domains: ['sparkasse.de'] },
    { name: 'Commerzbank', category: 'bank', country: 'DE', keywords: ['commerzbank'], domains: ['commerzbank.de'] },
    { name: 'Deutsche Post', category: 'shipping', country: 'DE', keywords: ['deutschepost'], domains: ['deutschepost.de'] },
    { name: 'La Poste', category: 'shipping', country: 'FR', keywords: ['laposte', 'colissimo'], domains: ['laposte.fr', 'laposte.net', 'colissimo.fr'] },
    { name: 'Crédit Agricole', category: 'bank', country: 'FR', keywords: ['creditagricole'], domains: ['credit-agricole.fr', 'credit-agricole.com'] },
    { name: 'Orange', category: 'telecom', country: 'FR', keywords: ['orange'], domains: ['orange.fr', 'orange.es', 'orange.com'], wordOnly: true },
    { name: 'Vodafone', category: 'telecom', country: 'EU', keywords: ['vodafone'], domains: ['vodafone.com', 'vodafone.es', 'vodafone.co.uk', 'vodafone.de', 'vodafone.it', 'vodafone.pt'] },
    { name: 'Poste Italiane', category: 'shipping', country: 'IT', keywords: ['posteitaliane', 'poste'], domains: ['poste.it', 'posteitaliane.it'] },
    { name: 'Intesa Sanpaolo', category: 'bank', country: 'IT', keywords: ['intesasanpaolo', 'intesa'], domains: ['intesasanpaolo.com'] },
    { name: 'UniCredit', category: 'bank', country: 'IT', keywords: ['unicredit'], domains: ['unicredit.it', 'unicredit.eu'] },
    { name: 'ABN AMRO', category: 'bank', country: 'NL', keywords: ['abnamro'], domains: ['abnamro.nl', 'abnamro.com'] },
    { name: 'Rabobank', category: 'bank', country: 'NL', keywords: ['rabobank'], domains: ['rabobank.nl', 'rabobank.com'] },
    { name: 'PostNL', category: 'shipping', country: 'NL', keywords: ['postnl'], domains: ['postnl.nl'] },
    { name: 'CTT', category: 'shipping', country: 'PT', keywords: ['ctt'], domains: ['ctt.pt'] },
    { name: 'Caixa Geral de Depósitos', category: 'bank', country: 'PT', keywords: ['cgd', 'caixageral'], domains: ['cgd.pt'] },
    { name: 'Millennium bcp', category: 'bank', country: 'PT', keywords: ['millenniumbcp'], domains: ['millenniumbcp.pt'] },

    // ============================ GLOBAL =====================================
    // payments, remittances, crypto
    { name: 'PayPal', category: 'payments', keywords: ['paypal'], domains: ['paypal.com', 'paypal.me'] },
    { name: 'Visa', category: 'payments', keywords: ['visa'], domains: ['visa.com', 'visa.com.mx', 'visa.es'] },
    { name: 'Mastercard', category: 'payments', keywords: ['mastercard'], domains: ['mastercard.com', 'mastercard.us', 'mastercard.es'] },
    { name: 'Western Union', category: 'payments', keywords: ['westernunion'], domains: ['westernunion.com', 'wu.com'] },
    { name: 'MoneyGram', category: 'payments', keywords: ['moneygram'], domains: ['moneygram.com'] },
    { name: 'Remitly', category: 'payments', keywords: ['remitly'], domains: ['remitly.com'] },
    { name: 'Xoom', category: 'payments', keywords: ['xoom'], domains: ['xoom.com'] },
    { name: 'Payoneer', category: 'payments', keywords: ['payoneer'], domains: ['payoneer.com'] },
    { name: 'Skrill', category: 'payments', keywords: ['skrill'], domains: ['skrill.com'] },
    { name: 'Stripe', category: 'payments', keywords: ['stripe'], domains: ['stripe.com'], wordOnly: true },
    { name: 'Binance', category: 'payments', keywords: ['binance'], domains: ['binance.com'] },
    { name: 'Coinbase', category: 'payments', keywords: ['coinbase'], domains: ['coinbase.com'] },
    { name: 'Kraken', category: 'payments', keywords: ['kraken'], domains: ['kraken.com'], wordOnly: true },
    { name: 'Bitso', category: 'payments', keywords: ['bitso'], domains: ['bitso.com'] },
    { name: 'MetaMask', category: 'payments', keywords: ['metamask'], domains: ['metamask.io'] },
    { name: 'Trust Wallet', category: 'payments', keywords: ['trustwallet'], domains: ['trustwallet.com'] },
    { name: 'Ledger', category: 'payments', keywords: ['ledger'], domains: ['ledger.com'], wordOnly: true },
    // accounts, email, cloud, work
    { name: 'Google', category: 'account', keywords: ['google', 'gmail'], domains: ['google.com', 'google.hn', 'google.com.mx', 'google.es', 'google.co.uk', 'gmail.com', 'youtube.com', 'youtu.be', 'goo.gl', 'googleusercontent.com', 'android.com', 'g.co'] },
    { name: 'Microsoft', category: 'account', keywords: ['microsoft', 'outlook', 'hotmail', 'office365', 'onedrive', 'sharepoint', 'xbox'], domains: ['microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'outlook.com', 'hotmail.com', 'microsoft365.com', 'sharepoint.com', 'onedrive.com', 'xbox.com', 'msn.com', 'bing.com', 'skype.com'] },
    { name: 'Apple', category: 'account', keywords: ['apple', 'icloud', 'appleid', 'itunes'], domains: ['apple.com', 'icloud.com', 'me.com'] },
    { name: 'Yahoo', category: 'account', keywords: ['yahoo'], domains: ['yahoo.com', 'yahoo.es', 'yahoo.co.uk'] },
    { name: 'Proton', category: 'account', keywords: ['protonmail'], domains: ['proton.me', 'protonmail.com'] },
    { name: 'Dropbox', category: 'account', keywords: ['dropbox'], domains: ['dropbox.com'] },
    { name: 'Adobe', category: 'account', keywords: ['adobe'], domains: ['adobe.com'] },
    { name: 'DocuSign', category: 'account', keywords: ['docusign'], domains: ['docusign.com', 'docusign.net'] },
    { name: 'WeTransfer', category: 'account', keywords: ['wetransfer'], domains: ['wetransfer.com'] },
    { name: 'Zoom', category: 'account', keywords: ['zoom'], domains: ['zoom.us', 'zoom.com'], wordOnly: true },
    { name: 'Canva', category: 'account', keywords: ['canva'], domains: ['canva.com'] },
    { name: 'OpenAI', category: 'account', keywords: ['openai', 'chatgpt'], domains: ['openai.com', 'chatgpt.com'] },
    { name: 'GitHub', category: 'account', keywords: ['github'], domains: ['github.com'] },
    // social & messaging
    { name: 'Facebook', category: 'social', keywords: ['facebook'], domains: ['facebook.com', 'fb.com', 'fb.me', 'messenger.com', 'meta.com'] },
    { name: 'Instagram', category: 'social', keywords: ['instagram'], domains: ['instagram.com'] },
    { name: 'WhatsApp', category: 'social', keywords: ['whatsapp'], domains: ['whatsapp.com', 'whatsapp.net', 'wa.me'] },
    { name: 'TikTok', category: 'social', keywords: ['tiktok'], domains: ['tiktok.com'] },
    { name: 'X (Twitter)', category: 'social', keywords: ['twitter'], domains: ['x.com', 'twitter.com', 't.co'] },
    { name: 'LinkedIn', category: 'social', keywords: ['linkedin'], domains: ['linkedin.com', 'lnkd.in'] },
    { name: 'Snapchat', category: 'social', keywords: ['snapchat'], domains: ['snapchat.com'] },
    { name: 'Telegram', category: 'social', keywords: ['telegram'], domains: ['telegram.org', 't.me'] },
    { name: 'Pinterest', category: 'social', keywords: ['pinterest'], domains: ['pinterest.com'] },
    { name: 'Reddit', category: 'social', keywords: ['reddit'], domains: ['reddit.com'] },
    { name: 'Twitch', category: 'social', keywords: ['twitch'], domains: ['twitch.tv'] },
    // shopping & travel
    { name: 'Amazon', category: 'shopping', keywords: ['amazon'], domains: ['amazon.com', 'amazon.com.mx', 'amazon.es', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.it', 'amazon.com.br', 'amazon.ca', 'primevideo.com', 'amzn.to', 'a.co'] },
    { name: 'eBay', category: 'shopping', keywords: ['ebay'], domains: ['ebay.com', 'ebay.es', 'ebay.co.uk', 'ebay.de'] },
    { name: 'AliExpress', category: 'shopping', keywords: ['aliexpress', 'alibaba'], domains: ['aliexpress.com', 'aliexpress.us', 'alibaba.com'] },
    { name: 'Temu', category: 'shopping', keywords: ['temu'], domains: ['temu.com'] },
    { name: 'Shein', category: 'shopping', keywords: ['shein'], domains: ['shein.com'] },
    { name: 'Etsy', category: 'shopping', keywords: ['etsy'], domains: ['etsy.com'] },
    { name: 'IKEA', category: 'shopping', keywords: ['ikea'], domains: ['ikea.com'] },
    { name: 'Zara', category: 'shopping', keywords: ['zara'], domains: ['zara.com'], wordOnly: true },
    { name: 'Booking.com', category: 'shopping', keywords: ['booking'], domains: ['booking.com'], wordOnly: true },
    { name: 'Airbnb', category: 'shopping', keywords: ['airbnb'], domains: ['airbnb.com', 'airbnb.mx', 'airbnb.es'] },
    { name: 'Expedia', category: 'shopping', keywords: ['expedia'], domains: ['expedia.com'] },
    { name: 'Uber', category: 'shopping', keywords: ['uber', 'ubereats'], domains: ['uber.com'] },
    // streaming
    { name: 'Netflix', category: 'streaming', keywords: ['netflix'], domains: ['netflix.com'] },
    { name: 'Spotify', category: 'streaming', keywords: ['spotify'], domains: ['spotify.com'] },
    { name: 'Disney+', category: 'streaming', keywords: ['disneyplus', 'disney'], domains: ['disneyplus.com', 'disney.com'] },
    { name: 'Max', category: 'streaming', keywords: ['hbomax', 'hbo'], domains: ['max.com', 'hbomax.com', 'hbo.com'] },
    { name: 'Paramount+', category: 'streaming', keywords: ['paramountplus'], domains: ['paramountplus.com'] },
    { name: 'Crunchyroll', category: 'streaming', keywords: ['crunchyroll'], domains: ['crunchyroll.com'] },
    // gaming
    { name: 'Steam', category: 'gaming', keywords: ['steam', 'steampowered', 'steamcommunity'], domains: ['steampowered.com', 'steamcommunity.com'] },
    { name: 'Roblox', category: 'gaming', keywords: ['roblox'], domains: ['roblox.com'] },
    { name: 'Discord', category: 'gaming', keywords: ['discord'], domains: ['discord.com', 'discord.gg', 'discordapp.com'] },
    { name: 'Epic Games', category: 'gaming', keywords: ['epicgames', 'fortnite'], domains: ['epicgames.com', 'fortnite.com'] },
    { name: 'PlayStation', category: 'gaming', keywords: ['playstation', 'psn'], domains: ['playstation.com', 'sony.com'] },
    { name: 'Nintendo', category: 'gaming', keywords: ['nintendo'], domains: ['nintendo.com', 'nintendo.es'] },
    { name: 'Riot Games', category: 'gaming', keywords: ['riotgames', 'leagueoflegends', 'valorant'], domains: ['riotgames.com', 'leagueoflegends.com', 'playvalorant.com'] },
    { name: 'Minecraft', category: 'gaming', keywords: ['minecraft'], domains: ['minecraft.net'] },
    { name: 'Garena (Free Fire)', category: 'gaming', keywords: ['garena', 'freefire'], domains: ['garena.com'] },
    { name: 'Battle.net', category: 'gaming', keywords: ['battlenet', 'blizzard'], domains: ['battle.net', 'blizzard.com'] },
    // shipping
    { name: 'DHL', category: 'shipping', keywords: ['dhl'], domains: ['dhl.com', 'dhl.de'] },
    { name: 'FedEx', category: 'shipping', keywords: ['fedex'], domains: ['fedex.com'] },
    { name: 'UPS', category: 'shipping', keywords: ['ups'], domains: ['ups.com'] },
    { name: 'DPD', category: 'shipping', keywords: ['dpd'], domains: ['dpd.com', 'dpd.co.uk', 'dpd.de'] },
    { name: 'GLS', category: 'shipping', keywords: ['gls'], domains: ['gls-group.com', 'gls-spain.es'] },
    { name: 'Aramex', category: 'shipping', keywords: ['aramex'], domains: ['aramex.com'] }
  ];

  var RISKY_TLDS = [
    // Interisle Phishing Landscape 2025 (highest phishing scores)
    'xin', 'bond', 'help', 'win', 'cfd',
    // Spamhaus abuse hotspot
    'top',
    // Free / ultra-cheap TLDs with long abuse history
    'tk', 'ml', 'ga', 'cf', 'gq',
    // Frequently abused new gTLDs
    'xyz', 'icu', 'buzz', 'cyou', 'sbs', 'click', 'link', 'rest', 'cam', 'monster',
    'support', 'work', 'fit',
    // Confusing file-extension TLDs
    'zip', 'mov'
  ];

  // Cheap TLDs used by many legitimate sites too: only a small warning.
  var CAUTION_TLDS = ['live', 'shop', 'online', 'site', 'info', 'store', 'app'];

  var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'ow.ly',
    'rb.gy', 'shorturl.at', 'tiny.cc', 'buff.ly', 'rebrand.ly', 't.ly', 'v.gd', 'bl.ink', 's.id'];

  // Free hosting / form services: legitimate, but anyone can publish a fake
  // login page on them, so a "real" domain here proves nothing about the author.
  var FREE_HOSTS = ['github.io', 'netlify.app', 'vercel.app', 'pages.dev', 'workers.dev', 'web.app',
    'firebaseapp.com', 'glitch.me', 'wixsite.com', 'weebly.com', '000webhostapp.com', 'blogspot.com',
    'herokuapp.com', 'onrender.com', 'ngrok-free.app', 'ngrok.io', 'replit.dev', 'forms.gle',
    'sites.google.com', 'docs.google.com', 'storage.googleapis.com', 'r2.dev', 'webflow.io'];

  // Second-level public suffixes, so "ejemplo.com.hn" is read correctly.
  var MULTI_SUFFIXES = [
    'com.hn', 'org.hn', 'net.hn', 'edu.hn', 'gob.hn', 'co.uk', 'org.uk', 'ac.uk',
    'com.mx', 'gob.mx', 'org.mx', 'com.gt', 'gob.gt', 'com.sv', 'gob.sv', 'com.ni', 'gob.ni',
    'co.cr', 'go.cr', 'com.co', 'gov.co', 'com.ar', 'gob.ar', 'com.br', 'gov.br', 'com.es',
    'com.au', 'co.jp', 'co.in', 'com.pe', 'gob.pe', 'com.ec', 'com.pa', 'com.do', 'com.cn',
    'fin.ec', 'com.uy', 'com.ve', 'com.bo', 'com.py', 'gob.es', 'gob.cl', 'gob.ec', 'gob.do', 'gov.do', 'gob.pa', 'com.pa', 'com.ni', 'org.ar', 'org.mx', 'fi.cr', 'gov.co', 'com.sv', 'gob.bo', 'gob.ve', 'com.br', 'co.nz', 'co.za'
  ];

  var data = { BRANDS: BRANDS, RISKY_TLDS: RISKY_TLDS, CAUTION_TLDS: CAUTION_TLDS, FREE_HOSTS: FREE_HOSTS, SHORTENERS: SHORTENERS, MULTI_SUFFIXES: MULTI_SUFFIXES };
  // Freeze so no other script on the page can tamper with the lists.
  BRANDS.forEach(function (b) { Object.freeze(b.keywords); Object.freeze(b.domains); Object.freeze(b); });
  Object.keys(data).forEach(function (k) { Object.freeze(data[k]); });
  Object.freeze(data);

  root.SworfishGuard = root.SworfishGuard || {};
  root.SworfishGuard.data = data;
  if (typeof module !== 'undefined' && module.exports) module.exports = data;
})(typeof window !== 'undefined' ? window : globalThis);
