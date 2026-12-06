/*
 * ScamSnap — what we know about web addresses, without going online.
 *  - registrable domain ("paypal.com" out of "www.paypal.com", "bbc.co.uk" out of "news.bbc.co.uk")
 *  - official domains of well-known brands and government sites, worldwide
 *  - shared hosting platforms where anyone can publish a page (so the platform's name proves nothing)
 * Nothing here marks a site as suspicious because of its country, language or ending (.ru, .uk, .xyz ...).
 */
(function (g) {
  'use strict';

  // Second-level endings used as one unit ("co.uk", "com.br"). Not complete, but covers most countries.
  var MULTI = ('co.uk org.uk me.uk ltd.uk plc.uk ac.uk gov.uk nhs.uk police.uk net.uk sch.uk ' +
    'co.il org.il net.il ac.il gov.il muni.il k12.il idf.il ' +
    'com.au net.au org.au edu.au gov.au asn.au id.au co.nz org.nz govt.nz ac.nz ' +
    'co.jp ne.jp or.jp go.jp ac.jp co.kr or.kr go.kr ac.kr com.cn net.cn org.cn gov.cn edu.cn ' +
    'com.hk gov.hk com.tw gov.tw com.sg gov.sg com.my gov.my co.th go.th ac.th in.th com.vn gov.vn ' +
    'com.ph gov.ph co.id go.id ac.id co.in net.in org.in gov.in nic.in ac.in com.pk gov.pk ' +
    'com.br net.br org.br gov.br com.ar gob.ar com.mx gob.mx com.co gov.co com.pe gob.pe com.cl gob.cl ' +
    'com.uy com.ve com.ec gob.ec com.bo com.py ' +
    'co.za org.za gov.za com.ng gov.ng co.ke go.ke com.eg gov.eg com.sa gov.sa com.ae gov.ae ' +
    'com.tr gov.tr org.tr com.ua gov.ua org.ua com.ru net.ru org.ru msk.ru spb.ru com.by gov.by ' +
    'com.qa gov.qa com.kw gov.kw com.jo gov.jo com.lb gov.lb com.ma gov.ma com.tn gov.tn com.dz ' +
    'gouv.fr asso.fr gob.es org.es com.es gv.at co.at or.at com.pl gov.pl org.pl com.gr gov.gr ' +
    'com.cy gov.cy com.mt gov.mt co.hu gov.ie gc.ca gov.bc.ca ab.ca on.ca qc.ca ' +
    // Endings where anyone can buy a name under someone else's domain (e.g. "sbi-kyc.in.net", "gosuslugi.ru.com").
    // The site's age is the age of that name, not of "in.net" itself.
    'br.com cn.com de.com eu.com gb.com gb.net gr.com hu.com hu.net in.net jp.net jpn.com kr.com mex.com no.com ' +
    'qc.com ru.com sa.com se.net uk.com uk.net us.com us.org uy.com za.com ae.org co.com africa.com it.com ar.com').split(' ');

  function cleanHost(h) {
    h = String(h || '').toLowerCase().trim();
    h = h.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[\/?#]/)[0];
    if (h.indexOf('@') !== -1) h = h.slice(h.lastIndexOf('@') + 1);
    h = h.replace(/:\d+$/, '').replace(/\.+$/, '').replace(/^www\d?\./, '');
    return h;
  }

  function isIp(h) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || /^\[?[0-9a-f:]+\]?$/i.test(h) && h.indexOf(':') !== -1; }

  // "news.bbc.co.uk" -> "bbc.co.uk"
  function registrable(host) {
    var h = cleanHost(host);
    if (!h || isIp(h)) return h;
    var p = h.split('.');
    if (p.length <= 2) return h;
    var last2 = p.slice(-2).join('.');
    if (MULTI.indexOf(last2) !== -1) return p.slice(-3).join('.');
    // Any country ending with a common second level (walmart.co.cr, adidas.co.ma, walmart.com.gt).
    if (/^(co|com|net|org|gov|gob|edu|ac|or|ne|go)\.[a-z]{2}$/.test(last2)) return p.slice(-3).join('.');
    return last2;
  }
  // The name part of the registrable domain: "paypal" for "paypal.co.uk"
  function label(host) {
    var r = registrable(host), p = r.split('.');
    var last2 = p.slice(-2).join('.');
    return MULTI.indexOf(last2) !== -1 && p.length >= 3 ? p[p.length - 3] : p[0];
  }
  function endsWith(host, d) { return host === d || host.slice(-(d.length + 1)) === '.' + d; }

  // Government and public-service domains (any subdomain).
  var GOV_SUFFIX = ['gov', 'mil', 'gov.uk', 'nhs.uk', 'police.uk', 'gov.il', 'muni.il', 'idf.il', 'gouv.fr', 'gob.es', 'gob.mx',
    'gob.ar', 'gob.pe', 'gob.cl', 'gob.ec', 'gov.br', 'gov.co', 'gc.ca', 'canada.ca', 'gov.au', 'govt.nz', 'go.jp', 'go.kr',
    'gov.in', 'nic.in', 'gov.cn', 'gov.hk', 'gov.sg', 'gov.my', 'go.th', 'gov.ph', 'go.id', 'gov.vn', 'gov.pk', 'gov.za',
    'gov.ng', 'go.ke', 'gov.eg', 'gov.sa', 'gov.ae', 'gov.tr', 'gov.ua', 'gov.by', 'gov.qa', 'gov.kw', 'gov.jo', 'gov.lb',
    'gov.ma', 'gov.tn', 'gov.pt', 'gv.at', 'gov.pl', 'gov.gr', 'gov.cy', 'gov.mt', 'gov.ie', 'bund.de', 'admin.ch', 'gov.it',
    'europa.eu', 'gosuslugi.ru', 'kremlin.ru', 'nalog.gov.ru', 'gov.ru', 'gov.kz', 'gov.az', 'gov.ge', 'gov.am'];

  // Well-known brands: name -> official registrable domains. A brand that owns its name in many countries
  // (amazon.de, amazon.co.uk ...) is marked with "*" = the exact brand name under any country ending is official.
  var BRANDS = {
    paypal: ['paypal.com', 'paypal.me', 'paypalobjects.com', '*'],
    amazon: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.es', 'amazon.it', 'amazon.ca', 'amazon.com.au',
      'amazon.co.jp', 'amazon.in', 'amazon.com.br', 'amazon.com.mx', 'amazon.ae', 'amazon.sa', 'amazon.nl', 'amazon.pl',
      'amazon.se', 'amazon.com.tr', 'amazon.eg', 'amazon.sg', 'amazon.com.be', 'amzn.to', 'amzn.com', 'amazonaws.com', 'a.co', '*', 'aboutamazon.com', 'amazon', 'amazon.jobs', 'jobsatamazon.co.uk', 'amazonlogistics.eu', 'amazon.dev', 'amazon.work', 'amazonoperations.app', 'amazonfiretvapp.com'],
    apple: ['apple.com', 'icloud.com', 'apple.co', 'mzstatic.com', '*', 'icloud.com.cn', 'apple'],
    icloud: ['icloud.com'],
    microsoft: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'microsoftonline.com', 'office365.com', 'msn.com', 'aka.ms', 'bing.com', '*', 'microsoft365.com', 'microsoft'],
    outlook: ['outlook.com', 'live.com', 'microsoft.com', 'office.com'],
    office365: ['office.com', 'microsoft.com', 'office365.com'],
    google: ['google.com', 'goo.gl', 'g.co', 'youtube.com', 'gmail.com', 'googleusercontent.com', 'google.play', 'google', 'goog', 'youtube', 'android', 'chrome', '*', 'googleadservices.com', 'googleapis.com', 'gstatic.com', 'withgoogle.com', 'google.dev', 'googleblog.com', 'googleapps.com', 'googlevideo.com'],
    gmail: ['gmail.com', 'google.com'],
    youtube: ['youtube.com', 'youtu.be', 'youtube-nocookie.com', 'youtubekids.com', 'youtube'],
    facebook: ['facebook.com', 'fb.com', 'fb.me', 'messenger.com', 'meta.com', 'facebookblueprint.com'],
    instagram: ['instagram.com'],
    whatsapp: ['whatsapp.com', 'whatsapp.net', 'wa.me'],
    telegram: ['telegram.org', 't.me', 'telegram.me', 'telegram.dog', 'telegram.me', 'telegram.org', 't.me'],
    netflix: ['netflix.com', 'nflxext.com', '*'],
    spotify: ['spotify.com'],
    ebay: ['ebay.com', 'ebay.co.uk', 'ebay.de', 'ebay.fr', 'ebay.it', 'ebay.es', 'ebay.com.au', 'ebay.ca', '*'],
    aliexpress: ['aliexpress.com', 'aliexpress.ru', 'alibaba.com', 'aliexpress.us', 'aliexpress.ru'],
    alibaba: ['alibaba.com', 'aliexpress.com', 'alibabacloud.com', '*'],
    temu: ['temu.com'], shein: ['shein.com', 'shein.co.uk', 'sheinindia.in', '*'],
    mercadolibre: ['mercadolibre.com', 'mercadolibre.com.ar', 'mercadolibre.com.mx', 'mercadolibre.com.co', 'mercadolibre.cl', 'mercadolivre.com.br', 'mercadopago.com', '*'],
    mercadopago: ['mercadopago.com', 'mercadopago.com.ar', 'mercadopago.com.mx', 'mercadopago.com.br', '*'],
    booking: ['booking.com'], airbnb: ['airbnb.com', 'airbnb.co.uk', '*'],
    dhl: ['dhl.com', 'dhl.de', 'dhl.co.uk', 'dhl.fr', 'dhl.co.il', 'dhl.nl', '*', 'dhl'],
    fedex: ['fedex.com'], ups: ['ups.com'], usps: ['usps.com', 'usps.gov'], tnt: ['tnt.com', '*'],
    royalmail: ['royalmail.com', 'royalmail.co.uk'], evri: ['evri.com'], parcelforce: ['parcelforce.com'],
    laposte: ['laposte.fr', 'laposte.net', 'lapostemobile.fr', 'laposte.net'], chronopost: ['chronopost.fr'], correos: ['correos.es', 'correos.com', 'correosexpress.com', 'correosexpress.es', 'correos.cl'],
    poste: ['poste.it'], posteitaliane: ['poste.it', 'posteitaliane.it', 'poste.it'], deutschepost: ['deutschepost.de'], canadapost: ['canadapost-postescanada.ca', 'canadapost.ca'],
    auspost: ['auspost.com.au'], israelpost: ['israelpost.co.il'], pochta: ['pochta.ru'], novaposhta: ['novaposhta.ua', 'nova.global'],
    aramex: ['aramex.com'],
    hmrc: ['gov.uk'], irs: ['irs.gov'], dvla: ['gov.uk'], ezpass: ['e-zpassny.com', 'ezpassnj.com', 'e-zpassiag.com', 'ezpassva.com', 'ezpassmd.com', 'paytollnow.com', 'paturnpike.com'],
    sunpass: ['sunpass.com'], fastrak: ['bayareafastrak.org', 'thetollroads.com'],
    chase: ['chase.com', 'jpmorganchase.com', 'jpmorgan.com'], wellsfargo: ['wellsfargo.com', 'wellsfargojobs.com'], bankofamerica: ['bankofamerica.com', 'bofa.com'], citi: ['citi.com', 'citibank.com'],
    hsbc: ['hsbc.com', 'hsbc.co.uk', 'hsbc.com.hk', '*', 'hsbc.bank.in', '*'], barclays: ['barclays.co.uk', 'barclays.com', 'barclaysus.com', 'barclays', '*'], lloyds: ['lloydsbank.com', 'lloydsbankinggroup.com', 'lloydsbank.co.uk', 'lloydsbank.com', 'lloydsbankinggroup.com'],
    natwest: ['natwest.com', 'natwestgroup.com', '*'], santander: ['santander.com', 'santander.co.uk', 'santander.com.br', 'santander.es', '*', 'santanderopenacademy.com', 'santanderconsumerusa.com', 'gruposantander.es', 'bancosantander.es', 'santanderfinanciamentos.com.br', '*'], revolut: ['revolut.com', 'revolut.me'],
    wise: ['wise.com'], monzo: ['monzo.com'], sberbank: ['sberbank.ru', 'sber.ru', 'sberbank.com', 'sber.ru', '*', 'sber-bank.by'], sber: ['sber.ru', 'sberbank.ru', 'sber.ru', 'sberbank.ru'],
    tinkoff: ['tinkoff.ru', 'tbank.ru'], vtb: ['vtb.ru', '*'], alfabank: ['alfabank.ru', '*'], privatbank: ['privatbank.ua'], monobank: ['monobank.ua'],
    westernunion: ['westernunion.com'], moneygram: ['moneygram.com'], visa: ['visa.com', '*'], mastercard: ['mastercard.com', 'mastercard.us', '*'],
    americanexpress: ['americanexpress.com', 'aexp.com'], amex: ['americanexpress.com'],
    coinbase: ['coinbase.com'], binance: ['binance.com', 'binance.us', '*'], kraken: ['kraken.com'], bybit: ['bybit.com'], okx: ['okx.com'],
    kucoin: ['kucoin.com'], crypto: ['crypto.com'], metamask: ['metamask.io'], trustwallet: ['trustwallet.com'], ledger: ['ledger.com'],
    trezor: ['trezor.io'], phantom: ['phantom.app', 'phantom.com'], uniswap: ['uniswap.org', 'app.uniswap.org'], opensea: ['opensea.io'],
    steam: ['steampowered.com', 'steamcommunity.com'], steamcommunity: ['steamcommunity.com'], roblox: ['roblox.com'], epicgames: ['epicgames.com'],
    linkedin: ['linkedin.com', 'lnkd.in'], tiktok: ['tiktok.com', 'tiktokshop.com', 'tiktokshopglobalselling.com'], twitter: ['twitter.com', 'x.com', 't.co'],
    yandex: ['yandex.ru', 'yandex.com', 'ya.ru', '*', 'yandex', '*'], vk: ['vk.com', 'vk.ru'], ozon: ['ozon.ru', '*'], wildberries: ['wildberries.ru', 'wb.ru'], avito: ['avito.ru', '*'],
    gosuslugi: ['gosuslugi.ru'], noon: ['noon.com', 'noon.partners', 'noon.team'], careem: ['careem.com'], stcpay: ['stcpay.com.sa'],
    // Israel
    leumi: ['leumi.co.il', 'bankleumi.co.il', 'leumit.co.il'], poalim: ['bankhapoalim.co.il', 'poalim.co.il'], bankhapoalim: ['bankhapoalim.co.il'],
    discount: ['discountbank.co.il', 'telebank.co.il'], discountbank: ['discountbank.co.il'], mizrahi: ['mizrahi-tefahot.co.il'],
    tefahot: ['mizrahi-tefahot.co.il'], isracard: ['isracard.co.il'], cal: ['cal-online.co.il'], max: ['max.co.il'], paybox: ['payboxapp.com'],
    bit: ['bitpay.co.il', 'bit.co.il'], btl: ['btl.gov.il'], kvish6: ['kvish6.co.il'], iec: ['iec.co.il'], bezeq: ['bezeq.co.il'],
    partner: ['partner.co.il'], cellcom: ['cellcom.co.il'], pelephone: ['pelephone.co.il'], clalit: ['clalit.co.il'], maccabi: ['maccabi4u.co.il'],
    meuhedet: ['meuhedet.co.il'], doar: ['israelpost.co.il']
  };
  // Brand names that are also ordinary words: only count as a brand if the address also uses login/payment words.
  var WEAK_BRANDS = { cal: 1, max: 1, bit: 1, partner: 1, discount: 1, apple: 1, crypto: 1, visa: 1, poste: 1, wise: 1, booking: 1, ups: 1, citi: 1, steam: 1, vk: 1, google: 0, irs: 1, iec: 1, doar: 1, tnt: 1, noon: 1, btl: 1 };

  // Platforms where anyone can create a page. Their name says nothing about who made the page.
  // Big service companies whose sub-addresses carry their customers' names ("youtube.fandom.com", "lowes.syf.com").
  var TENANT = ['fandom.com', 'medallia.com', 'paradox.ai', 'dlocal.com', 'syf.com', 'myworkdayjobs.com', 'icims.com', 'exceedlms.com', 'softonic.com',
    'uptodown.com', 'aptoide.com', 'mcas.ms', 'app.link', 'discoveryeducation.com', 'schoology.com', 'zuvio.com.tw', 'thsrc.com.tw', 'medrefill.com', 'cashstar.com', 'token.io'];
  function isTenant(host) { var h = cleanHost(host); return TENANT.some(function (d) { return h !== d && endsWith(h, d); }); }

  var HOSTING = ['sites.google.com', 'docs.google.com', 'forms.gle', 'drive.google.com', 'storage.googleapis.com', 'firebaseapp.com',
    'web.app', 'appspot.com', 'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app', 'herokuapp.com',
    'onrender.com', 'glitch.me', 'repl.co', 'wixsite.com', 'weebly.com', 'blogspot.com', 'wordpress.com', 'square.site', 'webflow.io',
    'carrd.co', 'notion.site', 'typedream.app', 'framer.website', 'godaddysites.com', 'my.canva.site', 'canva.site', 'telegra.ph',
    'linktr.ee', 'beacons.ai', 'jotform.com', 'typeform.com', 'surveymonkey.com', 'ipfs.io', 'dweb.link', 'r2.dev', 'azurewebsites.net',
    'blob.core.windows.net', 's3.amazonaws.com', 'cloudfront.net', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com', 'mystrikingly.com',
    'tilda.ws', 'ucoz.ru', 'narod.ru', 'wix.com'];

  var SHORTENERS = ['bit.ly', 'tinyurl.com', 'is.gd', 't.co', 'goo.gl', 'cutt.ly', 'shorturl.at', 'rb.gy', 't.ly', 'ow.ly', 'did.li',
    'tiny.cc', 'short.gy', 'bit.do', 'rebrand.ly', 'v.gd', 'tiny.one', 't2m.io', 'l5k.me', 'shorte.st', 'cutt.us', 'snip.ly', 'bl.ink',
    'shrtco.de', 'urlz.fr', 'tinu.be', 'shorturl.com', 'clck.ru', 'qps.ru', 'u.to', 's.id', 'lnk.to', 'buff.ly', 'surl.li', 'lihi.cc', 'reurl.cc'];

  // Large, well-established sites (beyond the brands above). Pages on these are not "unknown websites".
  var POPULAR = ['9to5google.com', 'telegram.hr', 'lloydsonline.com.au', 'whats-on-netflix.com', 'cell.com', 'supercell.com',
    // 1.9.8: couriers, shops and banks in Europe whose real notifications were flagged before (their own sites only).
    'postnl.nl', 'postnl.com', 'myhermes.de', 'hermesworld.com', 'amzn.eu', 'amazon.de', 'amazon.fr', 'amazon.es', 'amazon.it', 'amazon.nl', 'amazon.pl',
    'amazon.com.br', 'ameli.fr', 'seur.com', 'seur.io', 'gls-group.eu', 'gls-group.com', 'gls-spain.es', 'gls-italy.com', 'dpd.de', 'dpd.fr', 'dpd.nl', 'dpd.com',
    'bol.com', 'ctt.pt', 'brt.it', 'poste.it', 'inpost.pl', 'inpost.es', 'colissimo.fr', 'mondialrelay.fr', 'dhl.es', 'dhl.it', 'dhl.pl', 'dhl.pt', 'zalando.de',
    'zalando.nl', 'zalando.fr', 'zalando.es', 'zalando.it', 'allegro.pl', 'ozon.ru', 'wildberries.ru', 'pochta.ru', 'novaposhta.ua', 'cdek.ru', 'gosuslugi.ru',
    'sncf-connect.com', 'renfe.com', 'trenitalia.com', 'bahn.de', 'ns.nl', 'doctolib.fr', 'doctolib.de', 'thuisbezorgd.nl', 'lieferando.de', 'glovoapp.com',
    'wikipedia.org','wikimedia.org', 'bbc.co.uk', 'bbc.com', 'cnn.com', 'nytimes.com', 'theguardian.com', 'reuters.com',
    'apnews.com', 'aljazeera.net', 'aljazeera.com', 'ynet.co.il', 'walla.co.il', 'mako.co.il', 'haaretz.co.il', 'haaretz.com', 'kan.org.il',
    'ria.ru', 'rbc.ru', 'lenta.ru', 'mail.ru', 'ok.ru', 'dzen.ru', 'lemonde.fr', 'elpais.com', 'spiegel.de', 'corriere.it', 'globo.com',
    'uol.com.br', 'github.com', 'gitlab.com', 'stackoverflow.com', 'reddit.com', 'pinterest.com', 'zoom.us', 'dropbox.com', 'slack.com',
    'adobe.com', 'zara.com', 'ikea.com', 'walmart.com', 'target.com', 'bestbuy.com', 'etsy.com', 'rakuten.co.jp', 'flipkart.com',
    'jumia.com.ng', 'souq.com', 'zap.co.il', 'yad2.co.il', 'shufersal.co.il', 'rami-levy.co.il', 'gov.il'];

  function brandOfficial(brand, host) {
    var list = BRANDS[brand]; if (!list) return false;
    var reg = registrable(host);
    if (list.some(function (d) { return d !== '*' && (endsWith(host, d) || reg === d); })) return true;
    // "*": the brand's exact name under a country ending, e.g. amazon.de, paypal.fr, santander.com.br
    if (list.indexOf('*') !== -1 && label(host) === brand) {
      var tail = reg.slice(brand.length + 1);
      return /^(com|net|org|[a-z]{2}|co\.[a-z]{2}|com\.[a-z]{2})$/.test(tail);
    }
    return false;
  }

  function isGov(host) { var h = cleanHost(host); return GOV_SUFFIX.some(function (d) { return endsWith(h, d); }); }
  function isHosting(host) { var h = cleanHost(host); return HOSTING.some(function (d) { return endsWith(h, d); }); }
  function isShortener(host) { var h = cleanHost(host); return SHORTENERS.some(function (d) { return endsWith(h, d); }); }

  // Which brand's official site is this? (null if none)
  function officialBrand(host) {
    var h = cleanHost(host);
    for (var b in BRANDS) if (brandOfficial(b, h)) return b;
    return null;
  }
  function isPopular(host) { var h = cleanHost(host); return POPULAR.some(function (d) { return endsWith(h, d); }); }

  // A known, trustworthy organization's own address (not a page that anyone can publish on it).
  function isKnownOfficial(host) {
    var h = cleanHost(host);
    if (isHosting(h) || isShortener(h)) return false;
    return isGov(h) || !!officialBrand(h) || isPopular(h);
  }

  g.MGDomains = {
    cleanHost: cleanHost, registrable: registrable, label: label, isIp: isIp, isGov: isGov, isHosting: isHosting,
    isShortener: isShortener, isTenant: isTenant, officialBrand: officialBrand, isPopular: isPopular, isKnownOfficial: isKnownOfficial,
    brandOfficial: brandOfficial, BRANDS: BRANDS, WEAK_BRANDS: WEAK_BRANDS
  };
})(typeof window !== 'undefined' ? window : globalThis);
