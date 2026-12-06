/*
 * ScamSnap — full assessment of what the user pasted: a message, a link / website, or a crypto address.
 *
 * Four honest results:
 *   high    = scam or impersonation found (strong evidence or a report from a security source)
 *   medium  = suspicious signs, not enough to be sure
 *   low     = no scam signs in the checks that were actually done (never a promise that it is safe)
 *   unknown = not enough information (a check could not run, failed, or the thing can't be checked)
 *
 * What leaves the phone: only website addresses (without anything after "?" or "#") and crypto contract
 * addresses, and only to the services listed in each check. Message text, passwords, codes and personal
 * details are never sent. Recovery phrases are never sent and the user is warned not to share them.
 */
(function (g) {
  'use strict';
  var D = g.MGDomains;
  var RANK = { low: 0, unknown: 1, medium: 2, high: 3 };

  // ---------- Finding links ----------
  // Common endings, every 2-letter country ending, and new endings often seen online. A bare word like
  // "report.pdf" is not a link; anything starting with http(s):// or www. always is.
  var TLDS = 'com|net|org|info|biz|edu|gov|mil|int|io|ai|app|dev|xyz|top|club|online|site|shop|store|icu|click|link|live|life|pro|vip|win|' +
    'bid|loan|work|money|cash|finance|fund|capital|trade|trading|invest|exchange|market|bank|credit|website|space|tech|cloud|digital|' +
    'world|today|news|email|support|help|services|group|global|ltd|inc|company|business|agency|solutions|network|systems|zone|run|fun|' +
    'best|guru|one|plus|cyou|sbs|cfd|rest|bond|beauty|hair|quest|lol|mom|buzz|monster|gay|tokyo|london|nyc|asia|eu|' +
    '[a-z]{2}|xn--[a-z0-9-]+';
  var LINK_RE = new RegExp('(?:https?:\\/\\/|hxxps?:\\/\\/)[^\\s<>"\'«»]+|www\\.[^\\s<>"\'«»]+|' +
    '\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:' + TLDS + ')\\b(?:\\/[^\\s<>"\'«»]*)?', 'gi');
  var FILE_EXT = /\.(pdf|jpe?g|png|gif|docx?|xlsx?|pptx?|txt|mp[34]|mov|zip|rar|csv|heic|webp)$/i;

  function trimLink(u) { return u.replace(/[)\].,!?;:'"״׳»”’]+$/, ''); }

  function findLinks(text) {
    var out = [], seen = {};
    (text.match(LINK_RE) || []).forEach(function (raw) {
      var u = trimLink(raw).replace(/^hxxp/i, 'http');
      if (!/^(https?:\/\/|www\.)/i.test(u)) {
        if (FILE_EXT.test(u)) return;                 // a file name, not a site
        if (/^\d+(\.\d+)+$/.test(u)) return;           // a number like 4.90
      }
      var full = /^https?:\/\//i.test(u) ? u : 'http://' + u;
      var m = full.match(/^(https?):\/\/([^\/?#]*)([^?#]*)/i);
      if (!m) return;
      var authority = m[2], host = D.cleanHost(authority);
      if (!host || host.indexOf('.') === -1) return;
      var key = host + m[3];
      if (seen[key]) return; seen[key] = 1;
      out.push({ raw: u, scheme: /^https?:\/\//i.test(u) ? m[1].toLowerCase() : null, host: host,
        userinfo: authority.indexOf('@') !== -1, path: m[3] || '', domain: D.registrable(host) });
    });
    return out;
  }

  // ---------- Crypto ----------
  var EVM_RE = /\b0x[a-fA-F0-9]{40}\b/g;
  var TRON_RE = /\bT[1-9A-HJ-NP-Za-km-z]{33}\b/g;
  var BTC_RE = /\b(?:bc1[ac-hj-np-z02-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g;
  var SOL_RE = /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g;
  var CRYPTO_WORDS = /(crypto|token|coin|contract|airdrop|presale|nft|defi|dex|swap|wallet|usdt|usdc|eth|ether|bitcoin|btc|bnb|solana|\bsol\b|memecoin|pump|קריפטו|טוקן|מטבע דיגיטלי|ארנק|ביטקוין|криптo|крипт|токен|кошел|монет|بيتكوين|عملة رقمية|عملات رقمية|محفظة|توكن|cripto|krypto|portefeuille|billetera|carteira|portafoglio|加密|代币|钱包|क्रिप्टो|รหัสลับ|คริปโต)/i;

  function findCrypto(text) {
    var contracts = [], wallets = [];
    (text.match(EVM_RE) || []).forEach(function (a) { if (!contracts.some(function (c) { return c.address === a.toLowerCase(); })) contracts.push({ chain: 'evm', address: a.toLowerCase() }); });
    (text.match(TRON_RE) || []).forEach(function (a) { contracts.push({ chain: 'tron', address: a }); });
    var cryptoContext = CRYPTO_WORDS.test(text) || contracts.length > 0;
    if (cryptoContext) {
      (text.match(BTC_RE) || []).forEach(function (a) { wallets.push({ chain: 'bitcoin', address: a }); });
      var stripped = text.replace(LINK_RE, ' ');
      (stripped.match(SOL_RE) || []).forEach(function (a) {
        if (/^T/.test(a) && a.length === 34) return;
        if (wallets.some(function (w) { return w.address === a; })) return;
        if (/[0-9]/.test(a) && /[a-z]/.test(a) && /[A-Z]/.test(a)) contracts.push({ chain: 'solana', address: a });
      });
    }
    return { contracts: contracts, wallets: wallets, context: cryptoContext };
  }

  // 12-24 plain lowercase words and nothing else: very likely a wallet recovery phrase.
  function looksLikeSeed(text) {
    var w = text.trim().toLowerCase().split(/[\s,]+/).filter(Boolean);
    if ([12, 15, 18, 21, 24].indexOf(w.length) === -1) return false;
    return w.every(function (x) { return /^[a-z]{3,8}$/.test(x); });
  }

  // ---------- Signs inside a web address ----------
  var LOGIN_WORDS = /(login|log-in|signin|sign-in|verify|verification|secure|security|account|update|confirm|unlock|suspend|billing|auth|webscr|support|helpdesk|refund|recover|reset|validate|kyc|portal)/;
  var CRYPTO_BAIT = /(airdrop|claim|presale|pre-sale|giveaway|doubler|walletconnect|wallet-connect|connect-wallet|connectwallet|dapp|sync|validate|rectify|restore|recovery|seed|unlock|bonus|reward|mining|stake-now|free-?(btc|eth|usdt|crypto))/;
  var CRYPTO_HOST = /(crypto|coin|token|wallet|usdt|usdc|eth|btc|bnb|nft|defi|swap|dex|chain|meta-?mask|trust-?wallet|ledger|phantom|uniswap|pancake|opensea|binance|coinbase|solana)/;
  var FIN_HOST = /(fund|invest|capital|trade|trading|profit|forex|\bfx|yield|wealth|asset|broker|finance|financ|stock|option|hedge|loan|credit|money|cash|earn|income|bank|pension|mortgage|lending|equity|bourse|birzh|инвест|kapital)/;
  var DOWNLOAD = /\.(apk|xapk|aab|exe|msi|scr|bat|cmd|vbs|ps1|jar|dmg|pkg|ipa|lnk|iso)$/i;

  function deLeet(s) { return s.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't').replace(/\$/g, 's').replace(/rn/g, 'm').replace(/vv/g, 'w'); }

  // A brand glued to words fake sites add ("paypalsecure", "amazon-refund24"). Other glued words ("revolution", "purchase",
  // "petroleum", "telegramme", "teleamazonas") are ordinary words that happen to contain a brand name: not counted.
  var GLUE = /^(login|log|signin|sign|secure|security|verify|verification|validate|confirm|update|account|accounts|support|help|helpdesk|service|services|customer|care|official|online|web|app|pay|payment|payments|billing|bill|refund|refunds|gift|gifts|promo|bonus|reward|rewards|wallet|auth|kyc|track|tracking|delivery|parcel|post|sale|sales|deal|deals|shop|store|offer|offers|free|win|winner|prize|claim|unlock|locked|suspend|suspended|alert|alerts|notice|recovery|reset|id|team|cs|my|us|uk|eu|usa|global|vip|express|plus|new|now|center|centre|portal|mail|card|cards|bank|banking|hk|in|ru|br|mx|de|fr|es|it|cn|jp|ca|au|tr|the|get|go)+$/;
  var TOOL_WORDS = /\b(transcript|thumbnail|grabber|download|downloader|converter|mp3|mp4|video|videos|saver|viewer|stats|fan|fans|news|blog|watch|whats|guide|wiki|tips|forum|academy|tools|toolkit|unblocked|roms|music|lyrics|charts)\b/;
  function gluedBrand(t, b) {
    var i = t.indexOf(b);
    if (i === -1 || t === b) return false;
    var rest = (t.slice(0, i) + t.slice(i + b.length)).replace(/[0-9]/g, '');
    return rest === '' || GLUE.test(rest);
  }
  function brandInHost(host, isPath) {
    // The ending (".com", ".co.uk") is not part of the name: "cell.com" is not "cellcom".
    var reg0 = isPath ? '' : D.registrable(host), tld = reg0.indexOf('.') === -1 ? '' : reg0.slice(reg0.indexOf('.'));
    var tokens = (tld && host.slice(-tld.length) === tld ? host.slice(0, -tld.length) : host).split(/[.\-_]/).filter(Boolean);
    // Customer pages on big service sites ("youtube.fandom.com", "lowes.syf.com"): only the site's own name counts.
    var tenant = D.isTenant && D.isTenant(host);
    var regTokens = D.registrable(host).split(/[.\-_]/);
    var found = null;
    Object.keys(D.BRANDS).some(function (b) {
      if (b.length < 3) return false;
      var weak = D.WEAK_BRANDS[b];
      var inTokens = tokens.indexOf(b) !== -1;
      var inFlat = b.length >= 5 && (tokens.some(function (t) { return gluedBrand(t, b); }) ||
        tokens.some(function (t, i) { return i + 1 < tokens.length && (t + tokens[i + 1] === b || (i + 2 < tokens.length && t + tokens[i + 1] + tokens[i + 2] === b)); }));
      if (!inTokens && !inFlat) return false;
      if (tenant && regTokens.indexOf(b) === -1 && !regTokens.some(function (t) { return gluedBrand(t, b); })) return false;
      if (weak && !(inTokens && LOGIN_WORDS.test(host))) return false;
      // Fan sites and tools named after a brand ("youtube-transcript.io", "whats-on-netflix.com"): the brand is described, not copied.
      if (inTokens && !LOGIN_WORDS.test(host) && TOOL_WORDS.test(regTokens.join(' ')) && regTokens.indexOf(b) !== -1) return false;
      if (D.brandOfficial(b, host)) return false;
      found = b; return true;
    });
    return found;
  }
  function lookalikeBrand(host) {
    var reg = D.registrable(host), lab = D.label(host);
    var plain = deLeet(lab);
    if (plain === lab) return null;
    var hit = null;
    Object.keys(D.BRANDS).some(function (b) {
      if (b.length < 4 || D.WEAK_BRANDS[b]) return false;
      if ((plain === b || plain.split(/[-_]/).indexOf(b) !== -1 || (b.length >= 5 && plain.indexOf(b) !== -1)) && !D.brandOfficial(b, reg)) { hit = b; return true; }
      return false;
    });
    return hit;
  }

  function prettyBrand(b) {
    var NAMES = { paypal: 'PayPal', amazon: 'Amazon', apple: 'Apple', icloud: 'iCloud', microsoft: 'Microsoft', outlook: 'Outlook', google: 'Google',
      gmail: 'Gmail', youtube: 'YouTube', facebook: 'Facebook', instagram: 'Instagram', whatsapp: 'WhatsApp', telegram: 'Telegram', netflix: 'Netflix',
      ebay: 'eBay', aliexpress: 'AliExpress', dhl: 'DHL', fedex: 'FedEx', ups: 'UPS', usps: 'USPS', royalmail: 'Royal Mail', hmrc: 'HMRC', irs: 'IRS',
      binance: 'Binance', coinbase: 'Coinbase', metamask: 'MetaMask', trustwallet: 'Trust Wallet', ledger: 'Ledger', leumi: 'Bank Leumi',
      poalim: 'Bank Hapoalim', bankhapoalim: 'Bank Hapoalim', israelpost: 'Israel Post', doar: 'Israel Post', sberbank: 'Sberbank', gosuslugi: 'Gosuslugi',
      mercadolibre: 'Mercado Libre', mercadopago: 'Mercado Pago', ezpass: 'E-ZPass', westernunion: 'Western Union', bankofamerica: 'Bank of America',
      wellsfargo: 'Wells Fargo', americanexpress: 'American Express', kvish6: 'Kvish 6', btl: 'Bituah Leumi' };
    return NAMES[b] || b.charAt(0).toUpperCase() + b.slice(1);
  }

  function linkSigns(l) {
    var s = [], host = l.host, low = (host + l.path).toLowerCase();
    var official = D.isKnownOfficial(host);
    var brand = D.officialBrand(host);
    if (l.userinfo) s.push({ id: 'userinfo', sev: 'strong' });
    var imp = !official && brandInHost(host);
    if (imp) s.push({ id: 'brand', sev: 'strong', p: { brand: prettyBrand(imp) } });
    var look = !official && !imp && lookalikeBrand(host);
    if (look) s.push({ id: 'lookalike', sev: 'strong', p: { brand: prettyBrand(look) } });
    if (/(^|\.)xn--/.test(host) || /[^\x00-\x7f]/.test(host)) s.push({ id: 'punycode', sev: 'medium' });
    if (D.isIp(host)) s.push({ id: 'ip', sev: 'medium' });
    if (D.isShortener(host)) s.push({ id: 'shortener', sev: 'medium' });
    if (D.isHosting(host)) {
      s.push({ id: 'hosting', sev: 'info' });
      // A free page-builder page that uses a brand's name ("sites.google.com/view/paypal-help").
      var pathBrand = brandInHost(l.path.toLowerCase().replace(/[\/]/g, '.'), true);
      if (pathBrand && !D.isHosting(pathBrand)) s.push({ id: 'brand', sev: 'strong', p: { brand: prettyBrand(pathBrand) } });
    }
    if (DOWNLOAD.test(l.path)) s.push({ id: 'download', sev: /\.(apk|xapk|exe|msi|scr|bat|cmd|vbs|ps1|jar)$/i.test(l.path) ? 'strong' : 'medium' });
    var cryptoHost = CRYPTO_HOST.test(low);
    if (/(seed|recovery-?phrase|secret-?phrase|private-?key|mnemonic)/.test(low)) s.push({ id: 'seed-url', sev: 'strong' });
    else if (cryptoHost && CRYPTO_BAIT.test(low) && !official) s.push({ id: 'crypto-bait', sev: 'medium' });
    if (!official && !imp && LOGIN_WORDS.test(host)) s.push({ id: 'login-words', sev: 'weak' });
    var sub = host.split('.').length - D.registrable(host).split('.').length;
    if (!official && (sub >= 3 || host.length > 45)) s.push({ id: 'long-host', sev: 'weak' });
    if (l.scheme === 'http' && !official) s.push({ id: 'no-https', sev: 'info' });
    var financial = !official && (FIN_HOST.test(D.label(host)) || cryptoHost);
    return { signs: s, official: official, brand: brand, gov: D.isGov(host), financial: financial, crypto: cryptoHost };
  }

  // ---------- Signs in the message text (adds to the existing rules in rules.js) ----------
  // Each: id, strength ('strong' | 'medium'), test(text, ctx).
  var X = {
    seedAsk: /(recovery phrase|seed phrase|secret (recovery )?phrase|mnemonic phrase|12[- ]word|24[- ]word|private key|wallet phrase|מילות (ה)?שחזור|ביטוי (ה)?שחזור|(12|24) מילים|מפתח (ה)?פרטי|сид[- ]?фраз|секретн\w* фраз|фраз\w* восстановлени|мнемоническ|приватн\w* ключ|(12|24) слов|секретн\w* ключ|фраз\w* відновлен|приватн\w* ключ|عبارة (الاسترداد|الاسترجاع|الاستعادة|السر)|الكلمات السرية|(12|24) كلمة|المفتاح الخاص|phrase de récupération|phrase secrète|clé privée|frase (semilla|de recuperación|secreta)|clave privada|wiederherstellungsphrase|seed-phrase|privater schlüssel|frase (de recuperação|semente)|chave privada|frase di recupero|chiave privata|助记词|私钥|恢复短语|सीड फ्रेज|रिकवरी फ्रेज|प्राइवेट की|عبارت بازیابی|کلید خصوصی|วลีกู้คืน|คีย์ส่วนตัว)/i,
    walletConnect: /(connect (your )?wallet|wallet ?connect|link your wallet|validate (your )?wallet|sync (your )?wallet|verify (your )?wallet|claim (your )?(airdrop|tokens?|reward|usdt|eth)|airdrop|חבר(ו|י)? את (ה)?ארנק|חיבור (ה)?ארנק|לחבר ארנק|ארנק דיגיטלי.*(אמת|חבר)|подключи(те)? (свой )?кош|привяжите кош|аирдроп|эйрдроп|airdrop|получи(те)? (токены|награду)|اربط (محفظتك|المحفظة)|ربط المحفظة|اسحب (رموز|توكنات)|connectez (votre )?portefeuille|conecta (tu )?(billetera|cartera|wallet)|verbinde (deine )?wallet|conecte (sua )?carteira|collega (il tuo )?portafoglio|підключ\w* гаман|连接钱包|领取空投|वॉलेट कनेक्ट)/i,
    giftCard: /(gift ?cards?|google play (card|code)|itunes (card|code)|apple (gift )?card|steam (card|code|gift)|amazon (gift )?card|ebay card|razer gold|vanilla (visa|card)|paysafecard|כרטיס(י)? מתנה|גיפט ?קארד|כרטיס גוגל פליי|подарочн\w* карт|карт\w* google play|карт\w* steam|بطاقة (هدايا|هدية|جوجل بلاي|ايتونز|ستيم)|بطاقات (هدايا|جوجل)|carte(s)? cadeau|tarjeta(s)? de regalo|geschenkkarte|gutscheinkarte|cartão(-| )presente|carta regalo|подарунков\w* карт|礼品卡|充值卡|गिफ्ट कार्ड|کارت هدیه|บัตรของขวัญ)/i,
    giftCardAsk: /(buy|purchase|get|send|scratch|code|pay|קנה|קני|תקנה|תקני|לקנות|שלח|תשלח|קוד|купи|купите|пришли|отправ|код|оплат|اشتر|ارسل|أرسل|الرمز|كود|achète|achetez|envoie|code|compra|envía|manda|código|kauf|schick|code|compre|envie|código|compra|invia|codice|купіть|надішл|购买|发送|代码|खरीद|भेज|कोड|بخر|بفرست|کد|ซื้อ|ส่ง|รหัส)/i,
    love: /(my love|my darling|darling|sweetheart|honey|babe|my dear|i love you|i miss you|soulmate|אהוב(י|תי)|מותק|יקיר(י|תי)|אני אוהב(ת)? אותך|מתגעגע|любим(ый|ая)|дорог(ой|ая)|милый|милая|люблю тебя|скучаю|حبيبي|حبيبتي|عزيزي|عزيزتي|أحبك|احبك|اشتقت|mon amour|mon chéri|ma chérie|je t[’']aime|mi amor|cariño|te quiero|te amo|mein schatz|liebling|ich liebe dich|meu amor|querida|querido|amore mio|tesoro|ti amo|коханий|кохана|кохаю|亲爱的|我爱你|मेरी जान|प्रिय|आई लव यू|عشقم|دوستت دارم|ที่รัก|รักคุณ|mahal ko|ፍቅሬ)/i,
    moneyAsk: /(send (me )?(money|\$|€|£|usd)|wire|transfer|western union|moneygram|bitcoin|crypto|usdt|gift ?card|(pay|cover) (the|my|for) (fee|ticket|customs|hospital|visa|flight)|i need \$|need money|loan me|lend me|plane ticket|customs fee|hospital bill|תשלח(י)? (לי )?כסף|תעביר(י)? (לי )?(כסף|סכום)|העברה בנקאית|צריך(ה)? כסף|כרטיס טיסה|מכס|בית חולים|переведи|пришли (мне )?деньги|отправь деньги|нужны деньги|одолжи|на билет|таможн|больниц|أرسل (لي )?(المال|فلوس)|حوّل|حول (لي)?|أحتاج (المال|فلوس)|تذكرة طيران|جمارك|مستشفى|envoie(-moi)? de l[’']argent|virement|billet d[’']avion|douane|hôpital|envíame dinero|transferencia|billete de avión|aduana|hospital|schick mir (bitte )?geld|überweis|flugticket|zoll|krankenhaus|envie dinheiro|transferência|passagem|alfândega|mandami (dei )?soldi|bonifico|biglietto aereo|dogana|ospedale|надішли гроші|переказ|квиток|митниц|лікарн|给我打钱|转账|汇款|机票|海关|医院|पैसे भेज|ट्रांसफर|टिकट|अस्पताल|پول بفرست|انتقال|بلیط|گمرک|بیمارستان|ส่งเงิน|โอนเงิน|ตั๋วเครื่องบิน|ศุลกากร|โรงพยาบาล|padalhan mo ako ng pera)/i,
    remote: /(anydesk|teamviewer|quick ?support|rustdesk|ultraviewer|supremo|ammyy|screen ?connect|remote ?access app|any ?desk|תוכנת השתלטות|השתלטות מרחוק|удаленн\w* доступ|программ\w* для удал|التحكم عن بعد|prise en main à distance|acceso remoto|fernzugriff|acesso remoto|accesso remoto|远程控制|रिमोट एक्सेस)/i,
    appInstall: /(download|install|התקינו|התקן|התקיני|הורידו|הורד|скачайте|скачай|установите|установи|حمّل|حمل|ثبّت|ثبت|téléchargez|installez|descarga|instala|herunterladen|installieren|baixe|instale|scarica|installa|завантаж|встанов|下载|安装|डाउनलोड|इंस्टॉल|دانلود|نصب|ดาวน์โหลด|ติดตั้ง|i-download|i-install)\b.{0,60}(\.apk|app|application|אפליקציה|приложени|додаток|تطبيق|appli|aplicación|anwendung|aplicativo|applicazione|应用|ऐप|برنامه|แอป)/i,
    apkFile: /(^|[\s"'(«:])[^\s\/"'()]{1,80}\.x?apk(?=$|[\s"').,!?»:])/i,
    apkOpen: /(open|install|download|tap|click|פת(ח|חו|חי)|התקינו|התקן|התקיני|הורידו|הורד|לחצו|לחץ|открой|откройте|установи|скачай|افتح|ثبت|ثبّت|حمل|حمّل|ouvre|ouvrez|installe|abre|abra|instala|descarga|öffne|öffnen|installier|apri|installa|scarica|खोल|इंस्टॉल|डाउनलोड|打开|安装|下载|buka|pasang|unduh)/i,
    profit: /((\d+([.,]\d+)?\s?%|x\s?\d{1,3}\b|\d{1,3}\s?x\b)\s*(per|a|every|in a|each)?\s*(day|daily|week|weekly|month|monthly|hour)|guaranteed (profit|return|income|returns)|risk[- ]free (investment|profit|return)|double your (money|crypto|investment|bitcoin)|passive income of|\d+\s?%\s*(ביום|בשבוע|בחודש|יומי|שבועי|חודשי)|רווח (מובטח|יומי)|תשואה מובטחת|ללא סיכון|\d+\s?%\s*(в день|в неделю|в месяц|ежедневно)|гарантированн\w* (доход|прибыл)|без риска|удвои(те)? (деньги|депозит)|\d+\s?%\s*(يوميا|يومياً|في اليوم|أسبوعيا|شهريا)|ربح مضمون|أرباح مضمونة|بدون مخاطر|\d+\s?%\s*(par jour|par semaine|par mois)|rendement garanti|sans risque|\d+\s?%\s*(al día|diario|por semana|al mes)|ganancia(s)? garantizada(s)?|sin riesgo|\d+\s?%\s*(pro tag|täglich|pro woche|pro monat)|garantierte (rendite|gewinne)|ohne risiko|\d+\s?%\s*(ao dia|por dia|por semana|ao mês)|lucro garantido|sem risco|\d+\s?%\s*(al giorno|a settimana|al mese)|profitto garantito|senza rischi|\d+\s?%\s*(на день|щодня|на тиждень|на місяць)|гарантован\w* (дохід|прибут)|每天\s?\d+\s?%|保证收益|稳赚|零风险|गारंटीड (मुनाफा|रिटर्न)|सुनिश्चित लाभ|سود تضمینی|بدون ریسک|กำไรรับประกัน|ไม่มีความเสี่ยง)/i,
    donation: /(donat(e|ion)|charity|fundrais|relief fund|תרומה|תרמו|לתרום|גיוס כספים|пожертв|благотворит|сбор средств|помочь пострадавшим|تبرع|تبرّع|تبرعات|صدقة|جمع التبرعات|faire un don|donation|donar|donación|spende|spenden|doação|doar|donazione|donare|пожертв|благодійн|捐款|捐赠|दान|کمک مالی|اهدا|บริจาค|mag-donate)/i,
    payRisky: /(gift ?card|bitcoin|btc|usdt|crypto|wallet address|western union|moneygram|personal account|private account|cash app|zelle|kaspi|qiwi|כרטיס מתנה|ביטקוין|קריפטו|חשבון פרטי|לחשבון האישי|биткоин|крипт|на карту|личный счет|بيتكوين|عملة رقمية|حساب شخصي|crypto|bitcoin|compte personnel|cuenta personal|privatkonto|conta pessoal|conto personale|особист\w* рахун|比特币|个人账户|बिटकॉइन|बिटकॉइन|نقل به حساب شخصی|บัญชีส่วนตัว)/i,
    boss: /((i am|i'm|this is) (your |the )?(boss|ceo|manager|director)|from the ceo|אני (ה)?(מנכ"ל|מנכ״ל|מנהל|בוס)|המנכ"ל|המנכ״ל|это (ваш |твой )?(директор|руководитель|начальник|шеф)|я (ваш |твой )?(директор|руководитель|начальник|шеф)|أنا (المدير|مديرك|الرئيس)|je suis (votre|ton) (patron|directeur|pdg)|soy (tu|su) (jefe|director)|ich bin (ihr|dein) (chef|geschäftsführer)|sou (o seu|seu) (chefe|diretor)|sono il (tuo|suo) (capo|direttore)|я (ваш|твій) (директор|керівник)|我是(你的)?(老板|总经理|经理))/i,
    bossAsk: /(gift ?card|transfer|wire|payment|buy|purchase|discreet|confidential|urgent|in a meeting|העבר|תעביר|קנה|תקנה|דחוף|בדיסקרטיות|בישיבה|переведи|перевод|купи|срочно|конфиденциально|на совещании|حوّل|تحويل|اشتر|عاجل|سري|في اجتماع|virement|achète|urgent|confidentiel|en réunion|transferencia|compra|urgente|confidencial|reunión|überweisung|kauf|dringend|vertraulich|besprechung|transferência|compre|urgente|reunião|bonifico|compra|urgente|riservato|riunione|переказ|купи|терміново|转账|购买|紧急|开会)/i,
    upfront: /(processing fee|release fee|activation fee|clearance fee|delivery fee to (receive|claim)|pay (a )?(small )?(fee|tax) (to|before) (receive|claim|release|withdraw)|withdrawal fee|unlock (your )?(funds|withdrawal)|עמלת (שחרור|טיפול|הפעלה)|דמי (טיפול|שחרור)|לשלם עמלה כדי|комисси\w* за (вывод|снятие|получение|разблокировку)|оплатите (комиссию|налог) для|رسوم (الإفراج|السحب|التفعيل)|ادفع رسوم|frais de (déblocage|retrait|dossier)|tarifa de (liberación|retiro)|gebühr für (auszahlung|freigabe)|taxa de (liberação|saque)|commissione di (sblocco|prelievo)|комісі\w* за (виведення|розблокування)|手续费|解冻费|提现费)/i,
    cryptoPay: /((send|transfer|deposit|pay) (\d+\s?)?(btc|bitcoin|eth|usdt|crypto|bnb|sol)|to (this|my|the following) (wallet|address)|שלח(ו)? (ביטקוין|קריפטו|usdt)|לכתובת הארנק|переведи(те)? (btc|usdt|крипт)|на (этот )?кошел|أرسل (بيتكوين|usdt|عملات)|إلى المحفظة|envoyez (des )?(btc|usdt|crypto)|envía (btc|usdt|cripto)|sende (btc|usdt|krypto)|envie (btc|usdt|cripto)|invia (btc|usdt|cripto)|转(到|入)(这个)?钱包|打币)/i
  };

  function contextSigns(text, hasLink, crypto) {
    // Look at the wording only: words inside web addresses (like "doar.israelpost.co.il") don't count.
    var t = text.replace(LINK_RE, ' '), s = [];
    if (X.seedAsk.test(t)) s.push({ id: 'seed-ask', sev: 'strong' });
    if (X.walletConnect.test(t)) s.push({ id: 'wallet-connect', sev: hasLink ? 'strong' : 'medium' });
    if (X.giftCard.test(t) && X.giftCardAsk.test(t)) s.push({ id: 'gift-card', sev: 'strong' });
    if (X.love.test(t) && X.moneyAsk.test(t)) s.push({ id: 'romance-money', sev: 'strong' });
    if (X.remote.test(t)) s.push({ id: 'remote-access', sev: 'strong' });
    if (X.appInstall.test(t) && hasLink) s.push({ id: 'app-install', sev: 'medium' });
    // An Android installer file named in the message itself (sent as an attachment, e.g. "wedding invitation.apk" on WhatsApp):
    // real people and companies almost never send these. Stronger when the message also asks to open or install it.
    if (X.apkFile.test(t)) s.push({ id: 'download', sev: X.apkOpen.test(t) ? 'strong' : 'medium' });
    if (X.profit.test(t)) s.push({ id: 'profit-promise', sev: 'strong' });
    if (X.donation.test(t) && (X.payRisky.test(t) || hasLink)) s.push({ id: 'donation', sev: X.payRisky.test(t) ? 'strong' : 'medium' });
    if (X.boss.test(t) && X.bossAsk.test(t)) s.push({ id: 'boss-ask', sev: 'strong' });
    if (X.upfront.test(t)) s.push({ id: 'upfront-fee', sev: 'strong' });
    if (X.cryptoPay.test(t) || (crypto.wallets.length && /(send|pay|transfer|deposit|שלח|תעביר|הפקד|переведи|отправ|оплат|أرسل|حوّل|ادفع|envoy|envía|paga|sende|zahl|envie|pague|invia)/i.test(t))) s.push({ id: 'crypto-pay', sev: 'medium' });
    return s;
  }

  // ---------- Putting it together ----------
  function levelOf(signs) {
    var strong = signs.filter(function (x) { return x.sev === 'strong'; }).length;
    var medium = signs.filter(function (x) { return x.sev === 'medium'; }).length;
    var weak = signs.filter(function (x) { return x.sev === 'weak'; }).length;
    if (strong) return 'high';
    if (medium >= 2) return 'high';
    if (medium || weak >= 2) return 'medium';
    return null;
  }
  function maxLevel(a, b) { return RANK[a] >= RANK[b] ? a : b; }

  function mkCheck(id, status, extra) { var c = { id: id, status: status }; for (var k in extra || {}) c[k] = extra[k]; return c; }

  // Synchronous part: everything that runs on the phone.
  function local(text, opts) {
    opts = opts || {};
    var config = opts.config || (g.MG_CONFIG || {});
    text = String(text || '').trim();
    var now = opts.now || new Date();
    var r = { text: text, findings: [], links: [], contracts: [], wallets: [], checks: [], notes: [], at: now.toISOString() };

    if (!text) { r.kind = 'empty'; r.level = 'unknown'; return r; }
    if (looksLikeSeed(text)) {
      r.kind = 'secret'; r.level = 'unknown';
      r.findings.push({ id: 'seed-pasted', sev: 'strong' });
      r.notes.push('seed-never');
      return r;
    }

    var links = findLinks(text);
    var crypto = findCrypto(text);
    var bare = text.replace(LINK_RE, ' ').replace(EVM_RE, ' ').replace(/\s+/g, ' ').trim();
    var wordCount = bare ? bare.split(' ').filter(function (w) { return /[\p{L}\p{N}]{2,}/u.test(w); }).length : 0;
    // Chinese, Japanese and Thai are written without spaces: count about two letters as one word.
    var noSpaceLetters = (bare.match(/[\u0E00-\u0E7F\u3040-\u30FF\u3400-\u9FFF]/g) || []).length;
    if (noSpaceLetters) wordCount += Math.floor(noSpaceLetters / 2);
    r.kind = (crypto.contracts.length && wordCount <= 3) ? 'crypto' : (links.length && wordCount <= 3) ? 'link' : 'message';
    r.contracts = crypto.contracts; r.wallets = crypto.wallets;

    // Message text: the existing rules (also used by the automatic alert) + the context rules above.
    var msgLevel = null, msgSigns = [];
    if (r.kind === 'message') {
      var a = g.MGRules.analyze(text);
      var hits = a.hits.filter(function (h) { return h.id !== 'unofficial-tld' || a.hits.length > 1; });
      hits.forEach(function (h) { r.findings.push({ id: 'rule:' + h.id, sev: h.severity === 'high' ? 'strong' : 'medium', rule: h }); });
      msgLevel = a.level === 'high' ? 'high' : a.level === 'medium' ? 'medium' : 'low';
      // A normal message the server list marks as safe (it was wrongly flagged before): no extra context signs either.
      msgSigns = g.MGRules.isSafe && g.MGRules.isSafe(text) ? [] : contextSigns(text, links.length > 0, crypto);
      msgSigns.forEach(function (s) { r.findings.push(s); });
      msgLevel = maxLevel(msgLevel, levelOf(msgSigns) || 'low');
      r.checks.push(mkCheck('text', 'done'));
      if (wordCount < 3 && !links.length && !crypto.contracts.length && msgLevel === 'low') { msgLevel = 'unknown'; r.notes.push('too-short'); }
    } else {
      // A link or contract with a few words: still look for strong context words.
      msgSigns = contextSigns(text, links.length > 0, crypto);
      msgSigns.forEach(function (s) { r.findings.push(s); });
      msgLevel = levelOf(msgSigns);
    }

    // Links.
    var anyFinancial = false, anyCrypto = crypto.context;
    r.links = links.slice(0, 6).map(function (l) {
      var ls = linkSigns(l);
      l.signs = ls.signs; l.official = ls.official; l.brand = ls.brand; l.gov = ls.gov; l.financial = ls.financial;
      if (ls.financial) anyFinancial = true;
      if (ls.crypto) anyCrypto = true;
      l.level = levelOf(ls.signs.filter(function (x) { return x.sev !== 'info'; }));
      if (!l.level) l.level = l.official ? 'low' : 'unknown';
      return l;
    });
    if (links.length) r.checks.push(mkCheck('link-signs', 'done'));

    // Online checks are added (or marked as unavailable) by online(); here they start as "pending".
    var needSite = r.links.some(function (l) { return !l.official; });
    if (needSite) {
      r.checks.push(mkCheck('domain-age', 'pending'));
      r.checks.push(mkCheck('reputation', config.linkCheckUrl ? 'pending' : 'not-connected'));
      r.checks.push(mkCheck('site-content', 'not-done'));
    }
    if (crypto.contracts.length) r.checks.push(mkCheck('token', config.linkCheckUrl ? 'pending' : 'not-connected'));
    if (r.kind === 'message') r.checks.push(mkCheck('sender', 'not-possible'));
    if (anyFinancial || (anyCrypto && r.kind !== 'message') || r.findings.some(function (f) { return f.id === 'profit-promise' || f.id === 'rule:investment'; })) {
      r.checks.push(mkCheck('regulator', 'manual'));
    }
    if (anyCrypto || crypto.contracts.length) r.notes.push('crypto-risk');
    r.financial = anyFinancial; r.crypto = anyCrypto;
    r.msgLevel = msgLevel;
    decide(r);
    return r;
  }

  // The final result from everything known so far.
  function decide(r) {
    var level = r.msgLevel || null;
    var linkLevels = r.links.map(function (l) { return l.level; });
    var tokenLevel = r.tokenLevel || null;
    var parts = linkLevels.concat(tokenLevel ? [tokenLevel] : []).concat(r.reportLevel ? [r.reportLevel] : []);
    if (r.contracts.length && !tokenLevel) parts.push('unknown');
    if (r.kind === 'message') {
      // A normal-looking message with an unverified link can't be called clean.
      parts.forEach(function (p) { level = maxLevel(level || 'low', p); });
    } else {
      parts.forEach(function (p) { level = level ? maxLevel(level, p) : p; });
    }
    if (!level) level = 'unknown';
    // Signs found in the text are stronger than "unknown".
    r.level = level;
  }

  // ---------- Online checks ----------
  function defaultHttp(url, o) {
    o = o || {};
    var Cap = g.Capacitor, P = Cap && Cap.Plugins;
    var native = Cap && Cap.isNativePlatform && Cap.isNativePlatform() && P && P.CapacitorHttp;
    var timeout = o.timeout || 8000;
    if (native) {
      return P.CapacitorHttp.request({ url: url, method: o.method || 'GET', headers: o.headers || { Accept: 'application/json' },
        data: o.body, connectTimeout: timeout, readTimeout: timeout }).then(function (res) {
        var data = res.data;
        if (typeof data === 'string') { try { data = JSON.parse(data); } catch (e) {} }
        return { status: res.status, data: data };
      });
    }
    var ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = ctl && setTimeout(function () { ctl.abort(); }, timeout);
    return fetch(url, { method: o.method || 'GET', headers: o.headers || { Accept: 'application/json' },
      body: o.body ? JSON.stringify(o.body) : undefined, signal: ctl && ctl.signal }).then(function (res) {
      return res.text().then(function (t) { var d = t; try { d = JSON.parse(t); } catch (e) {} return { status: res.status, data: d }; });
    }).finally(function () { if (timer) clearTimeout(timer); });
  }

  // RDAP = the official public registration record of a domain (run by the registries; no key, only the domain is sent).
  function domainAge(domain, http) {
    return http('https://rdap.org/domain/' + encodeURIComponent(domain), { timeout: 8000 }).then(function (res) {
      if (res.status === 404) return { status: 'no-record' };
      if (res.status !== 200 || !res.data || typeof res.data !== 'object') return { status: 'failed' };
      var ev = (res.data.events || []).filter(function (e) { return /registration/i.test(e.eventAction || ''); })[0];
      if (!ev || !ev.eventDate) return { status: 'no-date' };
      var created = new Date(ev.eventDate);
      if (isNaN(created)) return { status: 'no-date' };
      return { status: 'done', created: created.toISOString() };
    }, function () { return { status: 'failed' }; });
  }

  // The account session: the server runs these checks only during the free week or with a subscription.
  function sessionToken() { return (g.MGAccount && g.MGAccount.token && g.MGAccount.token()) || undefined; }

  function stripUrl(l) { return (l.scheme || 'http') + '://' + l.host + (l.path || ''); }

  function setCheck(r, id, status, extra) {
    var c = r.checks.filter(function (x) { return x.id === id; })[0];
    if (!c) { c = { id: id }; r.checks.push(c); }
    c.status = status; for (var k in extra || {}) c[k] = extra[k];
    return c;
  }

  function online(r, opts) {
    opts = opts || {};
    var http = opts.http || defaultHttp;
    var config = opts.config || g.MG_CONFIG || {};
    var now = opts.now || new Date();
    var jobs = [];
    var unofficial = r.links.filter(function (l) { return !l.official; });

    if (unofficial.length) {
      var domains = [];
      unofficial.forEach(function (l) { if (!D.isIp(l.host) && domains.indexOf(l.domain) === -1) domains.push(l.domain); });
      domains = domains.slice(0, 3);
      if (!domains.length) setCheck(r, 'domain-age', 'not-applicable');
      else jobs.push(Promise.all(domains.map(function (d) { return domainAge(d, http).then(function (x) { x.domain = d; return x; }); })).then(function (res) {
        var done = res.filter(function (x) { return x.status === 'done'; });
        setCheck(r, 'domain-age', done.length ? 'done' : (res.some(function (x) { return x.status === 'no-record' || x.status === 'no-date'; }) ? 'no-record' : 'failed'),
          { source: 'RDAP', time: now.toISOString(), results: res });
        res.forEach(function (x) {
          if (x.status !== 'done') return;
          var days = Math.floor((now - new Date(x.created)) / 86400000);
          x.days = days;
          r.links.forEach(function (l) {
            if (l.domain !== x.domain) return;
            l.ageDays = days; l.created = x.created;
            var ctx = l.financial || r.crypto || r.financial || l.signs.some(function (s) { return s.sev === 'strong' || s.sev === 'medium'; }) ||
              r.findings.some(function (f) { return f.sev === 'strong'; });
            // A new site is a warning sign, not proof: on its own (even for an investment site) it gives "suspicious".
            if (days < 30) l.signs.push({ id: 'new-domain', sev: 'medium', p: { days: days } });
            else if (days < 180) l.signs.push({ id: 'young-domain', sev: ctx ? 'medium' : 'weak', p: { days: days } });
          });
        });
      }));

      if (config.linkCheckUrl) {
        var urls = unofficial.map(stripUrl).slice(0, 6);
        jobs.push(http(config.linkCheckUrl.replace(/\/$/, '') + '/check', { method: 'POST', body: { urls: urls, token: sessionToken() }, headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, timeout: 12000 })
          .then(function (res) {
            if (res.status !== 200 || !res.data || !res.data.results) { setCheck(r, 'reputation', 'failed', { time: now.toISOString() }); return; }
            var srcs = res.data.sources || [];
            var anyFailed = res.data.results.some(function (x) { return x.error; });
            setCheck(r, 'reputation', anyFailed ? 'partial' : 'done', { source: srcs.join(', '), time: res.data.checkedAt || now.toISOString() });
            res.data.results.forEach(function (x, i) {
              var l = unofficial[i]; if (!l) return;
              l.repChecked = !x.error;
              (x.flags || []).forEach(function (f) { l.signs.push({ id: 'reported', sev: 'strong', p: { source: f.source, threat: f.threat } }); });
              // Several different ScamSnap users reported this site as a scam.
              if (x.userReports >= 3) l.signs.push({ id: 'user-reported', sev: 'medium', p: { n: x.userReports } });
              if (x.finalUrl) {
                var fh = D.cleanHost(x.finalUrl);
                if (fh && D.registrable(fh) !== l.domain) {
                  l.redirect = fh;
                  var sub = linkSigns({ host: fh, path: '', scheme: 'https', userinfo: false });
                  l.signs.push({ id: 'redirect', sev: 'info', p: { host: fh } });
                  sub.signs.forEach(function (s) { if (s.sev === 'strong' || s.sev === 'medium') l.signs.push(s); });
                }
              }
            });
          }, function () { setCheck(r, 'reputation', 'failed', { time: now.toISOString() }); }));
      } else setCheck(r, 'reputation', 'not-connected');
    }

    // Phone numbers in the message that several ScamSnap users reported (sent only in coded form).
    if (config.linkCheckUrl && g.MGFeedback && r.kind === 'message') {
      jobs.push(g.MGFeedback.hashPhones(r.text || '').then(function (ph) {
        if (!ph.length) return;
        return http(config.linkCheckUrl.replace(/\/$/, '') + '/reported', { method: 'POST', body: { phones: ph, token: sessionToken() }, headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, timeout: 8000 })
          .then(function (res) {
            var hits = res && res.status === 200 && res.data && res.data.phones ? res.data.phones.filter(function (x) { return x.n >= 3; }) : [];
            if (hits.length) {
              r.findings.push({ id: 'phone-reported', sev: 'medium', p: { n: Math.max.apply(null, hits.map(function (x) { return x.n; })) } });
              r.reportLevel = 'medium';
            }
          }, function () {});
      }, function () {}));
    }

    if (r.contracts.length) {
      if (config.linkCheckUrl) {
        jobs.push(http(config.linkCheckUrl.replace(/\/$/, '') + '/token', { method: 'POST', body: { contracts: r.contracts.slice(0, 3), token: sessionToken() }, headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, timeout: 15000 })
          .then(function (res) {
            if (res.status !== 200 || !res.data || !res.data.results) { setCheck(r, 'token', 'failed', { time: now.toISOString() }); return; }
            setCheck(r, 'token', 'done', { source: res.data.source || 'GoPlus Security', time: res.data.checkedAt || now.toISOString() });
            var lvl = null;
            res.data.results.forEach(function (x) {
              if (!x.found) { r.findings.push({ id: 'token-not-found', sev: 'info', p: { chain: x.chain || '' } }); lvl = maxLevel(lvl || 'unknown', 'unknown'); return; }
              var s = [];
              if (x.honeypot || x.cannotSell) s.push({ id: 'token-honeypot', sev: 'strong' });
              if (x.sellTax >= 0.1 || x.buyTax >= 0.1) s.push({ id: 'token-tax', sev: 'medium', p: { tax: Math.round(Math.max(x.sellTax || 0, x.buyTax || 0) * 100) } });
              if (x.ownerCanChangeBalance || x.hiddenOwner || x.canTakeBackOwnership) s.push({ id: 'token-owner', sev: 'medium' });
              if (x.mintable) s.push({ id: 'token-mint', sev: 'weak' });
              if (x.openSource === false) s.push({ id: 'token-closed', sev: 'weak' });
              s.forEach(function (y) { r.findings.push(y); });
              lvl = maxLevel(lvl || 'low', levelOf(s) || 'low');
            });
            r.tokenLevel = lvl || 'unknown';
          }, function () { setCheck(r, 'token', 'failed', { time: now.toISOString() }); }));
      } else setCheck(r, 'token', 'not-connected');
    }

    return Promise.all(jobs).then(function () {
      // Recompute every link's result with what we learned.
      r.links.forEach(function (l) {
        var lvl = levelOf(l.signs.filter(function (x) { return x.sev !== 'info'; }));
        if (lvl) { l.level = lvl; return; }
        if (l.official) { l.level = 'low'; return; }
        // An unknown site is "no signs found" only if a reputation service checked it AND it is not brand new.
        var ageOk = typeof l.ageDays === 'number' ? l.ageDays >= 365 : false;
        var hosting = l.signs.some(function (s) { return s.id === 'hosting' || s.id === 'shortener'; });
        l.level = (l.repChecked && ageOk && !hosting) ? 'low' : 'unknown';
      });
      decide(r);
      return r;
    });
  }

  g.MGAssess = { local: local, online: online, findLinks: findLinks, findCrypto: findCrypto, linkSigns: linkSigns, looksLikeSeed: looksLikeSeed, RANK: RANK };
})(typeof window !== 'undefined' ? window : globalThis);
