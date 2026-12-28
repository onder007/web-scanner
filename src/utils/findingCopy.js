// src/utils/findingCopy.js
// Plain title, "why it matters" and impact text (EN/TR) of findings for the site owner.
// finding.title stays the technical name. Only display text is produced here.
// Keys match the titles produced by the detectors (src/security/*.js and background.js) exactly:
// exact match for fixed titles, a ^...$ anchored regex for titles with variable parts.
// The plain title contains no name, value or parameter.

import { translateTitle } from './findingTranslator.js';

// { en: [title, why], tr: [title, why] }
const COPY = {
  // ── HTTPS ──────────────────────────────────────────────────────────────────
  'HTTPS Not Enabled': {
    en: ['Site is not encrypted', "Passwords and form entries travel in plain text and can be read or changed on the way. Browsers also mark the site as \"Not secure\"."],
    tr: ['Site şifreli bağlantı kullanmıyor', 'Şifreler ve form bilgileri açık metin olarak gider, yolda okunabilir veya değiştirilebilir. Tarayıcılar da siteyi "Güvenli değil" diye işaretler.'],
  },
  'HTTPS Enabled': {
    en: ['Site uses an encrypted connection', 'Traffic between visitors and the site is encrypted with HTTPS.'],
    tr: ['Site şifreli bağlantı kullanıyor', 'Ziyaretçilerle site arasındaki trafik HTTPS ile şifreleniyor.'],
  },
  'HTTP Version Accessible — No Redirect to HTTPS': {
    en: ["The http:// address doesn't send visitors to HTTPS", 'Anyone who types the address without https:// stays on the unencrypted version, where their traffic can be read or changed.'],
    tr: ["http:// adresi ziyaretçiyi HTTPS'e yönlendirmiyor", "Adresi https:// olmadan yazan ziyaretçi şifresiz sürümde kalır. Trafiği okunabilir veya değiştirilebilir."],
  },
  'HTTP to HTTPS Redirect Configured': {
    en: ['The http:// address redirects to HTTPS', 'Visitors who type the address without https:// are moved to the encrypted version.'],
    tr: ["http:// adresi HTTPS'e yönlendiriyor", 'Adresi https:// olmadan yazan ziyaretçiler şifreli sürüme aktarılıyor.'],
  },
  'Page Could Not Be Fetched for Analysis': {
    en: ["The page couldn't be loaded for checking", "Header, cookie and content checks were skipped. Check that the site is up and try again."],
    tr: ['Sayfa kontrol için yüklenemedi', 'Başlık, çerez ve içerik kontrolleri atlandı. Sitenin açık olduğundan emin olup tekrar deneyin.'],
  },
  'Security Headers Could Not Be Inspected': {
    en: ["Security headers couldn't be checked", "The response headers weren't readable, so most checks didn't run and no grade is given."],
    tr: ['Güvenlik başlıkları kontrol edilemedi', 'Yanıt başlıkları okunamadı. Kontrollerin çoğu çalışmadı, bu yüzden not verilmedi.'],
  },

  // ── Security headers ───────────────────────────────────────────────────────
  'Missing Security Header: Strict-Transport-Security (HSTS)': {
    en: ["Browsers aren't told to always use HTTPS", "A visitor's first visit can still go over plain HTTP, where someone on the same Wi-Fi can send them to a fake page. HSTS closes that gap."],
    tr: ['Tarayıcılara her zaman HTTPS kullanmaları söylenmiyor', 'Ziyaretçinin ilk isteği yine şifresiz HTTP ile gidebilir ve aynı Wi-Fi ağındaki biri onu sahte bir sayfaya yönlendirebilir. HSTS bu açığı kapatır.'],
  },
  'Weak Security Header: Strict-Transport-Security (HSTS)': {
    en: ['The "always use HTTPS" rule expires too soon', 'The HSTS max-age is under one day, so browsers quickly forget to insist on HTTPS.'],
    tr: ['"Her zaman HTTPS" kuralının süresi çok kısa', 'HSTS max-age değeri bir günden az. Tarayıcılar HTTPS zorunluluğunu kısa sürede unutur.'],
  },
  'Security Header Present: Strict-Transport-Security (HSTS)': {
    en: ['Browsers are told to always use HTTPS', "HSTS makes returning visitors' browsers connect over HTTPS only."],
    tr: ['Tarayıcılara her zaman HTTPS kullanmaları söyleniyor', 'HSTS, siteye tekrar gelen ziyaretçilerin tarayıcısının yalnızca HTTPS ile bağlanmasını sağlar.'],
  },
  'Missing Security Header: Content-Security-Policy (CSP)': {
    en: ['No rule limiting which scripts can run', "If an attacker manages to slip a script into a page, nothing stops the browser from running it. A Content Security Policy (CSP) is the main defense."],
    tr: ['Hangi scriptlerin çalışacağını sınırlayan kural yok', 'Bir saldırgan sayfaya script eklemeyi başarırsa tarayıcının onu çalıştırmasını engelleyen bir şey olmaz. Buna karşı ana koruma CSP\'dir.'],
  },
  'Security Header Present: Content-Security-Policy (CSP)': {
    en: ['A rule limits which scripts can run', 'The site sends a Content Security Policy (CSP), which limits where scripts and other content can load from.'],
    tr: ['Hangi scriptlerin çalışacağını sınırlayan bir kural var', 'Site bir CSP gönderiyor. CSP, script ve diğer içeriklerin nereden yüklenebileceğini sınırlar.'],
  },
  'Missing Security Header: X-Content-Type-Options': {
    en: ['Browsers may guess file types', 'Without this header, a browser can treat an uploaded file as a script and run it.'],
    tr: ['Tarayıcılar dosya türünü tahmin edebilir', 'Bu başlık olmadan tarayıcı, siteye yüklenmiş bir dosyayı script sanıp çalıştırabilir.'],
  },
  'Weak Security Header: X-Content-Type-Options': {
    en: ['File type protection is set incorrectly', 'The value is not "nosniff", so browsers ignore the header.'],
    tr: ['Dosya türü koruması yanlış ayarlanmış', 'Değer "nosniff" değil, bu yüzden tarayıcılar başlığı yok sayar.'],
  },
  'Security Header Present: X-Content-Type-Options': {
    en: ["Browsers won't guess file types", 'X-Content-Type-Options: nosniff stops browsers from opening a file as a different type.'],
    tr: ['Tarayıcılar dosya türünü tahmin etmiyor', 'X-Content-Type-Options: nosniff, tarayıcının bir dosyayı başka türdeymiş gibi açmasını engeller.'],
  },
  'Missing Security Header: X-Frame-Options': {
    en: ['Other sites can embed your pages', "A malicious site can show your page inside an invisible frame and trick visitors into clicking buttons they can't see (clickjacking)."],
    tr: ['Sayfalarınız başka sitelere gömülebilir', 'Kötü niyetli bir site sayfanızı görünmez bir çerçevede açıp ziyaretçiyi göremediği butonlara tıklatabilir (clickjacking).'],
  },
  'Weak Security Header: X-Frame-Options': {
    en: ['Embedding protection is set incorrectly', 'X-Frame-Options is not DENY or SAMEORIGIN, or the CSP frame-ancestors rule allows any site (* or https:). Other sites can still embed your pages.'],
    tr: ['Gömülme koruması yanlış ayarlanmış', 'X-Frame-Options DENY veya SAMEORIGIN değil ya da CSP frame-ancestors kuralı her siteye izin veriyor (* veya https:). Başka siteler sayfalarınızı yine gömebilir.'],
  },
  'Security Header Present: X-Frame-Options': {
    en: ["Other sites can't embed your pages", 'X-Frame-Options or CSP frame-ancestors stops other sites from showing your pages in a frame.'],
    tr: ['Sayfalarınız başka sitelere gömülemiyor', 'X-Frame-Options veya CSP frame-ancestors, başka sitelerin sayfalarınızı çerçeve içinde göstermesini engeller.'],
  },
  'Missing Security Header: Referrer-Policy': {
    en: ['Full page addresses may be shared with other sites', 'When a visitor follows a link to another site, the full address of your page can be sent along, including any private details in it.'],
    tr: ['Sayfa adresleri başka sitelere tam olarak gidebilir', 'Ziyaretçi başka bir siteye giden linke tıkladığında sayfanızın tam adresi, içindeki özel bilgilerle birlikte gönderilebilir.'],
  },
  'Security Header Present: Referrer-Policy': {
    en: ['Page addresses shared with other sites are limited', 'Referrer-Policy controls how much of your page address other sites receive.'],
    tr: ['Başka sitelere giden sayfa adresi sınırlı', 'Referrer-Policy, sayfa adresinin ne kadarının başka sitelere gideceğini belirler.'],
  },
  'Missing Security Header: Permissions-Policy': {
    en: ["Browser features like the camera aren't restricted", "Permissions-Policy switches off features your site doesn't use, such as camera, microphone and location, so embedded or injected code can't ask for them."],
    tr: ['Kamera gibi tarayıcı özellikleri kısıtlanmamış', 'Permissions-Policy, sitenizin kullanmadığı kamera, mikrofon ve konum gibi özellikleri kapatır. Böylece gömülü veya sonradan eklenen kod bunları isteyemez.'],
  },
  'Security Header Present: Permissions-Policy': {
    en: ['Browser features like the camera are restricted', 'Permissions-Policy limits which browser features the page and embedded content can use.'],
    tr: ['Kamera gibi tarayıcı özellikleri kısıtlanmış', 'Permissions-Policy, sayfanın ve gömülü içeriklerin hangi tarayıcı özelliklerini kullanabileceğini sınırlar.'],
  },

  // ── CSP details ────────────────────────────────────────────────────────────
  'CSP Does Not Restrict Script Sources': {
    en: ["Your CSP doesn't limit scripts", 'The policy exists but has no script-src or default-src, so any script can still run.'],
    tr: ['CSP scriptleri sınırlamıyor', 'Politika var ama script-src veya default-src içermiyor, yani her script yine çalışabilir.'],
  },
  "CSP Allows Inline Scripts ('unsafe-inline')": {
    en: ['Your CSP lets scripts written into the page run', "'unsafe-inline' allows any script inside the page, which is exactly what an XSS attack adds. The policy gives little protection this way."],
    tr: ['CSP sayfaya yazılan scriptlerin çalışmasına izin veriyor', "'unsafe-inline' sayfanın içindeki her scripte izin verir. XSS saldırısı da tam olarak böyle bir script ekler, bu haliyle CSP pek koruma sağlamaz."],
  },
  "CSP Allows eval() ('unsafe-eval')": {
    en: ['Your CSP lets scripts turn text into code', "'unsafe-eval' allows eval() and similar functions, which makes some attacks easier to carry out."],
    tr: ['CSP scriptlerin metni koda çevirmesine izin veriyor', "'unsafe-eval', eval() ve benzeri fonksiyonlara izin verir. Bu, bazı saldırıları kolaylaştırır."],
  },
  'CSP Script Policy Allows Any Host': {
    en: ['Your CSP allows scripts from any site', 'A source like *, https: or data: matches every host, so an attacker could load a script from a site they control.'],
    tr: ['CSP her siteden script yüklenmesine izin veriyor', '*, https: veya data: gibi bir kaynak her sunucuyla eşleşir. Saldırgan kendi sitesinden script yükleyebilir.'],
  },
  "Missing object-src 'none' in CSP": {
    en: ["Your CSP doesn't block old plugin content", "Without object-src 'none', <object> and <embed> tags can load plugin content that gets around parts of the policy."],
    tr: ['CSP eski eklenti içeriklerini engellemiyor', "object-src 'none' olmadan <object> ve <embed> etiketleri, politikanın bir kısmını aşan eklenti içeriği yükleyebilir."],
  },
  'Missing base-uri Restriction in CSP': {
    en: ["Your CSP doesn't lock the page's base address", 'An injected <base> tag could make the page load its scripts from another site. base-uri prevents this.'],
    tr: ['CSP sayfanın temel adresini kilitlemiyor', 'Sayfaya eklenen bir <base> etiketi, scriptlerin başka bir siteden yüklenmesine yol açabilir. base-uri bunu engeller.'],
  },

  // ── Cookies ────────────────────────────────────────────────────────────────
  'Cookie Missing Secure Flag': {
    en: ['Cookie can be sent without encryption', 'Without the Secure attribute, the browser may send this cookie over plain HTTP, where it can be read on the network.'],
    tr: ['Çerez şifresiz bağlantıda da gönderilebilir', 'Secure özelliği olmadan tarayıcı bu çerezi şifresiz HTTP ile de gönderebilir. Çerez ağda okunabilir.'],
  },
  'Cookie Missing Secure Flag (session)': {
    en: ['Session cookie can be sent without encryption', "Without the Secure attribute, the browser may send this login cookie over plain HTTP. Anyone who reads it on the network can take over the visitor's session."],
    tr: ['Oturum çerezi şifresiz bağlantıda da gönderilebilir', 'Secure özelliği olmadan tarayıcı bu giriş çerezini şifresiz HTTP ile de gönderebilir. Çerezi ağda okuyan kişi ziyaretçinin oturumunu ele geçirebilir.'],
  },
  'Cookie Missing HttpOnly Flag': {
    en: ['Cookie readable by page scripts', 'Without HttpOnly, any script on the page can read this cookie, so an injected script could steal it.'],
    tr: ['Çerez sayfadaki scriptlerce okunabilir', 'HttpOnly olmadan sayfadaki her script bu çerezi okuyabilir. Sayfaya eklenen kötü niyetli bir script onu çalabilir.'],
  },
  'Cookie Missing HttpOnly Flag (session)': {
    en: ['Session cookie readable by page scripts', "Without HttpOnly, any script on the page can read this login cookie. An injected script could steal it and take over the visitor's session."],
    tr: ['Oturum çerezi sayfadaki scriptlerce okunabilir', 'HttpOnly olmadan sayfadaki her script bu giriş çerezini okuyabilir. Sayfaya eklenen kötü niyetli bir script onu çalıp ziyaretçinin oturumunu ele geçirebilir.'],
  },
  'Cookie Missing or Weak SameSite Attribute': {
    en: ['Cookie is sent along with requests from other sites', "Without a strict SameSite setting, another site can make the browser send this cookie and perform actions in the visitor's name (CSRF)."],
    tr: ['Çerez başka sitelerden gelen isteklerle de gönderiliyor', 'SameSite sıkı ayarlanmazsa başka bir site, tarayıcının bu çerezi göndermesini sağlayıp ziyaretçi adına işlem yapabilir (CSRF).'],
  },
  'Cookie Security Flags Set': {
    en: ['Cookies use secure settings', 'The cookies set by this page use Secure, HttpOnly and SameSite.'],
    tr: ['Çerezler güvenli ayarlarla gönderiliyor', 'Bu sayfanın gönderdiği çerezler Secure, HttpOnly ve SameSite kullanıyor.'],
  },

  // ── CORS ───────────────────────────────────────────────────────────────────
  'CORS Misconfiguration: Wildcard Origin with Credentials': {
    en: ["Cross-site access rules are set inconsistently", "The server allows every site and also allows logged-in requests. Browsers block this exact pair, but it suggests origin checks may be missing elsewhere too."],
    tr: ['Siteler arası erişim kuralları tutarsız ayarlanmış', 'Sunucu her siteye ve oturumlu isteklere aynı anda izin veriyor. Tarayıcılar bu birleşimi engeller ama origin kontrolünün başka yerlerde de eksik olabileceğini gösterir.'],
  },
  'Overly Permissive CORS: Wildcard Origin Allowed': {
    en: ["Any site can read this page's responses", "Access-Control-Allow-Origin: * lets scripts on any website read the response. That's fine for public data, not for anything private."],
    tr: ['Her site bu sayfanın yanıtlarını okuyabilir', 'Access-Control-Allow-Origin: * her sitedeki scriptlerin yanıtı okumasına izin verir. Herkese açık veri için sorun değildir, özel veri için uygun değildir.'],
  },
  'CORS Credentials Allowed — Verify Origin Validation': {
    en: ['Other sites may send logged-in requests', 'Logged-in requests from other sites are allowed. If the server trusts the wrong sites, they can read private data.'],
    tr: ['Başka siteler oturumlu istek gönderebilir', 'Başka sitelerden gelen oturumlu isteklere izin veriliyor. Sunucu yanlış sitelere güveniyorsa bu siteler özel verileri okuyabilir.'],
  },

  // ── Sensitive files ────────────────────────────────────────────────────────
  'Potential Environment File Exposed': {
    en: ['A secrets file (.env) may be publicly reachable', '.env files usually hold database passwords and API keys. If it can be downloaded, anyone can use them.'],
    tr: ['Gizli ayar dosyası (.env) herkese açık olabilir', '.env dosyaları genellikle veritabanı şifrelerini ve API anahtarlarını tutar. İndirilebiliyorsa bunları herkes kullanabilir.'],
  },
  'Potential Git Repository Exposed': {
    en: ["The site's code history (.git) may be downloadable", 'An exposed .git folder lets anyone download the source code, often with passwords and keys in its history.'],
    tr: ['Sitenin kod geçmişi (.git) indirilebilir olabilir', 'Açıkta kalan .git klasörüyle herkes kaynak kodu indirebilir. Kod geçmişinde çoğu zaman şifre ve anahtarlar da bulunur.'],
  },
  'Potential Admin Panel Detected': {
    en: ['A link to an admin login page was found', 'Admin pages are a common target for password guessing. Use strong passwords, two-step login or an IP restriction.'],
    tr: ['Yönetim paneli giriş sayfasına link bulundu', 'Yönetim sayfaları şifre deneme saldırılarının sık hedefidir. Güçlü şifre, iki adımlı giriş veya IP kısıtlaması kullanın.'],
  },
  'Potential Backup File or Directory': {
    en: ['A backup file or folder may be public', 'Backups often contain the whole database or source code. If they can be downloaded, that data is exposed.'],
    tr: ['Yedek dosyası veya klasörü herkese açık olabilir', 'Yedekler çoğu zaman veritabanının ya da kaynak kodun tamamını içerir. İndirilebiliyorsa bu veriler açıkta demektir.'],
  },
  'Potential Configuration Resource': {
    en: ['A configuration file may be public', 'Configuration files can reveal passwords, internal addresses and how the site is set up.'],
    tr: ['Yapılandırma dosyası herkese açık olabilir', 'Yapılandırma dosyaları şifreleri, iç adresleri ve sitenin nasıl kurulduğunu ortaya çıkarabilir.'],
  },
  'Potential Debug Endpoint': {
    en: ['A debugging page may be public', 'Debug pages can show error details and settings, and some even let visitors run commands.'],
    tr: ['Hata ayıklama (debug) sayfası herkese açık olabilir', 'Debug sayfaları hata ayrıntılarını ve ayarları gösterebilir. Bazıları ziyaretçinin komut çalıştırmasına bile izin verir.'],
  },
  'Potential Test or Development Resource': {
    en: ['A link to a test or development area was found', 'Test areas are often less protected than the live site and may run older code.'],
    tr: ['Test veya geliştirme alanına link bulundu', 'Test alanları çoğu zaman canlı siteden daha az korunur ve daha eski kod çalıştırabilir.'],
  },
  'Potential API Documentation Exposed': {
    en: ['API documentation is linked publicly', 'Public API docs show attackers every endpoint and parameter. Fine if the API is meant to be public; otherwise restrict access.'],
    tr: ['API dokümantasyonu herkese açık', 'Açık API dokümantasyonu saldırgana tüm endpoint\'leri ve parametreleri gösterir. API herkese açık olacaksa sorun değil, değilse erişimi kısıtlayın.'],
  },
  'Potential Database File Link': {
    en: ['A link to a database file was found', "A downloadable database file can expose all of the site's stored data."],
    tr: ['Veritabanı dosyasına link bulundu', 'İndirilebilen bir veritabanı dosyası sitede saklanan tüm verileri açığa çıkarabilir.'],
  },
  'Potential Log File or Directory': {
    en: ['A log file or folder may be public', 'Logs can contain visitor data, internal file paths and error details.'],
    tr: ['Log dosyası veya klasörü herkese açık olabilir', 'Loglar ziyaretçi verilerini, iç dosya yollarını ve hata ayrıntılarını içerebilir.'],
  },
  'Broken External Script Reference (HTTP 404)': {
    en: ['A script loaded from another site no longer exists', 'If someone takes over that address, they can publish their own code there and it will run on your page.'],
    tr: ['Başka bir siteden yüklenen script artık yok', 'Biri o adresi ele geçirirse oraya kendi kodunu koyabilir ve bu kod sizin sayfanızda çalışır.'],
  },
  'External Script Hosts Could Not Be Reached': {
    en: ["Some outside script servers didn't respond", "If a script's domain has expired, someone else could register it and serve code to your visitors. Check these domains still belong to the provider."],
    tr: ['Bazı harici script sunucuları yanıt vermedi', 'Bir scriptin alan adının süresi dolduysa başkası onu alıp ziyaretçilerinize kendi kodunu sunabilir. Bu alan adlarının hâlâ sağlayıcıya ait olduğunu kontrol edin.'],
  },

  // ── Input points (passive hints) ──────────────────────────────────────────
  'Potential SQL Injection Input Point': {
    en: ['An address parameter may reach the database', "Parameters like id= often go into database queries; if they aren't handled safely, an attacker could read or change data. This is a hint, not a confirmed issue."],
    tr: ['Adresteki bir parametre veritabanına ulaşıyor olabilir', 'id= gibi parametreler çoğu zaman veritabanı sorgularına gider; güvenli işlenmezse saldırgan veri okuyup değiştirebilir. Bu bir ipucudur, doğrulanmış bir sorun değildir.'],
  },
  'Potential SQL Injection Input Point (Form)': {
    en: ['A form field may reach the database', "If what visitors type isn't handled safely, an attacker could read or change data. This is a hint, not a confirmed issue."],
    tr: ['Bir form alanı veritabanına ulaşıyor olabilir', 'Ziyaretçinin yazdıkları güvenli işlenmezse saldırgan veri okuyup değiştirebilir. Bu bir ipucudur, doğrulanmış bir sorun değildir.'],
  },
  'Potential XSS Sink Detected': {
    en: ['Page scripts write HTML in a risky way', "Code like innerHTML or document.write can run an attacker's code if it ever receives untrusted input. Worth reviewing; not a confirmed issue."],
    tr: ['Sayfa scriptleri HTML\'i riskli bir yöntemle yazıyor', 'innerHTML veya document.write gibi kodlar güvenilmeyen bir girdi alırsa saldırganın kodunu çalıştırabilir. İncelemeye değer, doğrulanmış bir sorun değildir.'],
  },
  'URL Parameters May Be Reflected in Page': {
    en: ['Text from the address may appear in the page', "If text from the address is shown without being made safe, an attacker can craft a link that runs code (XSS). Worth a manual check."],
    tr: ['Adresteki metin sayfada görünüyor olabilir', 'Adresten gelen metin güvenli hale getirilmeden gösterilirse saldırgan, kod çalıştıran bir link hazırlayabilir (XSS). Elle kontrol etmeye değer.'],
  },
  'Potential DOM XSS Vulnerability': {
    en: ['A page script may insert untrusted data into the page', 'A script takes data an attacker can control, like the address, and writes it into the page, which can let their code run. Needs a manual check.'],
    tr: ['Bir sayfa scripti güvenilmeyen veriyi sayfaya ekliyor olabilir', 'Bir script, saldırganın kontrol edebileceği bir veriyi (ör. adres satırı) sayfaya yazıyor ve bu, saldırganın kodunun çalışmasına yol açabilir. Elle kontrol gerekir.'],
  },

  // ── Information leaks ──────────────────────────────────────────────────────
  'Server Version Disclosed': {
    en: ['Server software version is visible', "The exact version helps attackers look up its known holes. Hiding it doesn't fix them, but it slows down automated attacks."],
    tr: ['Sunucu yazılım sürümü görünüyor', 'Tam sürümü bilmek, saldırganın o sürümün bilinen açıklarını bulmasını kolaylaştırır. Gizlemek açıkları kapatmaz ama otomatik saldırıları yavaşlatır.'],
  },
  'Backend Technology Disclosed via X-Powered-By': {
    en: ['Server reveals the technology it runs on', "This tells attackers which known holes to try. Remove the header and keep that software up to date."],
    tr: ['Sunucu kullandığı teknolojiyi açıkça söylüyor', 'Bu, saldırgana hangi bilinen açıkları deneyeceğini söyler. Başlığı kaldırın ve o yazılımı güncel tutun.'],
  },
  'CMS/Generator Disclosed via X-Generator': {
    en: ['Server reveals which CMS builds the site', 'This tells attackers which known CMS holes to try. Remove the header and keep the CMS up to date.'],
    tr: ['Sunucu siteyi hangi CMS\'in oluşturduğunu söylüyor', 'Bu, saldırgana hangi CMS açıklarını deneyeceğini söyler. Başlığı kaldırın ve CMS\'i güncel tutun.'],
  },
  '.NET Framework Version Disclosed': {
    en: ['Server shows its .NET version', 'The exact version helps attackers look up known holes for it.'],
    tr: ['Sunucu .NET sürümünü gösteriyor', 'Tam sürüm, saldırganın o sürümün bilinen açıklarını bulmasını kolaylaştırır.'],
  },
  'ASP.NET MVC Version Disclosed': {
    en: ['Server shows its ASP.NET MVC version', 'The exact version helps attackers look up known holes for it.'],
    tr: ['Sunucu ASP.NET MVC sürümünü gösteriyor', 'Tam sürüm, saldırganın o sürümün bilinen açıklarını bulmasını kolaylaştırır.'],
  },
  'Drupal CMS Detected via Response Header': {
    en: ['A header reveals the site runs Drupal', 'This tells attackers which Drupal holes to try. Keep Drupal and its modules up to date.'],
    tr: ['Bir başlık sitenin Drupal kullandığını gösteriyor', 'Bu, saldırgana hangi Drupal açıklarını deneyeceğini söyler. Drupal\'ı ve modüllerini güncel tutun.'],
  },
  'WordPress Detected via Response Header': {
    en: ['A header reveals the site runs WordPress', 'This tells attackers which WordPress holes to try. Keep WordPress, themes and plugins up to date.'],
    tr: ['Bir başlık sitenin WordPress kullandığını gösteriyor', 'Bu, saldırgana hangi WordPress açıklarını deneyeceğini söyler. WordPress\'i, temaları ve eklentileri güncel tutun.'],
  },
  'Ruby on Rails Application Detected': {
    en: ['A header reveals the site runs Ruby on Rails', 'This tells attackers which Rails holes to try. Keep Rails and its gems up to date.'],
    tr: ['Bir başlık sitenin Ruby on Rails kullandığını gösteriyor', 'Bu, saldırgana hangi Rails açıklarını deneyeceğini söyler. Rails\'i ve gem\'lerini güncel tutun.'],
  },
  'Symfony Debug Token Exposed': {
    en: ['Debug mode looks switched on (Symfony)', "Symfony's debug profiler records requests, settings and sometimes passwords. It should never be on in a live site."],
    tr: ['Hata ayıklama modu açık görünüyor (Symfony)', 'Symfony\'nin debug profiler\'ı istekleri, ayarları ve bazen şifreleri kaydeder. Canlı sitede asla açık olmamalı.'],
  },
  'Symfony Debug Profiler Link Exposed': {
    en: ['The debug profiler is reachable (Symfony)', "Symfony's debug profiler records requests, settings and sometimes passwords. It should never be on in a live site."],
    tr: ['Hata ayıklama paneline erişilebiliyor (Symfony)', 'Symfony\'nin debug profiler\'ı istekleri, ayarları ve bazen şifreleri kaydeder. Canlı sitede asla açık olmamalı.'],
  },
  'CMS/Generator Version Disclosed in Meta Tag': {
    en: ['The page shows its CMS version', 'The generator tag gives the exact version, which helps attackers find matching known holes.'],
    tr: ['Sayfa CMS sürümünü gösteriyor', 'Generator etiketi tam sürümü verir. Bu, saldırganın o sürüme uyan bilinen açıkları bulmasını kolaylaştırır.'],
  },
  'Author Name Disclosed in Meta Tag': {
    en: ['The page shows an author name', 'Names in the page can be used for targeted phishing or password guessing.'],
    tr: ['Sayfada yazar adı görünüyor', 'Sayfadaki isimler hedefli oltalama veya şifre tahmini için kullanılabilir.'],
  },
  'Legacy Internet Explorer Compatibility Mode Enabled': {
    en: ['The page asks for old Internet Explorer mode', 'This setting forces outdated browser behavior without modern protections. Modern browsers don\'t need it.'],
    tr: ['Sayfa eski Internet Explorer modunu istiyor', 'Bu ayar, modern korumaları olmayan eski tarayıcı davranışını zorlar. Modern tarayıcıların buna ihtiyacı yok.'],
  },
  'Internal Hostname Leaked via DNS Prefetch': {
    en: ['The page reveals an internal server name', 'A dns-prefetch hint points to an internal hostname, which tells outsiders about your private network.'],
    tr: ['Sayfa iç ağdaki bir sunucu adını gösteriyor', 'dns-prefetch ipucu iç ağdaki bir sunucu adına işaret ediyor. Bu, dışarıdakilere özel ağınız hakkında bilgi verir.'],
  },

  // ── Forms ──────────────────────────────────────────────────────────────────
  'POST Form Missing CSRF Token': {
    en: ['A form may lack protection against forged requests', "Without a CSRF token, another site could submit this form in a logged-in visitor's name. Some frameworks protect forms in other ways, so check first."],
    tr: ['Bir form sahte isteklere karşı korumasız olabilir', 'CSRF token olmadan başka bir site, giriş yapmış ziyaretçi adına bu formu gönderebilir. Bazı framework\'ler formu başka yollarla korur, önce kontrol edin.'],
  },
  'Password Field Allows Browser Autocomplete': {
    en: ["Password field doesn't guide password managers", 'Without an autocomplete hint, password managers may fill or save the wrong field. This is about convenience more than attacks.'],
    tr: ['Şifre alanında şifre yöneticisi için ipucu yok', 'autocomplete ipucu olmadan şifre yöneticileri yanlış alanı doldurabilir veya kaydedebilir. Bu, saldırıdan çok kullanım kolaylığıyla ilgilidir.'],
  },
  'Form Submits Over HTTP from HTTPS Page (Mixed Form)': {
    en: ['A form sends its data without encryption', 'This form on an HTTPS page submits to an http:// address, so whatever visitors type travels in plain text.'],
    tr: ['Bir form verilerini şifresiz gönderiyor', 'HTTPS sayfasındaki bu form http:// bir adrese gönderiyor. Ziyaretçinin yazdıkları şifresiz gider.'],
  },
  'Password Form Using GET Method — Credentials in URL': {
    en: ['A login form puts the password in the address', 'With the GET method, passwords end up in the address bar, browser history and server logs.'],
    tr: ['Giriş formu şifreyi adres satırına koyuyor', 'GET yöntemiyle şifreler adres satırına, tarayıcı geçmişine ve sunucu loglarına düşer.'],
  },
  'Password-Related Parameter in Form Action URL': {
    en: ["A form's address contains a password field", 'Passwords in an address are saved in history and logs and can be passed on to other sites.'],
    tr: ['Form adresinde şifre parametresi var', 'Adresteki şifreler geçmişe ve loglara kaydedilir, başka sitelere de aktarılabilir.'],
  },

  // ── robots.txt / security.txt ──────────────────────────────────────────────
  'No robots.txt Found': {
    en: ['No robots.txt file', "robots.txt tells search engines what to crawl. It isn't a security control; shown for your information."],
    tr: ['robots.txt dosyası yok', 'robots.txt arama motorlarına neyi tarayacaklarını söyler. Bir güvenlik önlemi değildir, bilgi amaçlı gösteriliyor.'],
  },
  'robots.txt Found — No Sensitive Paths Detected': {
    en: ["robots.txt doesn't point to sensitive areas", "Your robots.txt doesn't list admin, backup or config paths that would guide attackers."],
    tr: ['robots.txt hassas alanları göstermiyor', 'robots.txt dosyanızda saldırgana yol gösterecek yönetim, yedek veya yapılandırma yolları yok.'],
  },
  'security.txt Found': {
    en: ['A security contact (security.txt) is published', 'security.txt tells people who find a problem how to report it to you.'],
    tr: ['Güvenlik iletişim bilgisi (security.txt) yayında', 'security.txt, bir açık bulan kişilere bunu size nasıl bildireceklerini söyler.'],
  },
  'No security.txt Found': {
    en: ['No security contact (security.txt)', "People who find a problem may not know how to reach you. Optional, but quick to add."],
    tr: ['Güvenlik iletişim bilgisi (security.txt) yok', 'Bir açık bulan kişi size nasıl ulaşacağını bilemeyebilir. Zorunlu değil ama eklemesi kolay.'],
  },

  // ── Technology and scripts ─────────────────────────────────────────────────
  'Technology Stack Identified': {
    en: ['Technologies used by the site were detected', 'For your information. Keep everything listed up to date.'],
    tr: ['Sitenin kullandığı teknolojiler tespit edildi', 'Bilgi amaçlı. Listelenen her şeyi güncel tutun.'],
  },
  'OpenAPI / Swagger Documentation Endpoint Disclosed in JS': {
    en: ['Scripts mention an API documentation address', 'This can point attackers to a full list of your API endpoints. Fine if the API is meant to be public.'],
    tr: ['Scriptlerde API dokümantasyon adresi geçiyor', 'Bu, saldırgana API endpoint\'lerinin tam listesini gösterebilir. API herkese açık olacaksa sorun değil.'],
  },
  'Internal / Administrative Endpoints Disclosed in Client JS': {
    en: ['Scripts mention internal or admin addresses', "Anyone can read these paths in the page's scripts. Make sure each one checks who is calling it."],
    tr: ['Scriptlerde iç veya yönetim adresleri geçiyor', 'Bu yolları sayfanın scriptlerinde herkes okuyabilir. Her birinin isteği yapanın yetkisini kontrol ettiğinden emin olun.'],
  },
  'GraphQL API Endpoint Disclosed': {
    en: ['A GraphQL API address was found', 'For your information. If introspection is on in production, anyone can read your whole API schema.'],
    tr: ['GraphQL API adresi bulundu', 'Bilgi amaçlı. Canlı ortamda introspection açıksa herkes API şemanızın tamamını okuyabilir.'],
  },
  'Exposed JavaScript Source Map (.map) Detected': {
    en: ['Your original source code can be downloaded', 'Source map (.map) files rebuild your readable source code, including comments and sometimes keys. Keep them off the live site.'],
    tr: ['Orijinal kaynak kodunuz indirilebiliyor', 'Source map (.map) dosyaları, yorumlar ve bazen anahtarlar dahil okunabilir kaynak kodunuzu yeniden oluşturur. Canlı sitede yayınlamayın.'],
  },
  'Unsafe PostMessage Listener (Missing Origin Verification)': {
    en: ['A script accepts messages from any site', "This message listener doesn't check who sent the message, so another site could feed it data. Needs a manual check."],
    tr: ['Bir script her siteden gelen mesajı kabul ediyor', 'Bu mesaj dinleyicisi mesajı kimin gönderdiğini kontrol etmiyor, başka bir site ona veri gönderebilir. Elle kontrol gerekir.'],
  },
  'Session Replay / Keystroke Tracker Script Active': {
    en: ['A session recording script is running', 'Tools like Hotjar can record what visitors type. Make sure form fields, especially passwords and card numbers, are masked.'],
    tr: ['Oturum kaydı yapan bir script çalışıyor', 'Hotjar gibi araçlar ziyaretçilerin yazdıklarını kaydedebilir. Form alanlarının, özellikle şifre ve kart numaralarının maskelendiğinden emin olun.'],
  },

  // ── Email and DNS ──────────────────────────────────────────────────────────
  'Missing SPF Record (Email Spoofing Risk)': {
    en: ['No SPF record to stop fake emails from your domain', "SPF lists the servers allowed to send your email. Without it, scammers can more easily send mail that looks like it's from you."],
    tr: ['Sahte e-postaları engelleyen SPF kaydı yok', 'SPF, e-postanızı göndermeye yetkili sunucuları listeler. Bu kayıt olmadan dolandırıcılar sizden geliyormuş gibi görünen e-postaları daha kolay gönderir.'],
  },
  'Overly Permissive SPF Record (+all Detected)': {
    en: ['Your SPF record lets any server send as you', '"+all" approves every server on the internet, which defeats the purpose of SPF.'],
    tr: ['SPF kaydı her sunucuya sizin adınıza gönderme izni veriyor', '"+all" internetteki her sunucuyu onaylar, bu da SPF\'yi anlamsız kılar.'],
  },
  'Weak SPF Record Policy': {
    en: ["Your SPF record doesn't reject unknown senders", "Without -all or ~all, mail from unlisted servers isn't marked as failing, so fake mail is more likely to get through."],
    tr: ['SPF kaydı bilinmeyen göndericileri reddetmiyor', '-all veya ~all olmadan listede olmayan sunuculardan gelen e-posta başarısız sayılmaz. Sahte e-postanın geçme ihtimali artar.'],
  },
  'Multiple SPF Records (SPF Invalid)': {
    en: ['Your domain has more than one SPF record, so SPF does not work', 'Mail servers treat two SPF records as an error and skip SPF entirely. Merge them into one record.'],
    tr: ['Alan adınızda birden fazla SPF kaydı var, SPF çalışmıyor', 'Posta sunucuları iki SPF kaydını hata sayar ve SPF kontrolünü tamamen atlar. Kayıtları tek kayıtta birleştirin.'],
  },
  'No MX Record (Domain Receives No Email)': {
    en: ['Your domain cannot receive email', 'There is no MX record, so mail sent to this domain bounces. Fine if intended; a null MX record makes that explicit.'],
    tr: ['Alan adınız e-posta alamıyor', 'MX kaydı yok, bu alan adına gönderilen e-postalar geri döner. Bilerek yaptıysanız sorun değil; null MX kaydı bunu açıkça belirtir.'],
  },
  'Null MX Record Published (Domain Accepts No Email)': {
    en: ['Your domain says it accepts no email', 'A null MX record tells mail servers not to deliver to this domain, so they fail fast instead of retrying.'],
    tr: ['Alan adınız e-posta kabul etmediğini bildiriyor', 'Null MX kaydı posta sunucularına bu alan adına teslimat yapmamalarını söyler; sunucular tekrar denemek yerine hemen vazgeçer.'],
  },
  'Valid SPF Record Configured': {
    en: ['SPF record is set', 'Receiving mail servers can check which servers may send email for your domain.'],
    tr: ['SPF kaydı tanımlı', 'Alıcı posta sunucuları, alan adınız adına hangi sunucuların e-posta gönderebileceğini kontrol edebilir.'],
  },
  'Missing DMARC Policy (Phishing & Impersonation Risk)': {
    en: ['No DMARC policy against fake emails', 'DMARC tells mail providers what to do with mail that fails SPF or DKIM. Without it, fake mail in your name is more likely to be delivered.'],
    tr: ['Sahte e-postalara karşı DMARC politikası yok', 'DMARC, SPF veya DKIM kontrolünden geçemeyen e-postaya ne yapılacağını posta sağlayıcılarına söyler. Bu politika olmadan adınıza gönderilen sahte e-postaların teslim edilme ihtimali artar.'],
  },
  'DMARC Policy Set to Monitoring Only (p=none)': {
    en: ["DMARC only monitors and doesn't block fake emails", 'With p=none, mail that fails the checks is still delivered. Move to quarantine or reject once your reports look clean.'],
    tr: ['DMARC yalnızca izliyor, sahte e-postaları engellemiyor', 'p=none ile kontrolden geçemeyen e-postalar yine teslim edilir. Raporlar temiz görünce quarantine veya reject\'e geçin.'],
  },
  'DMARC Policy Applied to Only Part of the Mail (pct below 100)': {
    en: ['DMARC blocks only some of the fake emails', 'The pct tag applies your quarantine or reject policy to only part of the mail that fails the checks. The rest is delivered as usual.'],
    tr: ['DMARC sahte e-postaların yalnızca bir kısmını engelliyor', 'pct etiketi quarantine veya reject politikanızı kontrolden geçemeyen e-postaların yalnızca bir kısmına uygular. Gerisi normal şekilde teslim edilir.'],
  },
  'Enforcing DMARC Policy Active': {
    en: ['DMARC blocks fake emails', 'Mail that fails the checks is quarantined or rejected.'],
    tr: ['DMARC sahte e-postaları engelliyor', 'Kontrolden geçemeyen e-postalar karantinaya alınıyor veya reddediliyor.'],
  },
};

const plural = (n, one, many) => `${n} ${Number(n) === 1 ? one : many}`;

// [regex, { en: [title | (...groups) => title, why], tr: [...] }]
const COPY_PATTERNS = [
  [/^CORS Allows Potentially Dangerous HTTP Methods: (.+)$/, {
    en: ['Other sites may send risky request types', "Requests like PUT or DELETE are allowed from other sites. If they aren't needed, they give attackers more to try."],
    tr: ['Başka siteler riskli istek türleri gönderebilir', 'Başka sitelerden PUT veya DELETE gibi isteklere izin veriliyor. Gerekmiyorsa saldırgana deneyebileceği daha çok yol açar.'],
  }],
  [/^Active Mixed Content: HTTP (.+)$/, {
    en: ['Some page code loads over unencrypted HTTP', "Browsers block these files, so parts of the page may break. If they did load, someone on the network could change them."],
    tr: ['Sayfadaki bazı kodlar şifresiz HTTP ile yükleniyor', 'Tarayıcılar bu dosyaları engeller, sayfanın bazı kısımları bozulabilir. Yüklenselerdi ağdaki biri onları değiştirebilirdi.'],
  }],
  [/^Passive Mixed Content: HTTP (.+)$/, {
    en: ['Some images or media load over unencrypted HTTP', 'These files can be seen or swapped on the network, and browsers may show a warning.'],
    tr: ['Bazı görsel veya medya dosyaları şifresiz HTTP ile yükleniyor', 'Bu dosyalar ağda görülebilir veya değiştirilebilir. Tarayıcı uyarı da gösterebilir.'],
  }],
  [/^Sensitive JWT Token Stored in (\w+)$/, {
    en: ['A login token is stored where scripts can read it', 'Tokens in localStorage or sessionStorage can be stolen by any injected script. An HttpOnly cookie is safer.'],
    tr: ["Giriş token'ı scriptlerin okuyabileceği yerde saklanıyor", "localStorage veya sessionStorage'daki token'ları sayfaya eklenen herhangi bir script çalabilir. HttpOnly çerez daha güvenlidir."],
  }],
  [/^Possible Plaintext Password in (\w+)$/, {
    en: ['A password may be stored in the browser', 'Browser storage is plain text, and any script on the page can read it.'],
    tr: ['Tarayıcıda şifre saklanıyor olabilir', 'Tarayıcı depolaması düz metindir ve sayfadaki her script onu okuyabilir.'],
  }],
  [/^Sensitive Authentication Key in (\w+)$/, {
    en: ['A login key is stored where scripts can read it', 'Keys in browser storage can be stolen by any injected script.'],
    tr: ['Giriş anahtarı scriptlerin okuyabileceği yerde saklanıyor', 'Tarayıcı depolamasındaki anahtarları sayfaya eklenen herhangi bir script çalabilir.'],
  }],
  [/^Vulnerable JavaScript Library: (.+)$/, {
    en: ['$1 has known security holes', 'These holes are public, so attackers know how to use them. Updating the library usually closes them.'],
    tr: ['$1 sürümünde bilinen güvenlik açıkları var', 'Bu açıklar herkesçe bilinir, saldırganlar nasıl kullanılacağını bilir. Kütüphaneyi güncellemek genellikle bunları kapatır.'],
  }],
  [/^Outdated\/Deprecated Library: (.+)$/, {
    en: ['$1 is no longer actively maintained', "Libraries without active maintenance don't get security fixes. Plan a move to a maintained alternative."],
    tr: ['$1 artık aktif olarak geliştirilmiyor', 'Aktif bakımı olmayan kütüphaneler güvenlik düzeltmesi almaz. Bakımı süren bir alternatife geçmeyi planlayın.'],
  }],
  [/^JavaScript Library Detected: (.+)$/, {
    en: ['$1 found, no known holes', 'For your information. This version has no known serious holes in our list.'],
    tr: ['$1 bulundu, bilinen açığı yok', 'Bilgi amaçlı. Bu sürüm için listemizde bilinen ciddi bir açık yok.'],
  }],
  [/^Missing Subresource Integrity on (\d+) CDN Resources?$/, {
    en: [(m, n) => `${plural(n, 'CDN file loads', 'CDN files load')} without an integrity check`, 'If the CDN is hacked or the file changes, your page runs the altered code. Subresource Integrity (SRI) makes the browser refuse changed files.'],
    tr: ['$1 CDN dosyası bütünlük kontrolü olmadan yükleniyor', "CDN ele geçirilir veya dosya değişirse sayfanız değişmiş kodu çalıştırır. SRI, tarayıcının değişmiş dosyaları reddetmesini sağlar."],
  }],
  [/^Missing Subresource Integrity on (\d+) External Resources?$/, {
    en: [(m, n) => `${plural(n, 'outside file loads', 'outside files load')} without an integrity check`, 'If the other site is hacked or the file changes, your page runs the altered code. Subresource Integrity (SRI) makes the browser refuse changed files.'],
    tr: ['$1 harici dosya bütünlük kontrolü olmadan yükleniyor', 'Diğer site ele geçirilir veya dosya değişirse sayfanız değişmiş kodu çalıştırır. SRI, tarayıcının değişmiş dosyaları reddetmesini sağlar.'],
  }],
  [/^Reverse Tabnapping Risk: (\d+) External Links? Missing rel="noopener"$/, {
    en: [(m, n) => `${plural(n, 'link to another site', 'links to other sites')} can redirect your tab`, 'A page opened with target="_blank" can, in older browsers, send your original tab to a fake login page. rel="noopener" prevents this.'],
    tr: ['Başka sitelere giden $1 link sekmenizi yönlendirebilir', 'target="_blank" ile açılan bir sayfa, eski tarayıcılarda asıl sekmenizi sahte bir giriş sayfasına yönlendirebilir. rel="noopener" bunu engeller.'],
  }],
  [/^(\d+) Same-Origin Links? Missing rel="noopener"$/, {
    en: [(m, n) => `${plural(n, 'internal link opens', 'internal links open')} a new tab without noopener`, 'Low risk because they point to your own site, but adding rel="noopener" is a good habit.'],
    tr: ['Yeni sekmede açılan $1 site içi linkte noopener yok', 'Kendi sitenize gittikleri için risk düşük, yine de rel="noopener" eklemek iyi bir alışkanlıktır.'],
  }],
  [/^Potential Open Redirect Parameter: (.+)$/, {
    en: ['A link parameter may send visitors to any site', 'Parameters like ?next= or ?url= can be abused so that a link on your domain forwards to a phishing page.'],
    tr: ['Bir link parametresi ziyaretçiyi başka bir siteye gönderebilir', '?next= veya ?url= gibi parametreler, alan adınızdaki bir linkin oltalama sayfasına yönlenmesi için kötüye kullanılabilir.'],
  }],
  [/^Open Redirect Parameter in Form Action: (.+)$/, {
    en: ['After submitting, a form may send visitors to any site', 'A redirect parameter in the form address can be abused to forward visitors to a phishing page.'],
    tr: ['Form gönderildikten sonra ziyaretçi başka siteye yönlenebilir', 'Form adresindeki yönlendirme parametresi, ziyaretçiyi oltalama sayfasına göndermek için kötüye kullanılabilir.'],
  }],
  [/^Sensitive Path Disclosed in robots\.txt: (.+)$/, {
    en: ['robots.txt points to a sensitive area', 'robots.txt is public, so listing private paths shows attackers where to look. Protect those paths with a login instead.'],
    tr: ['robots.txt hassas bir alanı gösteriyor', 'robots.txt herkese açıktır, özel yolları orada listelemek saldırgana nereye bakacağını söyler. Bu yolları bunun yerine girişle koruyun.'],
  }],
  [/^Potential Secret Leakage: (.+)$/, {
    en: ['A secret key may be visible in the page source', 'Anyone can read the page source. If this key is private, it can be used to access your accounts: replace it and remove it from the page.'],
    tr: ['Sayfa kaynağında gizli bir anahtar görünüyor olabilir', 'Sayfa kaynağını herkes okuyabilir. Bu anahtar gizliyse hesaplarınıza erişmek için kullanılabilir: anahtarı yenileyip sayfadan kaldırın.'],
  }],
  [/^Security Gateway \/ WAF Detected: (.+)$/, {
    en: ['The site is behind a firewall service ($1)', 'For your information. A web application firewall (WAF) filters some attacks before they reach the site.'],
    tr: ['Site bir güvenlik duvarı hizmetinin arkasında ($1)', 'Bilgi amaçlı. Web uygulama güvenlik duvarı (WAF) bazı saldırıları siteye ulaşmadan süzer.'],
  }],
  [/^Error Trace Leakage: (.+)$/, {
    en: ['The page shows internal error details', 'Error messages can reveal database structure, file paths and code. Visitors should see a plain error page instead.'],
    tr: ['Sayfa iç hata ayrıntılarını gösteriyor', 'Hata mesajları veritabanı yapısını, dosya yollarını ve kodu ortaya çıkarabilir. Ziyaretçiler bunun yerine sade bir hata sayfası görmeli.'],
  }],
  [/^API Endpoints Referenced in Page Scripts \((\d+)\)$/, {
    en: [(m, n) => `${plural(n, 'API address', 'API addresses')} found in page scripts`, 'For your information. These are the server addresses your pages call.'],
    tr: ['Sayfa scriptlerinde $1 API adresi bulundu', 'Bilgi amaçlı. Sayfalarınızın çağırdığı sunucu adresleri bunlar.'],
  }],
  [/^Third-Party Script Supply Chain Map \((\d+) External Hosts?\)$/, {
    en: [(m, n) => `Scripts load from ${plural(n, 'outside site', 'outside sites')}`, 'Every outside script runs with full access to your page. If one of these providers is hacked, your site is affected too.'],
    tr: ['Scriptler $1 harici siteden yükleniyor', 'Dışarıdan gelen her script sayfanıza tam erişimle çalışır. Bu sağlayıcılardan biri ele geçirilirse siteniz de etkilenir.'],
  }],
];

// Impact text: shows the scope without names or values
const IMPACT = {
  en: {
    pages: (n) => `On ${n} pages`,
    cookie: '1 cookie affected',
    header: '1 header',
    parameter: '1 parameter',
    dns: 'DNS record',
    files: (n) => plural(n, 'file', 'files'),
    links: (n) => plural(n, 'link', 'links'),
    addresses: (n) => plural(n, 'address', 'addresses'),
    sites: (n) => plural(n, 'outside site', 'outside sites'),
  },
  tr: {
    pages: (n) => `${n} sayfada`,
    cookie: '1 çerez etkileniyor',
    header: '1 başlık',
    parameter: '1 parametre',
    dns: 'DNS kaydı',
    files: (n) => `${n} dosya`,
    links: (n) => `${n} link`,
    addresses: (n) => `${n} adres`,
    sites: (n) => `${n} harici site`,
  },
};

const COUNT_IN_TITLE = [
  [/^Missing Subresource Integrity on (\d+) /, 'files'],
  [/^Reverse Tabnapping Risk: (\d+) /, 'links'],
  [/^(\d+) Same-Origin Links? /, 'links'],
  [/^API Endpoints Referenced in Page Scripts \((\d+)\)$/, 'addresses'],
  [/^Third-Party Script Supply Chain Map \((\d+) /, 'sites'],
];

function impactOf(f, lang) {
  const t = IMPACT[lang];
  if (f.kind === 'pass') return '';
  if (f.pageCount > 1) return t.pages(f.pageCount);
  if (f.cookieName) return t.cookie;
  for (const [re, unit] of COUNT_IN_TITLE) {
    const m = (f.title || '').match(re);
    if (m) return t[unit](m[1]);
  }
  if (f.parameter) return t.parameter;
  if (f.header) return t.header;
  if ((f.url || '').startsWith('dns://')) return t.dns;
  return '';
}

const fill = (tpl, m) => (typeof tpl === 'function' ? tpl(...m) : tpl.replace(/\$(\d)/g, (_, i) => m[i] ?? ''));

/**
 * Site owner facing text of a finding.
 * @param {Object} finding
 * @param {'en'|'tr'} lang
 * @returns {{ title: string, why: string, impact: string }}
 *   title: plain title (the technical name stays in finding.title), why: 1-2 sentences on why it matters ('' if no match),
 *   impact: scope text such as "1 cookie affected", "3 files", "On 23 pages" ('' if none)
 */
export function getFindingCopy(finding, lang = 'en') {
  const f = finding || {};
  const l = lang === 'tr' ? 'tr' : 'en';
  const title = f.title || '';
  const impact = impactOf(f, l);

  const session = /session\/auth cookie/.test(f.evidence || '') && COPY[`${title} (session)`];
  const exact = session || COPY[title];
  if (exact) return { title: exact[l][0], why: exact[l][1], impact };

  for (const [re, entry] of COPY_PATTERNS) {
    const m = title.match(re);
    if (m) return { title: fill(entry[l][0], m), why: fill(entry[l][1], m), impact };
  }
  return { title: translateTitle(title, l) || '', why: '', impact };
}
