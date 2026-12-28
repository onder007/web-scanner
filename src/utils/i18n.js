// src/utils/i18n.js
// Every UI string, EN and TR. One key, one text.
// Shared strings (shell, primitives, errors, severity, areas) live here; screen strings are in
// src/utils/strings/ with a key prefix, merged below. Check: node scripts/check-i18n.mjs
//
// Placeholders like {n} are filled from t(key, vars).
// Plurals: when vars.n === 1 and a `<key>_one` entry exists, that entry is used.

import { createContext, useContext } from 'react';
import security from './strings/security.js';
import links from './strings/links.js';
import history from './strings/history.js';
import home from './strings/home.js';

export const LANGS = ['en', 'tr'];

// UI language: the saved choice, else Turkish for Turkish browsers, else English.
export function getInitialLang() {
  try {
    const saved = localStorage.getItem('web_scanner_lang');
    if (saved === 'tr' || saved === 'en') return saved;
  } catch {}
  return (navigator.language || '').toLowerCase().startsWith('tr') ? 'tr' : 'en';
}

const common = {
  en: {
    'app.name': 'Web Scanner',

    // header
    'nav.sections': 'Sections',
    'nav.security': 'Security',
    'nav.links': 'Links',
    'nav.securityN': 'Security, {n} issues',
    'nav.securityN_one': 'Security, 1 issue',
    'nav.linksN': 'Links, {n} broken',
    'nav.history': 'History',
    'nav.menu': 'Menu',

    // menu
    'menu.language': 'Language',
    'menu.theme': 'Theme',
    'menu.themeSystem': 'System',
    'menu.themeDark': 'Dark',
    'menu.themeLight': 'Light',
    'menu.scanAnother': 'Scan another site',
    'menu.scanSettings': 'Scan settings',
    'menu.network': 'Network Inspector',
    'menu.openInTab': 'Open in a tab',
    'menu.shortcuts': 'Shortcuts',
    'menu.shortcutsNav': 'next, previous',
    'menu.shortcutsCopy': 'copy fix',
    'menu.about': 'About',

    // shared actions and labels
    'common.copy': 'Copy',
    'common.copied': 'Copied',
    'common.close': 'Close',
    'common.backToReport': 'Back to report',
    'common.scanAgain': 'Scan again',
    'common.otherSite': 'Other site',
    'common.export': 'Export',
    'common.stop': 'Stop',
    'common.tryAgain': 'Try again',
    'common.scanThisSite': 'Scan this site',
    'common.findBrokenLinks': 'Find broken links',
    'common.result': 'Result',
    'common.grade': 'Grade {grade}',

    // scan status
    'status.paused': 'Paused',
    'status.stopped': 'Stopped',

    // severity: label (Medium) and count word ("3 medium")
    'sev.critical': 'Critical',
    'sev.high': 'High',
    'sev.medium': 'Medium',
    'sev.low': 'Low',
    'sev.info': 'Note',
    'sevw.critical': 'critical',
    'sevw.high': 'high',
    'sevw.medium': 'medium',
    'sevw.low': 'low',

    // finding areas (src/state/findings.js areaOf)
    'area.all': 'All',
    'area.https': 'HTTPS',
    'area.headers': 'Headers',
    'area.cookies': 'Cookies',
    'area.leak': 'Info leak',
    'area.scripts': 'Scripts',
    'area.forms': 'Forms',
    'area.email': 'Email and DNS',

    // start errors: each says the cause and the next step
    'err.empty': 'Enter a web address, like www.example.com.',
    'err.invalid_url': "This isn't a web address. Enter one like www.example.com, without spaces.",
    'err.chrome_page': "Chrome's own pages can't be scanned. Open a website and try again.",
    'err.permission_denied': "Permission not granted, so the scan couldn't run. Press the button to try again.",
    'err.already_running': 'A scan is already running. Stop it or wait until it finishes.',
    'err.no_site': 'Scan a site or open one in the active tab first. The log only covers that site.',
    'err.sitemap_not_found': "Couldn't read sitemap.xml. Check the address, or choose Crawl site.",
    'err.timeout': "{host} didn't respond, so the scan stopped. Check that the site opens in a tab, then try again.",
    'err.start_failed': "The scan couldn't start. Reload the extension or check your connection, then try again.",
    'perm.ask': 'Chrome will now ask for permission to read websites, so {host} and its links can be checked. Only what you scan is opened.',
  },
  tr: {
    'app.name': 'Web Scanner',

    'nav.sections': 'Bölümler',
    'nav.security': 'Güvenlik',
    'nav.links': 'Linkler',
    'nav.securityN': 'Güvenlik, {n} sorun',
    'nav.securityN_one': 'Güvenlik, 1 sorun',
    'nav.linksN': 'Linkler, {n} kırık',
    'nav.history': 'Geçmiş',
    'nav.menu': 'Menü',
    'menu.language': 'Dil',
    'menu.theme': 'Tema',
    'menu.themeSystem': 'Sistem',
    'menu.themeDark': 'Koyu',
    'menu.themeLight': 'Açık',
    'menu.scanAnother': 'Başka bir siteyi tara',
    'menu.scanSettings': 'Tarama ayarları',
    'menu.network': 'Network Inspector',
    'menu.openInTab': 'Sekmede aç',
    'menu.shortcuts': 'Kısayollar',
    'menu.shortcutsNav': 'sonraki, önceki',
    'menu.shortcutsCopy': 'düzeltmeyi kopyala',
    'menu.about': 'Hakkında',

    'common.copy': 'Kopyala',
    'common.copied': 'Kopyalandı',
    'common.close': 'Kapat',
    'common.backToReport': 'Rapora dön',
    'common.scanAgain': 'Yeniden tara',
    'common.otherSite': 'Başka site',
    'common.export': 'Dışa aktar',
    'common.stop': 'Durdur',
    'common.tryAgain': 'Tekrar dene',
    'common.scanThisSite': 'Bu siteyi tara',
    'common.findBrokenLinks': 'Kırık linkleri bul',
    'common.result': 'Sonuç',
    'common.grade': 'Not {grade}',
    'status.paused': 'Duraklatıldı',
    'status.stopped': 'Durduruldu',

    'sev.critical': 'Kritik',
    'sev.high': 'Yüksek',
    'sev.medium': 'Orta',
    'sev.low': 'Düşük',
    'sev.info': 'Not',
    'sevw.critical': 'kritik',
    'sevw.high': 'yüksek',
    'sevw.medium': 'orta',
    'sevw.low': 'düşük',

    'area.all': 'Tümü',
    'area.https': 'HTTPS',
    'area.headers': 'Başlıklar',
    'area.cookies': 'Çerezler',
    'area.leak': 'Bilgi sızıntısı',
    'area.scripts': 'Scriptler',
    'area.forms': 'Formlar',
    'area.email': 'E-posta ve DNS',

    'err.empty': 'www.example.com gibi bir web adresi girin.',
    'err.invalid_url': 'Bu bir web adresi değil. www.example.com gibi, boşluksuz bir adres girin.',
    'err.chrome_page': "Chrome'un kendi sayfaları taranamaz. Bir web sitesi açıp tekrar deneyin.",
    'err.permission_denied': 'İzin verilmedi, tarama yapılamadı. Tekrar denemek için butona basın.',
    'err.already_running': 'Zaten bir tarama sürüyor. Durdurun ya da bitmesini bekleyin.',
    'err.no_site': 'Önce bir siteyi tarayın veya etkin sekmede açın. Kayıt yalnızca o siteyi kapsar.',
    'err.sitemap_not_found': "sitemap.xml okunamadı. Adresi kontrol edin ya da Linkleri izle'yi seçin.",
    'err.timeout': '{host} yanıt vermedi, tarama durdu. Sitenin bir sekmede açıldığını kontrol edip tekrar deneyin.',
    'err.start_failed': 'Tarama başlamadı. Eklentiyi yenileyin veya bağlantınızı kontrol edip tekrar deneyin.',
    'perm.ask': "Chrome şimdi web sitelerini okuma izni isteyecek; böylece {host} ve linkleri kontrol edilebilir. Yalnızca taradığınız adresler açılır.",
  },
};

const fill = (s, vars) => s.replace(/\{(\w+)\}/g, (m, k) => (vars[k] ?? m));

export const translations = Object.fromEntries(LANGS.map((l) => [l, {
  ...common[l], ...security[l], ...links[l], ...history[l], ...home[l],
}]));

/** Plain translate, usable outside React (report.html, background-free helpers). */
export function translate(lang, key, vars) {
  const dict = translations[lang] || translations.en;
  const k = vars?.n === 1 && dict[key + '_one'] ? key + '_one' : key;
  const s = dict[k] ?? translations.en[k] ?? key;
  return vars ? fill(s, vars) : s;
}

// Numbers and dates in the UI language: 20,000 / 20.000; "6 Oct, 10:24" / "6 Eki 10:24".
const LOCALE = { en: 'en-GB', tr: 'tr-TR' };
export const fmtNum = (lang, n) => Number(n || 0).toLocaleString(lang === 'tr' ? 'tr-TR' : 'en-US');
export function fmtWhen(lang, date, { time = true, year = false } = {}) {
  const d = date instanceof Date ? date : new Date(date);
  if (Number.isNaN(d.getTime())) return '';
  const s = d.toLocaleString(LOCALE[lang] || LOCALE.en, {
    day: 'numeric', month: 'short', ...(year ? { year: 'numeric' } : {}), ...(time ? { hour: '2-digit', minute: '2-digit' } : {}),
  });
  return lang === 'tr' ? s : s.replace('Sept', 'Sep'); // en-GB writes "Sept"; the other months are 3 letters
}

export const LangContext = createContext('en');

/**
 * const t = useT(); t('nav.security'); t('links.checked', { n: 19 }); t.lang === 'tr'
 * t.num(20000) -> "20,000" / "20.000"; t.when(isoDate) -> "6 Oct, 10:24" / "6 Eki 10:24"
 */
export function useT() {
  const lang = useContext(LangContext);
  return makeT(lang);
}

const cache = {};
export function makeT(lang) {
  if (cache[lang]) return cache[lang];
  const t = (key, vars) => translate(lang, key, vars);
  t.lang = lang;
  t.num = (n) => fmtNum(lang, n);
  t.when = (date, opts) => fmtWhen(lang, date, opts);
  return (cache[lang] = t);
}
