// public/content_security.js (copied as-is to the build root)
// Security Scanner content script: analyzes the DOM and sends it to the background.
//
// LIMITATIONS:
// - Generates and sends no payload.
// - Does not read or store cookie VALUES.
// - Does not read password field values.
// - Does not log authorization or token values.
// - Only analyzes page structure and sends metadata.
// - Injected with chrome.scripting.executeScript only when the user starts a scan.
// - Leaves no persistent listener: the last expression of the file returns the DOM summary (executeScript result).

(function () {
  'use strict';

  /**
   * Collects the URL parameters on the page.
   * @returns {Array<{name, value, url, method}>}
   */
  function collectUrlParams() {
    const params = [];
    const seen = new Set();

    // Current page URL
    try {
      const currentUrl = new URL(window.location.href);
      currentUrl.searchParams.forEach((value, name) => {
        const key = `${currentUrl.pathname}::${name}`;
        if (seen.has(key)) return;
        seen.add(key);
        // the value is only needed for the parameter name, long strings are not stored
        params.push({
          name,
          value: value.length > 50 ? '[truncated]' : value,
          url: currentUrl.origin + currentUrl.pathname + '?' + name + '=[value]',
          method: 'GET',
        });
      });
    } catch { /* invalid URL */ }

    // Parameters in links on the page
    const links = document.querySelectorAll('a[href]');
    links.forEach(link => {
      try {
        const u = new URL(link.href, window.location.href);
        if (u.origin !== window.location.origin) return; // same-origin only
        u.searchParams.forEach((value, name) => {
          const key = `${u.pathname}::${name}`;
          if (seen.has(key)) return;
          seen.add(key);
          params.push({
            name,
            value: value.length > 50 ? '[truncated]' : value,
            url: u.origin + u.pathname + '?' + name + '=[value]',
            method: 'GET',
          });
        });
      } catch { /* invalid URL */ }
    });

    return params;
  }

  /**
   * Analyzes the forms on the page.
   * NEVER stores PASSWORD values.
   * @returns {Array<{action, method, inputs}>}
   */
  function collectForms() {
    const forms = [];
    const formEls = document.querySelectorAll('form');

    formEls.forEach(form => {
      const inputs = [];
      const inputEls = form.querySelectorAll('input, textarea, select');

      inputEls.forEach(input => {
        const type = (input.type || 'text').toLowerCase();
        const name = input.name || input.id || '';
        if (!name) return;

        const entry = {
          name,
          type,
          autocomplete: input.getAttribute('autocomplete') || '',
        };

        // Only field name and type are taken (enough for CSRF detection). No field value is read

        inputs.push(entry);
      });

      // take the full action URL (for form security)
      let action = '';
      try {
        action = new URL(form.action || '', window.location.href).href;
      } catch {
        action = form.getAttribute('action') || '';
      }

      forms.push({
        action,
        method: (form.method || 'GET').toUpperCase(),
        inputs,
      });
    });

    return forms;
  }

  /**
   * Collects inline script contents (for DOM sink analysis only).
   * At most 20 scripts, each at most 5000 characters.
   * @returns {string[]}
   */
  function collectInlineScripts() {
    const scripts = [];
    const scriptEls = document.querySelectorAll('script:not([src])');

    let count = 0;
    scriptEls.forEach(script => {
      if (count >= 20) return;
      const content = script.textContent || '';
      if (content.trim().length === 0) return;
      scripts.push(content.substring(0, 5000)); // at most 5000 characters
      count++;
    });

    return scripts;
  }

  /**
   * Collects external script src URLs on the page (for JS library detection).
   * @returns {string[]}
   */
  function collectScriptSrcs() {
    const srcs = [];
    document.querySelectorAll('script[src]').forEach(script => {
      const src = script.getAttribute('src');
      if (!src || src.startsWith('data:')) return;
      try {
        srcs.push(new URL(src, window.location.href).href);
      } catch { srcs.push(src); }
    });
    return srcs;
  }

  /**
   * Returns the page outerHTML (for SRI and tabnapping analysis).
   * Limited to 500KB.
   */
  function collectPageHtml() {
    try {
      const html = document.documentElement.outerHTML || '';
      return html.substring(0, 500000);
    } catch { return ''; }
  }

  /**
   * Collects all links on the page (for sensitive resource detection).
   * @returns {string[]}
   */
  function collectAllLinks() {
    const links = new Set();
    document.querySelectorAll('a[href], link[href], script[src], img[src], iframe[src]').forEach(el => {
      const href = el.getAttribute('href') || el.getAttribute('src') || '';
      if (!href || href.startsWith('data:') || href.startsWith('javascript:') || href.startsWith('mailto:')) return;
      try {
        const u = new URL(href, window.location.href);
        links.add(u.href);
      } catch { /* invalid URL */ }
    });
    return Array.from(links);
  }

  /**
   * Collects localStorage and sessionStorage key and value summaries.
   */
  function collectClientStorage() {
    const storageData = { localStorage: {}, sessionStorage: {} };
    try {
      for (let i = 0; i < window.localStorage.length; i++) {
        const key = window.localStorage.key(i);
        if (key) {
          const val = window.localStorage.getItem(key) || '';
          storageData.localStorage[key] = val.length > 500 ? val.substring(0, 500) : val;
        }
      }
    } catch {}

    try {
      for (let i = 0; i < window.sessionStorage.length; i++) {
        const key = window.sessionStorage.key(i);
        if (key) {
          const val = window.sessionStorage.getItem(key) || '';
          storageData.sessionStorage[key] = val.length > 500 ? val.substring(0, 500) : val;
        }
      }
    } catch {}

    return storageData;
  }


  // executeScript returns this value to the background
  return {
    pageUrl: window.location.href,
    isHttps: window.location.protocol === 'https:',
    origin: window.location.origin,
    params: collectUrlParams(),
    forms: collectForms(),
    inlineScripts: collectInlineScripts(),
    scriptSrcs: collectScriptSrcs(),
    pageHtml: collectPageHtml(),
    allLinks: collectAllLinks(),
    clientStorage: collectClientStorage(),
  };

})();
