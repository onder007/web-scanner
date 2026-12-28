// "Open page" of a source page: opens it in a tab and outlines the link on it.
// The popup closes as soon as another tab takes focus, so the tab opens in the background, the link is
// marked (host access was granted for the scan), and only then the tab is shown.
import { hasChrome, openTab } from '../../state';

export function openAndOutline(pageUrl, linkUrl) {
  if (!hasChrome || !chrome.tabs?.create || !chrome.scripting) return openTab(pageUrl);
  chrome.tabs.create({ url: pageUrl, active: false }, (tab) => {
    if (!tab) return;
    let finished = false;
    const done = () => {
      if (finished) return;
      finished = true;
      chrome.tabs.onUpdated.removeListener(onUpdated);
      clearTimeout(timer);
      chrome.tabs.update(tab.id, { active: true });
    };
    const timer = setTimeout(done, 10000); // slow page: show it anyway
    function onUpdated(id, info) {
      if (id !== tab.id || info.status !== 'complete') return;
      chrome.scripting.executeScript({ target: { tabId: tab.id }, func: outlineLink, args: [linkUrl] })
        .catch(() => {})
        .finally(done);
    }
    chrome.tabs.onUpdated.addListener(onUpdated);
  });
}

// Runs inside the opened page (no closure: serialized by chrome.scripting).
function outlineLink(url) {
  const norm = (u) => {
    try { const x = new URL(u, location.href); x.hash = ''; return x.href.replace(/\/$/, ''); } catch { return u; }
  };
  const want = norm(url);
  const els = [...document.querySelectorAll('a[href],area[href],img[src],iframe[src],source[src],embed[src],script[src],link[href]')]
    .filter((el) => norm(el.getAttribute('href') ?? el.getAttribute('src')) === want);
  // Fixed red outline on the foreign page (no access to the extension's theme tokens there)
  for (const el of els) { el.style.outline = '3px solid #e5484d'; el.style.outlineOffset = '2px'; }
  els.find((el) => el.getClientRects().length)?.scrollIntoView({ block: 'center' });
}
