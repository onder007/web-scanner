// Scan history (src/storage/historyDb.js).
import { useCallback, useEffect, useState } from 'react';
import { getScanHistory, clearScanHistory } from '../storage/historyDb.js';
import { onStorage, hasChrome } from './chrome.js';

/**
 * @param {'security'|'links'|'all'} type
 * @returns {{ items: Entry[], loading: boolean, reload(), clear(), remove(ids: string[]) }}
 * Entry: { id, date, url, host, type, grade, counts, issueKeys, summary, stats, findings }, newest first.
 */
export function useHistory(type = 'all') {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const reload = useCallback(() => {
    if (!hasChrome) { setItems([]); setLoading(false); return Promise.resolve(); }
    setLoading(true);
    return getScanHistory(type).then((h) => { setItems(h); setLoading(false); }, () => setLoading(false));
  }, [type]);
  useEffect(() => {
    reload();
    const a = onStorage('local', 'securityHistory', reload);
    const b = onStorage('local', 'linkHistory', reload);
    return () => { a(); b(); };
  }, [reload]);
  const clear = useCallback(() => clearScanHistory().then(reload), [reload]);
  // Delete some entries (e.g. one site): historyDb has no delete, so the lists are rewritten here.
  const remove = useCallback(async (ids) => {
    const drop = new Set(ids);
    const data = await chrome.storage.local.get(['securityHistory', 'linkHistory']);
    await chrome.storage.local.set({
      securityHistory: (data.securityHistory || []).filter((h) => !drop.has(h.id)),
      linkHistory: (data.linkHistory || []).filter((h) => !drop.has(h.id)),
    });
    return reload();
  }, [reload]);
  return { items, loading, reload, clear, remove };
}
