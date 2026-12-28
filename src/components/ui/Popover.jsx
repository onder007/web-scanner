// Native popover (Chrome 114+) anchored under the button that opened it.
// Trigger: any element with popovertarget="<id>" (lowercase attribute, React passes it through):
//   <button className="ib" popovertarget="menu" aria-label=...>...</button>
//   <Popover id="menu">...menu items (.mi, .msep, .mseg)...</Popover>
// From code: showPopover('settings'), hidePopover('menu').
import { useEffect, useRef } from 'react';

export const showPopover = (id) => { try { document.getElementById(id)?.showPopover(); } catch {} };
export const hidePopover = (id) => { try { document.getElementById(id)?.hidePopover(); } catch {} };

function place(pop) {
  const btn = [...document.querySelectorAll(`[popovertarget="${pop.id}"]`)].find((b) => b.offsetParent && !pop.contains(b));
  if (!btn) return;
  const r = btn.getBoundingClientRect();
  const w = pop.offsetWidth;
  pop.style.top = `${r.bottom + 4}px`;
  pop.style.left = `${Math.max(12, Math.min(r.right - w, innerWidth - w - 12))}px`;
}

const items = (pop) => [...pop.querySelectorAll('a[href],button:not(:disabled),input:not(:disabled)')].filter((e) => e.offsetParent);
// Up/Down/Home/End move between the items of a menu-like popover (no role); Tab still works
const ARROW = { ArrowDown: 1, ArrowUp: -1, Home: 'first', End: 'last' };

export default function Popover({ id, className, role, labelledBy, onToggle, children }) {
  const ref = useRef(null);
  const onToggleRef = useRef(onToggle);
  onToggleRef.current = onToggle;
  useEffect(() => {
    const el = ref.current;
    const h = (e) => {
      if (e.newState === 'open') {
        place(el);
        if (!role) items(el)[0]?.focus(); // menu-like: focus goes into the list (dialogs place their own focus)
      }
      onToggleRef.current?.(e.newState === 'open');
    };
    const k = (e) => {
      const d = ARROW[e.key];
      if (role || !d) return;
      const list = items(el);
      const i = list.indexOf(document.activeElement);
      const next = d === 'first' ? 0 : d === 'last' ? list.length - 1 : (i + d + list.length) % list.length;
      list[next]?.focus();
      e.preventDefault();
    };
    el.addEventListener('toggle', h);
    el.addEventListener('keydown', k);
    return () => { el.removeEventListener('toggle', h); el.removeEventListener('keydown', k); };
  }, [role]);
  return (
    <div ref={ref} id={id} popover="auto" className={className} role={role} aria-labelledby={labelledBy}>
      {children}
    </div>
  );
}
