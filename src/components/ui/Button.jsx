// Buttons.
// <Button variant="primary|ghost" size="lg" square icon="redo" href? ...> -> .btn
// <IconButton icon="clock" label="History" /> -> .ib (32x32, label is required: aria-label + title)
// <CopyButton text={() => code} label={t('common.copy')} /> -> label turns into "Copied" for 2 s
import { useEffect, useRef, useState } from 'react';
import Icon from './Icon.jsx';
import { useT } from '../../utils/i18n.js';

const cx = (...c) => c.filter(Boolean).join(' ');

export function Button({ variant, size, square, wide, icon, href, className, children, type = 'button', ...rest }) {
  const cls = cx('btn', variant, size, square && 'sq', wide && 'wide', className);
  const body = <>{icon && <Icon name={icon} />}{children}</>;
  if (href) return <a className={cls} href={href} {...rest}>{body}</a>;
  return <button type={type} className={cls} {...rest}>{body}</button>;
}

export function IconButton({ icon, label, size, className, children, ...rest }) {
  return (
    <button type="button" className={cx('ib', className)} aria-label={label} title={label} {...rest}>
      <Icon name={icon} size={size} />{children}
    </button>
  );
}

/** Copies text to the clipboard. `text` may be a function so big texts are built only on click. */
export async function copyText(text) {
  const value = typeof text === 'function' ? text() : text;
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    return false;
  }
}

// base="mi" for a menu item inside a popover.
export function CopyButton({ text, label, variant, size, className, icon = 'copy', base = 'btn', onCopied, ...rest }) {
  const t = useT();
  const [done, setDone] = useState(false);
  const timer = useRef(0);
  useEffect(() => () => clearTimeout(timer.current), []);
  const onClick = async () => {
    if (done) return;
    if (!(await copyText(text))) return;
    setDone(true);
    onCopied?.();
    timer.current = setTimeout(() => setDone(false), 2000);
  };
  return (
    <button type="button" className={cx(base, variant, size, done && 'copied', className)} onClick={onClick} {...rest}>
      <Icon name={icon} /><span aria-live="polite">{done ? t('common.copied') : label}</span>
    </button>
  );
}
