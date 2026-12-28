// Line icons with their default sizes and stroke widths.
// <Icon name="clock" /> ; size/className override the defaults. Always aria-hidden: label the button instead.

// name: [paths, size, strokeWidth, className]
const ICONS = {
  logo: ['<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/><path d="M10.5 13.5l3-3M9.5 11.5l-1 1a2 2 0 0 0 2.8 2.8l1-1M14.5 12.5l1-1a2 2 0 0 0-2.8-2.8l-1 1"/>', 20],
  clock: ['<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>', 18],
  menu: ['<path d="M4 7h16M4 12h16M4 17h16"/>', 18],
  redo: ['<path d="M20 12a8 8 0 1 1-2.3-5.7M20 4v5h-5"/>', 14],
  down: ['<path d="M6 9l6 6 6-6"/>', 12, 2.4],
  chev: ['<path d="M9 6l6 6-6 6"/>', 14, 2.4, 'chev'],
  lchev: ['<path d="M9 6l6 6-6 6"/>', 14, 2.4, 'lchev'],
  left: ['<path d="M15 6l-6 6 6 6"/>', 14, 2.4],
  right: ['<path d="M9 6l6 6-6 6"/>', 14, 2.4],
  arrow: ['<path d="M5 12h14M13 6l6 6-6 6"/>', 18],
  check: ['<path d="M5 12.5l4.5 4.5L19 7.5"/>', 16, 2.4],
  check12: ['<path d="M5 12.5l4.5 4.5L19 7.5"/>', 12, 2.6],
  info: ['<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>', 14],
  alert: ['<path d="M12 3l9.5 17h-19z"/><path d="M12 10v4M12 17h.01"/>', 14],
  out: ['<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>', 14],
  copy: ['<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a1 1 0 0 1 1-1h9"/>', 14],
  gear: ['<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>', 16],
  link: ['<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>', 18],
  print: ['<path d="M6 9V3h12v6M6 18H4a1 1 0 0 1-1-1v-6a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v6a1 1 0 0 1-1 1h-2"/><rect x="6" y="14" width="12" height="7"/>', 14],
  x: ['<path d="M6 6l12 12M18 6L6 18"/>', 18],
  stop: ['<rect x="7" y="7" width="10" height="10" rx="1.5"/>', 14],
  trash: ['<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>', 14],
  net: ['<path d="M4 6h16M4 12h10M4 18h6"/><circle cx="18" cy="16" r="3"/>', 18],
  send: ['<path d="M21 3L10 14M21 3l-7 18-4-7-7-4z"/>', 14],
};

export const ICON_NAMES = Object.keys(ICONS);

export default function Icon({ name, size, className }) {
  const [paths, s = 14, w = 2, cls] = ICONS[name] || ICONS.info;
  const px = size || s;
  return (
    <svg
      className={[cls, className].filter(Boolean).join(' ') || undefined}
      width={px} height={px} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth={w} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"
      dangerouslySetInnerHTML={{ __html: paths }}
    />
  );
}
