// Filter chips (.chip, aria-pressed, wraps) and segmented groups.
// <Chips label={t('area.label')} items={[{ id: 'all', label: t('area.all'), count: 8 }]} value={area} onChange={setArea} />
// <Segmented kind="scope|segc|mseg" label=... items={[{ id, label, count?, onClick? }]} value onChange />
//   scope = "This page | Whole site" box, segc = settings/report toggles, mseg = menu rows (Language, Theme)

export function Chips({ items, value, onChange, label, className = 'hs' }) {
  return (
    <div className={className} role="group" aria-label={label}>
      {items.map((it) => (
        <button key={it.id} type="button" className="chip" aria-pressed={value === it.id} onClick={() => onChange(it.id)}>
          {it.label}{it.count !== undefined && <> <b className="num">{it.count}</b></>}
        </button>
      ))}
    </div>
  );
}

export function Segmented({ kind = 'segc', items, value, onChange, label, title }) {
  const body = items.map((it) => (
    <button
      key={it.id} type="button" aria-pressed={value === it.id} title={it.title}
      onClick={() => (it.onClick ? it.onClick() : onChange?.(it.id))}
    >
      {it.label}{it.count !== undefined && <> <b className="num">{it.count}</b></>}
    </button>
  ));
  if (kind === 'mseg') return <div className="mseg" role="group" aria-label={label}><span>{title || label}</span>{body}</div>;
  return <div className={kind} role="group" aria-label={label}>{body}</div>;
}
