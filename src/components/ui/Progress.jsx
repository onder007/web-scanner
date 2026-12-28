// Determinate progress bar (.prog, role=progressbar). No endless animation.
// <Progress value={84} max={150} label={t('links.scanLabel')} valueText? />
export default function Progress({ value = 0, max = 100, label, valueText }) {
  const pct = max > 0 ? Math.min(100, Math.max(0, (value / max) * 100)) : 0;
  return (
    <span className="prog" role="progressbar" aria-valuemin={0} aria-valuemax={max} aria-valuenow={value}
      aria-valuetext={valueText} aria-label={label}>
      <i style={{ width: `${pct}%` }} />
    </span>
  );
}
