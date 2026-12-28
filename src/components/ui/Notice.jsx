// Inline messages.
// <Notice action={<Button variant="primary">...</Button>}>You are now on <b>example.org</b>...</Notice>  -> .notice (role=status)
// <FieldMessage kind="err|info|warn2" id="u-msg">text</FieldMessage>  -> .fmsg under a field (err = role=alert)
import Icon from './Icon.jsx';

export function Notice({ icon = 'info', action, children }) {
  return (
    <div className="notice" role="status">
      <Icon name={icon} /><span>{children}</span>{action}
    </div>
  );
}

export function FieldMessage({ kind = 'info', id, children }) {
  const err = kind === 'err';
  return (
    <p className={`fmsg ${kind}`} id={id} role={err ? 'alert' : undefined}>
      <Icon name={kind === 'info' ? 'info' : 'alert'} /><span>{children}</span>
    </p>
  );
}
