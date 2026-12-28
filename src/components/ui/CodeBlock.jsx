// Fix code block: file path bar (cut from the start) + Copy, then the code.
// <CodeBlock path="/etc/nginx/conf.d/security.conf" code={snippet.code} />  copy={false} hides the button
import { CopyButton } from './Button.jsx';
import { useT } from '../../utils/i18n.js';

export default function CodeBlock({ path, code, copy = true, copyLabel }) {
  const t = useT();
  return (
    <div className="code">
      <div className="cbar">
        {/* LRM marks keep the rtl ellipsis trick from moving the leading "/" */}
        <span className="fpath" title={path}>{'‎'}{path}{'‎'}</span>
        {copy && <CopyButton text={code} label={copyLabel || t('common.copy')} />}
      </div>
      <pre><code>{code}</code></pre>
    </div>
  );
}
