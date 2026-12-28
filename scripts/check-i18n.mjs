// Fails when a key exists in one language only. Run: node scripts/check-i18n.mjs
import { translations } from '../src/utils/i18n.js';

const [en, tr] = [translations.en, translations.tr];
const missing = [
  ...Object.keys(en).filter((k) => !(k in tr)).map((k) => `tr is missing ${k}`),
  ...Object.keys(tr).filter((k) => !(k in en)).map((k) => `en is missing ${k}`),
];
if (missing.length) {
  console.error(missing.join('\n'));
  process.exit(1);
}
console.log(`i18n ok: ${Object.keys(en).length} keys in en and tr`);
