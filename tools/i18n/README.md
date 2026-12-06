# Translations

Language files live in `src/i18n/<lang>.json` as `{ "English text": "translation" }`. Text with values uses
placeholders that match the English (`"{0} entries"` → `"{0} entrées"`); a translation may leave one out.
Anything missing falls back to English, so a new feature never shows a blank.

- `node tools/i18n/extract.mjs > strings.json` lists the UI strings found in `src/` (needs `npm i -D acorn acorn-walk`).
  Compare with a language file to find what's new and needs translating.
- UI text is translated by the DOM builder (`h()` in `src/ui/dom.js`) and by `t()` for text set directly.
  Vault data goes in with `raw()` so it is never translated.
- Arabic is right-to-left: `<html dir="rtl">` is set automatically; RTL-specific CSS is at the end of `style.css`.
