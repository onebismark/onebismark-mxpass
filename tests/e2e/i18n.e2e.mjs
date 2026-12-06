// Languages: French, Spanish, Portuguese, Arabic (right-to-left). Picked from the browser, switchable in Settings.
import { devices } from 'playwright-core';
import { serve, launch, errorWatch, step } from './lib.mjs';

const srv = await serve();
const browser = await launch();
const { errors, watch } = errorWatch();
const LANGS = {
  fr: { locale: 'fr-FR', open: 'Ouvrir un fichier', username: "Nom d'utilisateur", settings: 'Paramètres', dir: 'ltr' },
  es: { locale: 'es-ES', open: 'Abrir archivo', username: 'Usuario', settings: 'Ajustes', dir: 'ltr' },
  pt: { locale: 'pt-BR', open: 'Abrir arquivo', username: 'Usuário', settings: 'Configurações', dir: 'ltr' },
  ar: { locale: 'ar-EG', open: 'فتح ملف', username: 'اسم المستخدم', settings: 'الإعدادات', dir: 'rtl' },
};
for (const [code, L] of Object.entries(LANGS)) {
  const ctx = await browser.newContext({ ...devices['Pixel 7'], locale: L.locale });
  const page = await ctx.newPage();
  watch(page);
  await page.goto(`${srv.origin}/`);
  await page.waitForSelector('.welcome-card h1');
  const attrs = await page.evaluate(() => [document.documentElement.lang, document.documentElement.dir]);
  if (attrs[0] !== code || attrs[1] !== L.dir) throw new Error(`${code}: html lang/dir = ${attrs}`);
  await page.getByRole('button', { name: L.open }).waitFor();
  await page.locator('.welcome-actions .btn').nth(2).click(); // demo
  await page.waitForSelector('.vault .entry');
  await page.locator('.entry').filter({ hasText: 'GitHub' }).first().click();
  await page.waitForSelector(`.detail .kv .k >> text=${L.username}`);
  // vault data is never translated
  if (!(await page.locator('.detail h2').textContent()).includes('GitHub')) throw new Error('title changed');
  // nothing overflows the phone screen, also right-to-left
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth + 1);
  if (overflow) throw new Error(`${code}: page scrolls sideways`);
  step(`${code}: picked from the browser (${L.locale}), lang=${attrs[0]} dir=${attrs[1]}, UI translated, vault data untouched, fits the phone`);
  await ctx.close();
}

// Switch language in Settings without reloading
const ctx = await browser.newContext({ viewport: { width: 1280, height: 820 }, locale: 'en-US' });
const page = await ctx.newPage();
watch(page);
await page.goto(`${srv.origin}/`);
await page.getByRole('button', { name: 'Demo' }).click();
await page.waitForSelector('.vault .entry');
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: /^Settings/ }).click();
await page.locator('.modal label').filter({ hasText: 'Language' }).locator('select').selectOption('fr');
await page.waitForSelector('.toast >> text=Langue modifiée');
await page.waitForSelector('.vault .entry');
if (!(await page.getByPlaceholder(/Rechercher/).count())) throw new Error('not switched');
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: 'Paramètres…', exact: true }).click();
await page.locator('.modal label').filter({ hasText: 'Langue' }).locator('select').selectOption('en');
await page.waitForSelector('.toast >> text=Language changed');
step('switched English → French → English from Settings, live, with the vault still open');

console.log('errors:', errors.length ? errors : 'none');
await browser.close(); srv.close();
if (errors.length) process.exit(1);
console.log('I18N E2E PASSED');
