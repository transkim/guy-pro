// Renders the GUY PRO logo to PNG icons (app/img, build/) with Playwright.
import { createRequire } from 'node:module';
const { chromium } = createRequire(import.meta.url)('playwright');
import fs from 'node:fs';
const svg = (bg) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#4da3ff"/><stop offset="1" stop-color="#1f4fff"/></linearGradient><radialGradient id="b" cx=".5" cy=".3" r=".8"><stop offset="0" stop-color="#14245a"/><stop offset="1" stop-color="#070d24"/></radialGradient></defs>${bg ? '<rect width="512" height="512" rx="112" fill="url(#b)"/>' : ''}<g transform="translate(96 80) scale(5)"><path d="M32 4l24 9v17c0 14-10.2 25.6-24 30C18.2 55.6 8 44 8 30V13z" fill="url(#g)"/><path d="M32 11l18 6.8V30c0 10.6-7.4 19.6-18 23-10.6-3.4-18-12.4-18-23V17.8z" fill="#0b1638" opacity=".92"/><circle cx="32" cy="28" r="6" fill="#4da3ff"/><path d="M29.5 32h5l1.5 12h-8z" fill="#4da3ff"/></g></svg>`;
fs.mkdirSync('build', { recursive: true });
fs.writeFileSync('build/icon.svg', svg(true));
fs.writeFileSync('build/icon-foreground.svg', svg(false));
const b = await chromium.launch();
const p = await b.newPage();
for (const [file, size, bg] of [['app/img/icon-192.png', 192, true], ['app/img/icon-512.png', 512, true], ['build/icon.png', 1024, true], ['build/icon-256.png', 256, true], ['build/icon-only.png', 1024, true], ['build/icon-foreground.png', 1024, false]]) {
  await p.setViewportSize({ width: size, height: size });
  await p.setContent(`<style>html,body{margin:0;background:transparent}</style><img src="data:image/svg+xml;base64,${Buffer.from(svg(bg)).toString('base64')}" width="${size}" height="${size}">`);
  await p.screenshot({ path: file, omitBackground: true });
}
await b.close();
console.log('icons done');
