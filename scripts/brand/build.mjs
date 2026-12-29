import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { launch } from "../acceptance/cdp.mjs";
import {
  BRAND_BLUE_BOTTOM, BRAND_BLUE_TOP, MARK_GATE, MARK_SHIELD, MARK_SHIELD_STROKE, WORDMARK_PATH, WORDMARK_STROKE, WORDMARK_VIEWBOX,
} from "../../ui/src/app/ui/brand/brand-geometry.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "../..");
const assets = join(root, "ui/src/assets"), docs = join(root, "docs/brand");

const glyph = (color) => `<path d="${MARK_SHIELD}" fill="none" stroke="${color}" stroke-width="${MARK_SHIELD_STROKE}" stroke-linejoin="round"/><path d="${MARK_GATE}" fill="${color}"/>`;
const gradient = (id) => `<linearGradient id="${id}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${BRAND_BLUE_TOP}"/><stop offset="1" stop-color="${BRAND_BLUE_BOTTOM}"/></linearGradient>`;
const tile = (rx = 15) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs>${gradient("menshen-tile")}</defs><rect width="64" height="64" rx="${rx}" fill="url(#menshen-tile)"/>${glyph("#fff")}</svg>\n`;

const [wx, wy, ww, wh] = WORDMARK_VIEWBOX.split(" ").map(Number);
const scale = 1.1, gap = 18, wordX = 64 + gap, wordY = (64 - wh * scale) / 2;
const lockupWidth = +(wordX + ww * scale).toFixed(2);
const lockup = (color) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${lockupWidth} 64"><title>Menshen</title><defs>${gradient("menshen-lockup")}</defs><rect width="64" height="64" rx="15" fill="url(#menshen-lockup)"/>${glyph("#fff")}`
  + `<g transform="translate(${wordX} ${+wordY.toFixed(2)}) scale(${scale}) translate(${-wx} ${-wy})"><path d="${WORDMARK_PATH}" fill="none" stroke="${color}" stroke-width="${WORDMARK_STROKE}" stroke-linejoin="round"/></g></svg>\n`;

mkdirSync(docs, { recursive: true });
writeFileSync(join(assets, "favicon.svg"), tile());
writeFileSync(join(docs, "menshen-mark.svg"), tile());
writeFileSync(join(docs, "menshen-lockup-light.svg"), lockup("#0f1b2d"));
writeFileSync(join(docs, "menshen-lockup-dark.svg"), lockup("#e6edf6"));

const browser = await launch({ width: 400, height: 400 });
await browser.cdp("Emulation.setDeviceMetricsOverride", { width: 400, height: 400, deviceScaleFactor: 1, mobile: false });
await browser.cdp("Emulation.setDefaultBackgroundColorOverride", { color: { r: 0, g: 0, b: 0, a: 0 } });
async function png(svg, size) {
  const src = `data:image/svg+xml;base64,${Buffer.from(svg).toString("base64")}`;
  await browser.navigate(`data:text/html,${encodeURIComponent(`<!doctype html><body style="margin:0"><img width="${size}" height="${size}" style="display:block" src="${src}">`)}`);
  await browser.waitFor("document.images[0].complete && document.images[0].naturalWidth > 0");
  const { data } = await browser.cdp("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: size, height: size, scale: 1 } });
  return Buffer.from(data, "base64");
}
const icoSizes = [16, 32, 48];
const icoImages = [];
for (const size of icoSizes) icoImages.push(await png(tile(), size));
const touch = await png(tile(0), 180);
await browser.close();

const header = Buffer.alloc(6 + 16 * icoImages.length);
header.writeUInt16LE(0, 0); header.writeUInt16LE(1, 2); header.writeUInt16LE(icoImages.length, 4);
let offset = header.length;
icoImages.forEach((image, i) => {
  const entry = 6 + 16 * i, size = icoSizes[i];
  header.writeUInt8(size, entry); header.writeUInt8(size, entry + 1); header.writeUInt8(0, entry + 2); header.writeUInt8(0, entry + 3);
  header.writeUInt16LE(1, entry + 4); header.writeUInt16LE(32, entry + 6); header.writeUInt32LE(image.length, entry + 8); header.writeUInt32LE(offset, entry + 12);
  offset += image.length;
});
writeFileSync(join(assets, "favicon.ico"), Buffer.concat([header, ...icoImages]));
writeFileSync(join(assets, "apple-touch-icon.png"), touch);
console.info(`Brand files written: favicon.svg, favicon.ico (${icoSizes.join("/")}), apple-touch-icon.png (180), docs/brand lockups ${lockupWidth}x64.`);
