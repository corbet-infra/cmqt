// Bundle src/main.ts with mqtt.js into dist/ next to index.html and style.css, with the web app
// manifest, the service worker and the icons (drawn here, see icon.mjs).
import { copyFileSync, mkdirSync, statSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { readFileSync } from "node:fs";
import { build } from "esbuild";
import { iconPng } from "./icon.mjs";

// CMQT_DIST: another output directory (the browser check builds one page per broker).
const dist = process.env.CMQT_DIST ?? "dist";
mkdirSync(dist, { recursive: true });
await build({
  entryPoints: ["src/main.ts"],
  bundle: true,
  minify: true,
  format: "esm",
  target: "es2022",
  platform: "browser",
  outfile: `${dist}/app.js`,
  // Where the page finds its broker and the relay's /push endpoints: its own origin, unless the build says otherwise
  // (local work only: CMQT_BROKER=ws://127.0.0.1:9001, CMQT_PUSH_BASE=http://127.0.0.1:8300). Never from the address bar.
  define: {
    __BROKER__: JSON.stringify(process.env.CMQT_BROKER ?? ""),
    __PUSH_BASE__: JSON.stringify(process.env.CMQT_PUSH_BASE ?? ""),
  },
  legalComments: "none",
});
for (const f of ["index.html", "style.css", "manifest.webmanifest", "sw.js"]) copyFileSync(f, `${dist}/${f}`);
for (const [name, size] of [["icon-192.png", 192], ["icon-512.png", 512], ["apple-touch-icon.png", 180]]) {
  writeFileSync(`${dist}/${name}`, iconPng(size));
}
const raw = statSync(`${dist}/app.js`).size;
const gz = gzipSync(readFileSync(`${dist}/app.js`)).length;
console.log(`${dist}/app.js ${raw} bytes, ${gz} bytes gzipped`);
