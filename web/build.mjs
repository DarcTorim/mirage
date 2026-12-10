// Сборка фронтенда: node web/build.mjs  → internal/web/dist
import { build } from "esbuild";
import { writeFileSync, mkdirSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = dirname(fileURLToPath(import.meta.url));
const out = join(root, "../internal/web/dist");
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

await build({
  entryPoints: { app: join(root, "src/app.tsx"), sub: join(root, "src/sub.tsx") },
  bundle: true, minify: true, format: "esm", target: "es2022", jsx: "automatic",
  outdir: out, legalComments: "none",
  nodePaths: (process.env.NODE_PATH || "").split(":").filter(Boolean),
  define: { "process.env.NODE_ENV": '"production"' },
  logLevel: "info",
});

const html = (title, js, css) => `<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><meta name="theme-color" content="#07090d">
<title>${title}</title><link rel="stylesheet" href="${css}"></head>
<body><div id="root"></div><script type="module" src="${js}"></script></body></html>`;
writeFileSync(join(out, "index.html"), html("Mirage", "./app.js", "./app.css"));
writeFileSync(join(out, "sub.html"), html("Подписка", "/s/_/sub.js", "/s/_/sub.css"));
