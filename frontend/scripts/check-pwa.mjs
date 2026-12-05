#!/usr/bin/env node
// Vérifie le build de production (dist/) : PWA installable, cache limité au shell, aucune donnée sensible/simulée embarquée.
// Usage : npm run build && npm run check:pwa [-- --no-mocks]
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = fileURLToPath(new URL('../dist/', import.meta.url));
const noMocks = process.argv.includes('--no-mocks');
const errors = [];
const fail = (m) => errors.push(m);
const read = (f) => readFileSync(join(dist, f), 'utf8');

if (!existsSync(dist)) { console.error('dist/ introuvable : lancez d’abord `npm run build`.'); process.exit(2); }

for (const f of ['index.html', 'sw.js', 'manifest.webmanifest']) if (!existsSync(join(dist, f))) fail(`${f} absent de dist/`);

if (existsSync(join(dist, 'manifest.webmanifest'))) {
  const m = JSON.parse(read('manifest.webmanifest'));
  for (const k of ['name', 'short_name', 'start_url', 'display', 'icons']) if (!m[k]) fail(`manifest : champ « ${k} » manquant`);
  if (m.display && !['standalone', 'fullscreen', 'minimal-ui'].includes(m.display)) fail('manifest : display non installable');
  const sizes = (m.icons ?? []).map((i) => i.sizes);
  for (const need of ['192x192', '512x512']) if (!sizes.includes(need)) fail(`manifest : icône ${need} manquante`);
  if (!(m.icons ?? []).some((i) => i.purpose === 'maskable')) fail('manifest : aucune icône maskable');
  for (const i of m.icons ?? []) if (!existsSync(join(dist, i.src))) fail(`manifest : fichier d’icône absent (${i.src})`);
}

if (existsSync(join(dist, 'sw.js'))) {
  const sw = read('sw.js');
  // Cache = shell statique uniquement : aucune entrée de précache vers /api, aucune route d'exécution (runtimeCaching).
  if (/url:\s*["'](\/)?api\//.test(sw)) fail('sw.js : une entrée de précache cible /api');
  if (/registerRoute\([^)]*\/api/.test(sw)) fail('sw.js : une route de cache cible /api');
  if (!/NavigationRoute|navigateFallback/.test(sw)) fail('sw.js : pas de repli de navigation vers index.html (routage SPA hors ligne)');
  if (!/api/.test(sw)) fail('sw.js : la liste de refus /api semble absente du repli de navigation');
}

if (existsSync(join(dist, 'sw.js'))) {
  // Aucune stratégie de cache à l'exécution : seul le précache du shell est permis.
  if (/NetworkFirst|CacheFirst|StaleWhileRevalidate/.test(read('sw.js'))) fail('sw.js : stratégie de cache à l’exécution présente');
}
if (existsSync(join(dist, 'index.html'))) {
  // La CSP (script-src 'self') interdit tout script en ligne.
  for (const [, attrs, body] of read('index.html').matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
    if (!/\ssrc=/.test(attrs) || body.trim()) fail('index.html : script en ligne incompatible avec la CSP');
  }
}

// Aucun jeton ou stockage persistant de jeton dans le code livré.
function walk(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}
const js = walk(dist).filter((f) => f.endsWith('.js') && !f.endsWith('sw.js') && !/workbox/.test(f));
for (const f of walk(dist)) {
  if (f.endsWith('.map')) fail(`${f.slice(dist.length)} : carte des sources livrée`);
}
for (const f of js) {
  const code = readFileSync(f, 'utf8');
  if (/v4\.public\.[A-Za-z0-9_-]{40,}/.test(code)) fail(`${f.slice(dist.length)} : jeton PASETO embarqué`);
  if (/localStorage\.setItem|indexedDB\.open/.test(code)) fail(`${f.slice(dist.length)} : écriture dans localStorage/IndexedDB`);
  if (noMocks && /mesures_capteurs_demo|\(démo\)/.test(code)) fail(`${f.slice(dist.length)} : données simulées présentes dans un build « sans mocks »`);
}

if (errors.length) { console.error(errors.map((e) => `✗ ${e}`).join('\n')); process.exit(1); }
console.log(`✓ dist/ conforme (${js.length} fichier(s) JS analysé(s)${noMocks ? ', sans mocks' : ''}).`);
