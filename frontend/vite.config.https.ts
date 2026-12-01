// Serveur de développement en HTTPS sur l'hôte local de la PWA (OAuth exige HTTPS et un redirect_uri exact).
// Usage : voir docs/DEV-HTTPS.md §7.   npm run dev:https
// Volontairement séparé de vite.config.ts et hors de `tsc` (tsconfig n'inclut que src et vite.config.ts).
import { readFileSync } from 'node:fs';
import { mergeConfig } from 'vite';
import base from './vite.config';

const cert = process.env.TT_DEV_CERT;
const key = process.env.TT_DEV_KEY;
if (!cert || !key) {
  throw new Error('Définir TT_DEV_CERT et TT_DEV_KEY (certificat et clé PEM générés par mkcert, hors dépôt). Voir docs/DEV-HTTPS.md §7.');
}

export default mergeConfig(base, {
  server: {
    host: 'dev.tuple-trace.me',
    allowedHosts: ['dev.tuple-trace.me'],
    port: 5173,
    strictPort: true, // le callback OAuth est enregistré avec ce port exact
    https: { cert: readFileSync(cert), key: readFileSync(key) },
  },
});
