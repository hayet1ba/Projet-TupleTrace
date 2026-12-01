# Checklist de durcissement (à exécuter une fois WildFly lancé)

Exécution automatique : `.\ops\scripts\check-hardening.ps1` (dev) ou avec `-Web https://tuple-trace.me -Api https://api.tuple-trace.me` (prod).
Le script n'a pas été éprouvé sur un serveur réel : en cas de résultat surprenant, vérifier à la main avec les commandes ci-dessous.

| # | Contrôle | Vérification manuelle | Attendu |
|---|---|---|---|
| 1 | TLS 1.3 accepté | `curl.exe -sS -o NUL --tlsv1.3 --tls-max 1.3 https://api.dev.tuple-trace.me:8443/api/health` | code retour 0 |
| 2 | TLS 1.2 refusé | `curl.exe -sS -o NUL --tlsv1.2 --tls-max 1.2 https://api.dev.tuple-trace.me:8443/api/health` | erreur de négociation |
| 3 | En-têtes de la PWA | `curl.exe -sI https://dev.tuple-trace.me:8443/` | CSP, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-Frame-Options`, `Cache-Control` |
| 4 | CSP sans `unsafe-inline` ni `unsafe-eval`, avec l'API dans `connect-src` | lire l'en-tête du point 3 | présent |
| 5 | HSTS | `curl.exe -sI https://tuple-trace.me/` (production, port 443) | `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`. Absent en développement sur 8443 : normal |
| 6 | Redirection HTTP vers HTTPS | `curl.exe -sI http://tuple-trace.me/` (production, port 80) | 301/302 vers `https://` |
| 7 | CORS restrictif sur les routes protégées | `curl.exe -si -X OPTIONS -H "Origin: https://dev.tuple-trace.me:8443" -H "Access-Control-Request-Method: GET" https://api.dev.tuple-trace.me:8443/api/auth/me` | `Access-Control-Allow-Origin` = l'origine exacte, jamais `*` |
| 8 | Origine étrangère refusée | même commande avec `Origin: https://evil.example` | aucun `Access-Control-Allow-Origin` pour cette origine |
| 9 | Pas de cache des réponses sensibles | `curl.exe -si https://api.dev.tuple-trace.me:8443/api/auth/me` | `Cache-Control: no-store` |
| 10 | Pas de secrets dans les journaux d'accès | `Select-String -Path "$env:JBOSS_HOME\standalone\log\*" -Pattern '[?&]code=','code_verifier','access_token','Authorization:','v4\.public\.'` | aucune ligne |
| 11 | Limite d'upload | envoyer un CSV de 50 Mio, puis de 60 Mio (voir `http-limits.cli`) | le premier passe, le second est refusé |
| 12 | Aucune clé ni mot de passe dans le dépôt | `git grep -nE "BEGIN (RSA|EC|PRIVATE)|changeit|password\s*=" -- . ':!docs'` | aucune clé privée ; `changeit` seulement dans la doc mkcert |

## Points d'attention connus

- **CORS du cours** : `Access-Control-Allow-Origin: *` avec `Access-Control-Allow-Credentials: true` sur les origines du domaine. Les routes OAuth écrasent l'en-tête avec l'origine exacte (points 7 et 8). Les autres routes de l'API renverraient `*` tant que Chaima et Yosr n'ont pas fixé leur propre filtre CORS.
- **Journaux d'accès** : le format `combined` du cours consigne la requête complète, query comprise. Les URL d'autorisation contiennent `state` et `code_challenge` (non secrets). Le `code` d'autorisation arrive sur la PWA (`/auth/callback?code=…`), hôte sans journal d'accès configuré par les scripts du cours : si on en active un, filtrer la query.
- **Secrets du serveur** : le mot de passe du keystore TLS passe par la variable `TT_TLS_STORE_PASSWORD`. À migrer vers l'Elytron Credential Store avec Chaima.
