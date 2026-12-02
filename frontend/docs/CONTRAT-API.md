# Contrat frontend / backend (état du dépôt de Cheima)

## Authentification : OAuth 2.0 Authorization Code + PKCE (S256), client public `tupletrace-pwa`
| Étape | Route | Remarques |
|---|---|---|
| 1. Autorisation | navigation vers `GET /api/oauth/authorize?response_type=code&client_id&redirect_uri&state&code_challenge&code_challenge_method=S256&scope` | `redirect_uri` = `<origine>/auth/callback`, exactement présent dans `TT_OAUTH_CALLBACKS` |
| 2. Interaction | `GET/POST /api/oauth/interaction` (303) | Formulaires de connexion, MFA et consentement **hébergés par le serveur** ; le mot de passe ne passe jamais par React |
| 3. Callback | `/auth/callback?code&state` (page React) | `state` vérifié, verifier/state consommés, query retirée de l'URL |
| 4. Jeton | `POST /api/oauth/token` (form-urlencoded : `grant_type, code, client_id, redirect_uri, code_verifier`) | 200 `{access_token, token_type:"Bearer", expires_in, scope?}` ; 400 `invalid_grant` ; pas de secret ni d'en-tête Authorization |
| 5. Profil | `GET /api/auth/me` (scope `profile`) | `{id, org, roles[]}` |
| Déconnexion | `POST /api/auth/logout` | 204, jeton révoqué |
| Révocation MFA | `POST /api/auth/factor/revoke` (scope `mfa:revoke`) | 204 ; 403 si preuve > 5 min ou scope absent |

Ré-authentification (action sensible) : nouvelle autorisation OAuth avec les scopes nécessaires, retour sur la même page.
Jeton : PASETO v4.public de 15 min. Le frontend le garde en mémoire et n'en lit que `sub`, `exp` et `auth_time` (sans vérifier la signature).
`POST /api/auth/login` (JSON) est l'ancien flux, conservé côté serveur en `isolated-development` jusqu'à la fusion de cette migration ; le frontend ne l'utilise plus.

## Import CSV : `POST /api/datasets` (multipart : `config` PUIS `file`)
Contrat de Yosr : `docs/contrat-import-datasets.md` (main, PR #20). `config` est construit par `src/lib/importConfig.ts` :
`{"format":"COMMA_DOT","columns":[{"name":"record_id","type":"INTEGER","role":"CLE"},{"name":"sensor","type":"TEXT","role":"INTERDIT"},{"name":"temperature","type":"DECIMAL","role":"ELIGIBLE","precision":5,"scale":2,"tolerance":0.05}]}`
- `format` : `COMMA_DOT` (« , » + décimales « . ») ou `SEMICOLON_COMMA` (« ; » + décimales « , »). Autres combinaisons (tabulation, « ; » avec « . ») refusées côté client.
- Pas de `pk` (400 sinon) : la clé est la colonne de rôle `CLE`. Toutes les colonnes du CSV figurent dans `columns`, dans l'ordre de l'en-tête.
- `role` : `CLE` (clé choisie), `ELIGIBLE` (colonne marquée, avec `tolerance`), `INTERDIT` (toutes les autres). `type` : `INTEGER`, `DECIMAL` (avec `precision`/`scale`) ou `TEXT` ; `DATE`/`CATEGORY` ne sont pas détectés.
- `step` omis (résolution par défaut : 1 pour INTEGER, 10^-scale pour DECIMAL). Le client vérifie `tolerance` > 0 et ≥ résolution.
- Types estimés sur les premiers 256 Kio ; le serveur revalide tout le fichier (422, fichier refusé en entier). Erreurs sans détail par colonne : seule la référence (traceId) est affichée. Limite : 50 Mio (Undertow `max-post-size` = 52,5 Mio, doit rester > limite serveur pour un 413 `problem+json`).

## Scopes OAuth : un jeton, un scope, une opération
Le serveur délivre des scopes autonomes (`OAuthScopes.java`) : `profile`, `mfa:revoke`, `datasets:read`, `datasets:import`, `datasets:protect`, `audit:read`, `iam:admin`, `iam:recovery`. Seule la combinaison `mfa:revoke profile` est admise ; chaque route métier exige SON scope (`docs/contrat-protection-datasets.md`).
- Connexion : scope `profile` (rôles via `GET /api/auth/me`).
- Lister / détailler un jeu : `datasets:read`. Importer : `datasets:import`. Protéger : `datasets:protect`.
- Chaque autorisation recharge la page et remplace le jeton (en mémoire). Le frontend garde seulement le PROFIL (rôles, nom) dans `sessionStorage` (`tt.profile`, jamais de jeton), repris uniquement pour le même `sub`.
- `RequireScope` explique et redirige sur clic. L'import (fichier choisi, schéma, envoi) se fait sous un seul jeton `datasets:import` ; la protection se confirme sur un écran dédié sous `datasets:protect` (la réponse 201 contient le jeu et son rapport) ; la liste redemande `datasets:read`.
- Question pour Chaima : chaque autorisation redemande-t-elle mot de passe + TOTP ? Un SSO court dans le cookie `__Host-tt-oauth` éviterait trois passages MFA pour importer, lister et protéger.

## Activation et réinitialisation du mot de passe (routes publiques)
| Écran | Route PWA | Appel |
|---|---|---|
| Activation (invitation, 24 h) | `/activation#token=…` | `POST /api/iam/access/activate` `{token, password}` : 204 ou 400 |
| Réinitialisation (15 min) | `/reinitialisation#token=…` | `POST /api/iam/access/reset` `{token, password}` : 204 ou 400 |
| Mot de passe oublié | `/mot-de-passe-oublie` | `POST /api/iam/access/request-reset` `{email}` : 202 toujours |
Le corps contient exactement ces champs. Mot de passe : 12 points de code Unicode au moins, 1 024 unités UTF-16 au plus, aucune transformation. 429 en cas de limite. Le jeton est lu dans le fragment (préféré) ou la query, puis retiré de l'adresse. **À fixer avec Chaima** : le format du lien envoyé par `IamDelivery` (le dépôt n'a pas de transport de production) ; nous proposons `https://<PWA>/activation#token=<jeton>` et `/reinitialisation#token=<jeton>`.

## Manquant côté backend (à demander à Cheima)
| Besoin | Proposition |
|---|---|
| Nom affiché | `/api/auth/me` renvoie `{id, org, roles}` sans `displayName` : l'interface affiche « Utilisateur connecté ». Ajouter `displayName` ou l'e-mail ? |
| Refresh du jeton | Aucun : après 15 min le frontend déconnecte. À confirmer. |
| ALTCHA | Aucun endpoint de défi. |
| Hachage SHA3-224 côté client | Impossible tel quel : le formulaire de connexion est rendu par le serveur (`OAuthServlet`), React ne voit pas le mot de passe. À trancher avec l'encadrant. |
| Ressources métier | `/datasets`, `/distributions`, `/copies/mine`, `/investigations`, `/admin/accounts`, `/audit/events` : à définir. Les routes de `src/api/services.ts` sont des hypothèses. |

## Lancer avec le vrai login
Voir `docs/DEV-HTTPS.md` (hôte `dev.tuple-trace.me`, mkcert, `TT_OAUTH_CALLBACKS`).
1. WildFly + PostgreSQL démarrés, HTTPS sur `https://dev.tuple-trace.me:8443`, build servi par WildFly (même origine que `/api`).
2. `.env.local` : `VITE_MOCK_AUTH=false` et `VITE_USE_MOCKS=true` (OAuth réel, données métier simulées), puis `npm run build`.
