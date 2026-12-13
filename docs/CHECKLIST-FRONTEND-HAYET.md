# Checklist de suivi : Hayet, frontend PWA et expérience utilisateur

État établi le 05/12/2026 par **lecture du code**. Aucun test sur WildFly ni dans un navigateur réel n'a été exécuté.

**Règle :** cocher une case seulement quand la preuve existe (test vert, capture DevTools, commande et résultat).

Légende : 🟢 présent dans le code, à qualifier · 🟠 partiel · 🔴 non fonctionnel avec le vrai backend · ⛔ bloqué par le backend

## 1. Vue d'ensemble

| Tâche | Priorité | État | Dépend de |
|---|---|---|---|
| OAuth PKCE | Haute | 🟢 | WildFly HTTPS |
| MFA TOTP | Haute | 🟠 | Chaima |
| RBAC dynamique | Haute | 🟠 | Chaima |
| Gestion des comptes | Haute | 🔴 | Chaima |
| Datasets | Haute | 🟢 | WildFly HTTPS |
| Distribution | Haute | 🔴 | Yosr, Chaima |
| Espace destinataire | Haute | 🟠 corrigé (lot 1), à tester | |
| Espace enquêteur | Haute | ⛔ aucune route `/api/investigations` | Yosr |
| Espace auditeur | Haute | 🟠 corrigé (lot 1), à tester | Cheima pour les preuves |
| RFC 9457 | Haute | 🟠 | Cheima (CORS) |
| PWA (Service Worker, cache) | Haute | 🟢 | |
| Domaines et callback | Haute | 🟢 | Cheima, Hayet |
| Accessibilité | Moyenne | 🟠 | |
| Responsive | Moyenne | 🟠 | |

## 2. Lot 1 : corrections déjà écrites

- [x] Scopes `recipients:manage`, `distributions:prepare`, `distributions:validate`, `copies:download` ajoutés au client OAuth
- [x] Auditeur : `GET /api/audit?after&limit` (au lieu de `/audit/events`), pagination, scope `audit:read`
- [x] Destinataire : `GET /api/copies`, création de lien, téléchargement avec `X-Download-Token`, scope `copies:download`
- [x] Échange du code : le 503 n'est plus présenté comme un 429
- [x] Contrôle de syntaxe TypeScript, et appels API observés avec un faux serveur (routes, corps, en-tête, 503)
- [ ] `npm ci && npm test && npm run build && npm run check:pwa` sur le poste de Hayet
- [ ] Ajouter des tests : réutilisation du lien après échec, lien abandonné après 404, pagination de l'audit
- [ ] Qualification des deux écrans sur WildFly

## 3. Tâches détaillées

### 3.1 OAuth PKCE : qualification réelle du callback React
- [ ] Préparer l'environnement (`docs/DEV-HTTPS.md`), `VITE_MOCK_AUTH=false`
- [ ] Connexion complète : authorize, interaction, consentement, `/auth/callback`, token, `/api/auth/me`
- [ ] Après le callback : ni `code` ni `state` dans la barre d'adresse et l'historique
- [ ] `sessionStorage` : `tt.oauth.pending` supprimé, seul `tt.profile` reste, sans jeton
- [ ] Cas d'erreur : refus, `state` modifié, callback rejoué, attente de plus de 5 min, code expiré (60 s)
- [ ] Statut HTTP de `/auth/callback` servi par WildFly : le repli SPA passe par une page d'erreur 404, vérifier s'il répond 404 ou 200
- [ ] Le premier chargement envoie `?code=` à l'hôte PWA : vérifier qu'aucun journal d'accès ne l'enregistre
- [ ] Même scénario avec le Service Worker déjà installé

### 3.2 MFA TOTP
- [ ] Activation d'un compte par `/activation#token=…`, puis connexion
- [ ] Vérification TOTP : code juste, faux, rejoué
- [ ] Enrôlement TOTP : seulement en ligne de commande (`ops/accounts/EnrollTotp.java`). Décider avec Chaima si une interface est attendue
- [x] Lot 2 : écran des codes de secours écrit (`/account`, comptes ordinaires, scope `iam:recovery`)
- [ ] Lot 2 : `npm test` et `npm run build` à exécuter
- [ ] Qualifier sur WildFly : 8 codes affichés une seule fois, anciens codes refusés
- [ ] Connexion avec un code de secours (compte ordinaire : profil et déconnexion seulement)
- [ ] Retrait du facteur (`/account`), y compris preuve de plus de 5 min
- [ ] Remplacement d'un authentificateur perdu pour un compte privilégié : procédure à définir (Chaima)

### 3.3 RBAC dynamique
- Constat : `/api/auth/me` renvoie `{id, org, roles}`, sans permissions. `NAV` et `App.tsx` codent les rôles en dur.
- [ ] Demander à Chaima un champ `permissions` effectif dans `/api/auth/me`
- [ ] Remplacer les tests de rôle (`RequireRole`, `NAV`, boutons) par des tests de permission
- [ ] Corriger les écarts avec le serveur : préparer une distribution est réservé au GESTIONNAIRE ; lister les jeux au PROPRIETAIRE
- [ ] Modifier `tt.profile` à la main dans DevTools : l'API doit répondre 403

### 3.4 Gestion des comptes
- Constat : la page `/admin` appelle `/admin/accounts`, qui n'existe pas.
- Disponible : `POST /api/iam/admin/{invite,grant,remove,suspend,revoke}` (scope `iam:admin`, TOTP de 5 min au plus). Rôles gérables : GESTIONNAIRE, DESTINATAIRE, ENQUETEUR.
- [ ] Demander à Chaima une route de liste des comptes (sinon il faut saisir des UUID)
- [ ] Demander la réactivation d'un compte suspendu : aucune action ne la permet
- [ ] **À développer :** inviter, attribuer ou retirer un rôle, suspendre, révoquer les sessions
- [ ] Confirmation avant suspension et révocation
- [ ] Traiter 503 à l'invitation (transport d'envoi indisponible)

### 3.5 Datasets
- [ ] Import réel (50 Mio accepté, 60 Mio refusé en 413)
- [ ] Liste, détail, protection et rapport de qualité
- [ ] 409 (déjà protégé), 422 (fichier refusé), 429, 503
- [ ] Mesurer le nombre de saisies mot de passe + TOTP pour importer, lister et protéger (voir `frontend/docs/CONTRAT-API.md`)

- [x] Lot 4 : boutons bloqués pendant l'envoi, retour à la liste, jeu introuvable, tableau défilant

### 3.6 Distribution (lot 2 proposé)
- Constats : le formulaire envoie des e-mails, le serveur attend `{datasetId, recipients:[{recipientId, quota}]}`. La liste lit `d.recipients.length`, absent des résumés (`recipientCount`) : l'écran planterait.
- [ ] ⛔ Yosr / Chaima : le GESTIONNAIRE ne peut pas lister les jeux protégés (`GET /api/datasets` est réservé au PROPRIETAIRE)
- [ ] ⛔ Il ne peut pas non plus lister les comptes pour obtenir le `userId` d'un destinataire
- [x] Lot 3 : page des destinataires (créer, lister)
- [ ] ⛔ Chaima : révocation d'un destinataire fermée par `DistributionAccess` (403)
- [x] Lot 3 : préparation avec quota (identifiants saisis à la main)
- [x] Lot 3 : validation avec suivi, détail, format de liste corrigé
- [x] Lot 3 : révocation avec confirmation
- [ ] ⛔ Chaima : route `/cancel` fermée par `DistributionAccess` (403)
- [ ] Quatre yeux : le préparateur reçoit 403
- [x] Lot 3 : scopes `distributions:prepare`, `distributions:validate`, `recipients:manage`
- [ ] Lot 3 : `npm test`, `npm run build`, puis qualification sur WildFly

Les constats ci-dessus décrivent le code avant le lot 3.

### 3.7 Espace destinataire
- [ ] Liste des copies, téléchargement, décompte du quota
- [ ] Distribution révoquée : la copie disparaît, le téléchargement donne 404
- [ ] 409 (quota réservé), 503 (copie illisible ou altérée)
- [ ] Préflight CORS avec `X-Download-Token` entre les deux origines

### 3.8 Espace enquêteur
- [ ] ⛔ Yosr : définir et livrer le contrat des investigations et du rapport signé
- [ ] Garder la mention « simulé » tant que la route n'existe pas
- [ ] Aligner la page sur le contrat
- [ ] Afficher scores, seuils, résultats statistiques et limites de l'attribution

### 3.9 Espace auditeur
- [ ] Consultation réelle, plusieurs pages
- [ ] Cheima : le serveur n'expose ni acteur, ni cible, ni empreintes. Les « preuves » demandent une route supplémentaire
- [ ] Vérification indépendante du registre signé (Yosr, Cheima)

### 3.10 RFC 9457 et codes d'erreur
- [x] `title` et `detail` du serveur jamais affichés, `traceId` affiché
- [ ] 401 : session effacée, retour à la connexion
- [ ] 403 : message clair, proposition de ré-autorisation si le scope manque
- [ ] 404 : message uniforme
- [ ] 503 et 429 : `Retry-After`. `OAuthCors` ne l'expose pas : illisible entre deux origines (à corriger avec Cheima)
- [ ] Les erreurs OAuth (`{"error": …}`) restent traitées à part
- [x] Lot 4 : `ErrorBoundary`, bouton « Réessayer » (datasets, administration), erreur du rapport d'investigation traitée

## 4. Sécurité

| ☐ | Vérification | Constat à la lecture | Preuve attendue |
|---|---|---|---|
| ☐ | PASETO en mémoire seulement | Variable dans `api/client.ts` | DevTools > Application après connexion |
| ☐ | Aucun jeton dans localStorage, sessionStorage, IndexedDB | sessionStorage : `tt.profile` et `tt.oauth.pending` (verifier, state) | Capture + ajouter sessionStorage à `check-pwa.mjs` |
| ☐ | Service Worker sans données privées | `runtimeCaching: []`, `/api` exclu du repli | Cache Storage après navigation et déconnexion, mode hors ligne |
| ☐ | Permissions non codées en dur | **Non conforme** (voir 3.3) | Tests par permission |
| ☐ | 401, 403, 404, 503 | Gérés dans `client.ts` | Tests + essais réels |
| ☐ | Paramètres OAuth retirés de l'URL | `replaceState` dans `AuthCallback` | Essai réel |
| ☐ | Rien de sensible dans la console | Aucun `console.` dans `src/` | Console pendant un parcours complet |
| ☐ | CORS | Les filtres du cours posent `*` avec credentials ; `OAuthCors` couvre les routes listées | Points 7 et 8 de `CHECKLIST-DURCISSEMENT.md`, sans en-tête en double |
| ☐ | CSP | `connect-src` dépend de `csp.api.origin` | En-têtes réels, aucune violation en console |
| ☐ | HSTS | Posé sur le port 443 seulement | `curl -sI` en production |
| ☐ | Le serveur reste l'autorité | À prouver | Appels directs avec mauvais rôle ou scope : 403 |

- [x] Lot 4 : `security.test.ts` (stockages, console, HTML injecté, styles en ligne) et contrôles ajoutés à `check-pwa.mjs`
- [ ] Lot 4 : `npm test`, `npm run build`, `npm run check:pwa`

## 5. Domaines
- [ ] `VITE_API_BASE` correct en dev et en prod
- [ ] `TT_OAUTH_CALLBACKS` : URI exactes ; aucune URI `dev.` en production
- [ ] Rechargement direct de `/datasets/<id>`

## 6. Accessibilité et responsive (priorité moyenne)
- [ ] Parcours complet au clavier, focus visible
- [ ] Déplacer le focus et changer le titre du document à chaque navigation
- [ ] Étendre les tests `axe` à tous les écrans
- [ ] Contrastes en thème clair et sombre
- [x] Tableaux de `Datasets`, `Distributions` et `Admin` dans `.scroll`
- [ ] Essais à 360 px, 768 px et 1280 px

## 7. Intégration continue
- [ ] Ajouter un job frontend à `.github/workflows/ci.yml` (`npm ci`, `npm test`, `npm run build`, `npm run check:pwa`) : aucun n'a été trouvé

## 8. Questions à transmettre

| À | Demande |
|---|---|
| Chaima / Cheima | `permissions` et nom affiché dans `/api/auth/me` |
| Chaima | Liste des comptes, réactivation, enrôlement et remplacement TOTP, format des liens envoyés |
| Yosr / Chaima | Lecture des jeux protégés et des comptes destinataires par le GESTIONNAIRE |
| Yosr | Contrat des investigations et du rapport |
| Cheima | Exposer `Retry-After` en CORS ; preuves d'audit |

## 9. Après les fonctions obligatoires
- [ ] Tableau de bord d'investigation (Yosr + Hayet)
- [ ] Rapport d'investigation exportable (Yosr + Hayet)
- [ ] Déploiement reproductible et reprise après incident (Cheima + Hayet) : éprouver `deploy-frontend.ps1` et son retour arrière
- [ ] Historique du cycle de vie des données (équipe)

## 10. Ordre conseillé
1. Tester le lot 1 en local.
2. Envoyer les questions de la section 8.
3. Qualifier le callback React avec WildFly (3.1), puis Datasets, copies et audit.
4. Distribution et comptes.
5. RBAC dynamique, dès que les permissions sont exposées.
6. Enquêteur, dès que la route existe.
7. Accessibilité, responsive, CI.

## Journal de suivi

| Date | Tâche | Résultat | Preuve |
|---|---|---|---|
| 05/12/2026 | Lot 1 écrit | `npm test` à exécuter | |
| 05/12/2026 | Lot 2 écrit (codes de secours) | `npm test` à exécuter | |
| 05/12/2026 | Lot 3 écrit (distributions) | `npm test` à exécuter | |
| 05/12/2026 | Lot 4 écrit (datasets, erreurs, PWA) | `npm test` à exécuter | |
