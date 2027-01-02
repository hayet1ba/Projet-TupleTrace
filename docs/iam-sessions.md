# IAM et sessions OAuth de TupleTrace

## Passage de la session à l'autorisation

Après `AccessTokens.verify`, le serveur recharge les groupes selon la [matrice RBAC](rbac.md).
`AccessTokens.isCurrent` exécute V22 et vérifie dans la même instruction que le `kid` authentifié
désigne toujours une clé plateforme utilisable. Une identité sans identifiant de clé est refusée.
Ce contrôle s'applique à une identité déjà authentifiée. Seule la vérification
du bearer établit cette identité. `IamResource` répète le contrôle dans la transaction
d'administration ou de rotation des codes de récupération et journalise le refus.
Pour les données et distributions, la [décision transactionnelle](multi-tenancy.md)
intervient après l'attente du verrou RBAC. Un refus tardif peut produire 403, puis
une nouvelle présentation du jeton révoqué produit 401. La déconnexion révoque le jeton
individuel. Une révocation administrative avance `sessions_revoked_at` pour la cible.

## Décision de sécurité

Un PASETO OAuth n'ouvre une session utilisable que si son identifiant signé `jti`
correspond à une ligne `tt.oauth_code.token_id` et à son interaction `ISSUED`.
Le même contrôle intervient à l'émission et à chaque vérification. Auparavant,
une signature valide et l'absence de révocation suffisaient à `AccessTokens.verify`
même si l'association avait disparu. L'admission HTTP contrôlait séparément le compte.

Le format reste `v4.public`. Le lien persistant repose sur l'unicité de `token_id`
et de `interaction_id` en V9. Aucun claim `sid`, refresh token, ID token OIDC
ou champ de permission supplémentaire n'est introduit. Après expiration ou perte
de la réponse d'échange, reprendre le parcours d'autorisation.

## Parcours et responsabilités

Les classes de sécurité se trouvent dans `tupletrace-security/src/main/java/tn/supcom/tupletrace/security`,
dont le sous-paquet `oauth`. Les points d'entrée sont dans
`tupletrace-api/src/main/java/tn/supcom/tupletrace/api`, sous le préfixe HTTP `/api`.
Le WAR unique utilise `java:/jdbc/TupleTraceDS` et le rôle SQL `tt_app`.

| Étape et routes | Implémentation | Décision |
|---|---|---|
| GET `/oauth/authorize` | `OAuthServlet.authorize`, `OAuthRequests.authorize`, `PublicClientRegistry`, `Pkce` | Client public enregistré, callback HTTPS littéral, `state` obligatoire, S256 uniquement. Pas de redirection vers une URI inconnue. |
| GET et POST `/oauth/interaction` | `OAuthServlet.interaction`, `handle`, `csrf`, `OAuthStore.begin/view` | Interaction de 5 min. Cookie `__Host-tt-oauth` Secure, HttpOnly, SameSite=Lax. Empreinte du lien navigateur en base et HMAC lié à la phase. |
| Identification | `VerifiedAccount.verify`, `PasswordAccounts.verify`, `PasswordHasher`, `AccountDirectory.loginMembership` | V5 réserve une tentative sérialisée par origine et identifiant. Argon2id v19, 64 Mio, 3 passes, parallélisme 1. Calcul factice pour un compte absent lors d'une tentative admise. Compte et organisation actifs. |
| Second facteur | `TotpFactor.enroll/verify`, `tt.start_totp`, `tt.accept_totp` | Graine de 20 octets importée par l'opérateur, AES-256-GCM avec UUID du compte et du facteur comme données associées. TOTP à 6 chiffres, pas de 30 s, fenêtre ±1. Seul un compteur strictement supérieur confirme le facteur et produit `MFA_SUCCEEDED` dans la même transaction. |
| Consentement | `OAuthStore.authenticate/approve/deny`, `tt.oauth_issue`, `AuthorizationService.canGrant` | Le navigateur ne fournit aucun identifiant d'acteur. Un code aléatoire de 256 bits est remis au callback, seule son empreinte SHA-256 est conservée. La PWA compare le `state` et consomme le contexte dans `frontend/src/auth/pkce.ts`. |
| POST `/oauth/token` | `OAuthStore.consume`, `tt.oauth_exchange`, `OAuthTransactions.exchange` | Vérifications du client, du callback, de PKCE et de l'échéance de 60 s sous verrou de ligne. Relecture de la preuve par `iam_code_evidence`. Rejeu correctement lié → `oauth_revoke_replay` et `OAUTH_CODE_REUSED` avant `invalid_grant`. |
| Émission | `AccessTokens.issueOAuth`, `TokenProfile`, `V4Public`, `AccessKeyStore` | Signature Ed25519, vérification de la signature, `oauth_attach` puis contrôle de session et `OAUTH_TOKEN_ISSUED` sur la connexion enrôlée. `OAuthTransactions.run` retourne après commit. Une erreur secondaire de statut ou rollback est attachée à l'exception initiale. |
| Admission Bearer | `AccountAuthentication.validateRequest`, `AccessTokens.verify`, `AccountDirectory.active` | HTTPS et en-tête unique. Vérification du jeton puis chargement des rôles, permissions et facteur actuels. Le principal transmis à Jakarta Security lie compte et organisation. |
| Autorisation | `AuthorizationService.allows`, `OrganizationScopeFilter`, `DistributionAccess`, `web.xml`, `ops/wildfly/authentication.cli` | Le scope limite l'accès. La permission PostgreSQL, les rôles statutaires, la fraîcheur TOTP et les contrôles métier restent applicables selon la route. |
| Profil et session | `SessionResource.me/logout/revokeFactor` | GET `/auth/me` expose les permissions effectives et rôles. POST `/auth/logout` agit sur le jti courant. POST `/auth/factor/revoke` vérifie le facteur et une preuve TOTP de cinq minutes au plus. |
| Gestion | `IamResource.admin/access/recovery`, `IamCredentials`, `ResetRequestResource`, `ResetDelivery` | POST `/iam/admin/{invite,grant,remove,suspend,revoke}`, `/iam/access/{activate,request-reset,reset}` et `/iam/recovery`. JSON limité à 8 192 octets, noms uniques et champs attendus. Les identifiants de cible utilisent la forme UUID complète. |
| Clés publiques | GET `/.well-known/jwks.json`, `JwksResource`, `PublicKeyCatalog.publishedIds` | Jakarta Data sélectionne les versions publiables. Seuls `kid`, `kty`, `crv` et `x` sont retournés. |

Le login JSON `LoginResource.login` reste réservé à `isolated-development`
sur boucle locale aux deux extrémités. Ces jetons sans claim `scope` n'ont pas
d'échange OAuth. V22 contrôle leur compte et leur organisation, le facteur pour
un jeton de compte, la révocation du jti et le seuil global par rapport à
`exp − 15 minutes`, durée fixe de l'émetteur. La sonde de redémarrage hors WAR
utilise un sujet actif de `tupletrace_test` sans claim `org`. L'API refuse
toujours un tel jeton. Un scope OAuth vide est distinct d'un scope absent.

## Vérification et révocation

1. `TokenProfile.keyId` borne le format et décode le footer canonique.
   Le `kid` sélectionne une clé de plateforme active ou encore en vérification.
   `V4Public` utilise la PAE de paseto4j et Ed25519 du JDK. `TokenProfile.verify`
   exige `iss`, `aud`, `sub`, `iat`, `nbf`, `exp` et `jti`, valide les UUID,
   rejette les doublons et vérifie la cohérence des preuves `amr`, `factor_id`,
   `auth_time`. La durée maximale est de 15 min, avec expiration exclusive.
2. `AccessTokens.requireCurrent` remplace l'ancienne lecture des révocations
   par une décision SQL unique. `tt.iam_token_current` vérifie également
   l'échéance selon PostgreSQL. Pour OAuth, la ligne doit être consommée et
   correspondre au sujet, à l'organisation, au scope, à l'expiration, au facteur,
   à l'heure de preuve et au recours éventuel à la récupération. `tt.oauth_member`
   revalide le facteur courant. La date de création de l'interaction doit être
   postérieure à la dernière révocation globale. L'expiration du code ou du
   formulaire ne met pas fin à un jeton déjà délivré.
3. Une déconnexion invalide ce seul jti. En cas d'incident sur un compte ordinaire,
   un administrateur habilité de la même organisation utilise le scope `iam:admin`,
   un TOTP récent et `POST /api/iam/admin/revoke` avec le champ `user`.
   Contrôler `IAM_SESSIONS_REVOKED` par la corrélation et exiger une nouvelle
   connexion. `suspend` bloque aussi les connexions. Attribution ou retrait
   de rôle via `iam_admin` et réinitialisation du mot de passe avancent le seuil.
   Un changement de politique RBAC est relu à la requête suivante sans
   invalider toutes les sessions. Les comptes privilégiés suivent la procédure
   séparée du [guide des comptes](../ops/accounts/README.md).
4. `POST /api/iam/recovery` exige un nouveau TOTP. Les huit codes sont
   affichés à cette occasion uniquement. V13 garde leurs empreintes pendant
   90 jours au plus. L'usage unique avec mot de passe pour `profile` reste
   réservé aux comptes ordinaires et n'autorise que profil et déconnexion.

Le contrôle de session n'ajoute aucun aller-retour au chemin de vérification.
Il coûte des jointures supplémentaires et utilise l'index unique V9. La lecture
des permissions reste distincte. Sous READ COMMITTED une révocation validée
est visible au prochain contrôle. Une requête déjà admise peut se terminer.
`InvestigationResource.stillValid` effectue un second contrôle sur la connexion
de la transaction finale. Il n'existe pas de verrou global entre lecture et
remise d'une réponse. Mesurer le coût sur un volume représentatif avant toute
mise en cache.

## Exploitation

- Appliquer [V22](../db/migration/V22__iam_token_current.sql) avec Flyway
  avant le WAR. La fonction `SECURITY DEFINER` appartient au migrateur,
  avec `search_path=pg_catalog,pg_temp`, exécution retirée à PUBLIC et
  accordée à `tt_app`. Aucun SELECT supplémentaire, index ou changement
  des données. Une association absente impose une nouvelle autorisation.
  Ne jamais reconstruire un lien à partir d'un jeton présenté par un client.
- Conserver la base, les magasins PKCS#12 et leurs secrets selon le
  [guide des clés](../ops/keys/README.md). Vérifier les ACL du volume et
  synchroniser les horloges. `manage.py rotate --expected` conserve l'ancienne
  version en vérification pendant 15 min. En cas de compromission, révoquer
  le kid concerné et assurer une clé active saine. Une rotation incomplète
  demande une réconciliation avant suppression. Le statut SQL gouverne
  l'usage des clés. Les dates X.509 du conteneur ne pilotent pas la rotation.
  Le magasin AES TOTP est distinct. Ne pas le remplacer sans procédure
  de reprise des facteurs existants.
- Ne purger ni l'association ni les révocations d'un jeton vivant. V11
  fournit `tt.purge_interactions` avec marge de 24 h et lots de 100.
  Conserver les relations lors d'une restauration et réconcilier les
  révocations postérieures à la sauvegarde avant remise en service.
- `OAuthCors` limite les origines et prévols. Les erreurs OAuth ont leur
  format propre. `ProblemResponses` protège les réponses REST, `IamAudit`
  trace les refus et `AuditTrail` écrit par `tt.append_audit_event`.
  Corréler `PASSWORD_CHECK_DENIED`, `AUTHENTICATION_REFUSED`, `MFA_REFUSED`,
  `AUTHENTICATION_SUCCEEDED`, `IAM_ACCESS_REFUSED`, `IAM_AUTHORIZATION_DENIED`
  et `IAM_LOGOUT` par `X-Correlation-ID`. Plusieurs étapes d'une même requête
  peuvent avoir des événements distincts. Une expiration passive ne déclenche
  pas de tâche. Un jeton expiré présenté provoque un refus générique. Il n'y
  a pas d'événement IAM spécialisé pour chaque panne de magasin ni pour
  l'import opérateur d'une graine. Surveiller les 503 et vérifier les
  [points de contrôle du journal](../ops/audit/README.md). Exclure les corps
  d'authentification, cookies, URL de callback et en-têtes Bearer des traces.

## Matrice de reproduction

Utiliser exclusivement des identités et des clés fictives. Suivre le
[bootstrap PostgreSQL](../ops/postgres/README.md) sur une base jetable
`tupletrace_test` vide. Avec Java 25, Python et `psql` dans le PATH,
exécuter `.\mvnw.cmd -B -ntp -Ppostgres-it clean verify` puis
`python ci/check_war.py tupletrace-api/target/tupletrace.war`.

| Contrôle | Preuve exécutable |
|---|---|
| Argon2id, compte inconnu ou suspendu, limites | `PasswordHasherTest`, `PasswordScenario` |
| PKCE, callback, state, CSRF, cookies et doublons | `OAuthRequestsTest`, `OAuthBoundaryTest`, `frontend/src/auth/pkce.test.ts` |
| Code expiré sous verrou, concurrent, rejoué ou mal lié | `OAuthPersistenceChecks.exchangeAndRollback/contention` sur PostgreSQL 17 |
| Signature, vecteurs publics, claims absents, audience, dates, mauvaise clé | `TokenProfileTest` |
| Association absente, remplacée ou expirée, compte fermé, logout entre deux connexions, rotation concurrente et clé indisponible | `AccessKeyScenario` via `PostgresIT.accessKeyLifecycle` |
| Facteur en attente, preuves incohérentes, retrait, compte et organisation différents | `PostgresIT.oauthSessionRequiresItsOriginalAccountAndConfirmedFactor` |
| Refus du commit, échec de rollback ou de statut | `OAuthTransactionsTest` et `OAuthHttpsChecks.rollbackAtCommit` |
| MFA réel, consentement, rejeu, récupération, révocation administrative de deux sessions et code en attente | `OAuthHttpsChecks`, `AccountApiChecks` |
| Révocation pendant le calcul, refus sans rapport | `OAuthHttpsChecks --investigation-flow` |

Pour tester la mise à niveau, utiliser une seconde base jetable et exécuter
`.\mvnw.cmd -B -ntp -pl db "-Dflyway.target=21" flyway:migrate`.
Préparer une interaction `ISSUED` et un code consommé avec jti et expiration
future. Comparer les lignes avant et après `.\mvnw.cmd -B -ntp -pl db flyway:migrate flyway:validate flyway:migrate`.
Vérifier que la fonction accepte les valeurs liées et que le second passage
n'applique aucune migration.

Les tests HTTPS sont des programmes distincts de Failsafe. Reprendre le job
`build` de [ci.yml](../.github/workflows/ci.yml) sur une instance isolée de
WildFly 42, avec le certificat de test, puis son redémarrage pour la sonde
et le profil local. Les tests modifient les droits et les données de leurs
fixtures. Ne jamais les exécuter sur une base partagée. Les tests de la PWA
s'exécutent séparément dans `frontend` avec `npm ci --ignore-scripts` et
`npm test -- src/auth`.
