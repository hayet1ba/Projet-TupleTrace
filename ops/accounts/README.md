# Authentification des comptes TupleTrace

## Serveur OAuth et client React/PWA

Le WAR est déployé à la racine. Configurer `TT_OAUTH_CALLBACKS` au démarrage de WildFly avec les URI HTTPS complètes autorisées pour `tupletrace-pwa`, séparées par des espaces. Une configuration vide ferme les inscriptions. Le client est public. L'émetteur et l'audience PASETO sont les valeurs serveur existantes `TT_TOKEN_ISSUER` et `TT_TOKEN_AUDIENCE`.

1. React génère un verifier aléatoire, le challenge S256 et un state à usage unique. Conserver temporairement verifier et state par onglet et par interaction pendant la navigation.
2. Naviguer vers `GET /api/oauth/authorize` avec `response_type=code`, `client_id`, `redirect_uri`, `state`, `code_challenge`, `code_challenge_method=S256` et éventuellement `scope`.
3. Le navigateur suit le 303 vers `/api/oauth/interaction`. Le serveur héberge les formulaires de connexion, MFA et consentement. Le cookie `__Host-tt-oauth` est Secure, HttpOnly, SameSite=Lax et lié à la dernière interaction ouverte dans ce navigateur. Chaque phase a son jeton CSRF. L'interaction expire après cinq minutes.
4. Le callback reçoit `code` et `state`, ou `error` et le state valide. Vérifier le state avant l'échange, effacer les paramètres du callback et libérer les données temporaires. Une erreur sur le client ou le callback est affichée localement par le serveur.
5. Envoyer `POST /api/oauth/token` en `application/x-www-form-urlencoded` avec `grant_type=authorization_code`, `code`, `client_id`, `redirect_uri` identique et `code_verifier`. Le code expire après 60 secondes. Utiliser un POST simple sans authentification du client. La réponse JSON contient `access_token`, `token_type=Bearer`, `expires_in` en secondes et le scope accordé lorsqu'il existe. Un rejeu correctement lié révoque le jeton associé. Après une réponse perdue, recommencer une autorisation.
6. Garder l'access token en mémoire et envoyer `Authorization: Bearer …` aux ressources autorisées. Exclure OAuth et IAM du cache du Service Worker. Ne pas collecter les corps, cookies, en-têtes d'autorisation ou URL de callback dans la télémétrie.

Le scope `profile` ouvre `GET /api/auth/me`. Le scope distinct `mfa:revoke` ouvre `POST /api/auth/factor/revoke` sous réserve de la preuve MFA récente exigée par l'IAM. Combiner les scopes avec une espace. Sans scope, seul `POST /api/auth/logout` est disponible. Le contrôle des scopes précède les contrôles RBAC/ABAC. Ces scopes n'ouvrent aucune API métier. Les réponses OAuth portent `Cache-Control: no-store` et `Pragma: no-cache`. CORS autorise les origines HTTPS enregistrées pour l'échange et les appels Bearer documentés.

### Confiance, rétention et préparation de la production

Le paramètre `state` contient de 1 à 512 caractères ASCII imprimables (espace à tilde inclus). Une valeur absente, dupliquée ou invalide ne doit pas être renvoyée au callback. Le registre Java vérifie l’URI HTTPS exacte avant l’écriture. La contrainte SQL sur l’URI constitue un contrôle de forme supplémentaire.

Les fonctions OAuth appartiennent à `tt_migrator`. Le rôle `tt_app` reçoit uniquement les droits d’exécution nécessaires. La fonction interne `oauth_member` reste inaccessible à ce rôle. Le serveur est responsable du registre des callbacks et de la provenance des preuves IAM. Les contraintes SQL contrôlent la forme et les transitions. `oauth_attach` accepte les identifiants techniques fournis par le serveur pour un code consommé encore sans jeton associé. Elle ne vérifie ni la signature PASETO ni l’identité de la transaction ayant consommé le code. L’appelant de confiance doit effectuer consommation, signature, association et audit sur la même connexion enrôlée. Isoler les identifiants de `tt_app` des clients et des composants non autorisés.

Avant ouverture au trafic public, limiter la cadence de création des interactions sur `/authorize` et fixer un budget de stockage. Mettre en place et superviser une purge par lots bornés, en ignorant les lignes verrouillées. Une interaction expirée sans code peut être supprimée. Pour une interaction émise, tenir compte de l’expiration propre du code et de la suppression en cascade. Garder un code consommé et son association au moins jusqu’à l’expiration du jeton, prolongée de la fenêtre de détection du rejeu retenue pour le déploiement. V9 ne lance aucune purge automatique.

## Compatibilité temporaire du login JSON

Le profil de production par défaut ferme le login direct et refuse les anciens Bearer sans scope OAuth. Pour les fixtures et le développement local isolé, démarrer le serveur avec `TT_PROFILE=isolated-development` et le lier à la boucle locale, sans proxy public. L'adresse du pair et celle du listener doivent toutes deux être locales. Après migration du client de Hayet, retirer cette exception, son entrée dans `web.xml` et la branche d'acceptation des jetons historiques. Migrer d'abord les vérifications historiques `AccountApiChecks` vers des échanges OAuth équivalents.

Un reverse proxy ou un tunnel local peut présenter une adresse de boucle locale pour une requête distante. Les deux vérifications d’adresse ne distinguent alors plus le navigateur local du pair relayé. Réserver ce profil à une machine isolée sans relais entrant et conserver le profil production derrière tout proxy partagé ou exposé.

## Connexion et accès HTTPS en développement isolé

`POST /api/auth/login` accepte un objet JSON de 8 192 octets au plus, avec deux chaînes obligatoires, `email` et `password`, et une chaîne facultative `otp`. Les doublons et les champs supplémentaires sont refusés. Fournir les identifiants dans le corps HTTPS. L'origine utilisée par le limiteur est celle du pair réseau observé par Undertow. Éviter toute journalisation des corps de connexion et de l'en-tête Authorization dans un proxy ou une sonde.

| Résultat | HTTP |
| --- | --- |
| Facteurs requis acceptés, compte et organisation actifs | 200, objet JSON contenant `access_token` et `token_type=Bearer` |
| Mot de passe correct, second facteur requis | 202, `{"next":"totp"}`, sans jeton |
| Mauvais identifiants, compte indisponible ou délai du compte | 401, même réponse |
| Limite par origine ou capacité de hachage atteinte | 429 |
| JSON incorrect, corps trop grand ou média incompatible | 400, 413 ou 415 |
| Base ou matériel de signature indisponible | 503 |

Les réponses de connexion portent `Cache-Control: no-store`. Transmettre le jeton dans `Authorization: Bearer …` sur HTTPS. Pour un client navigateur, le garder uniquement en mémoire. Le jeton signé lie le sujet à l'UUID de son organisation pour 15 minutes au plus. Les rôles sont relus dans PostgreSQL. Un transfert d'organisation exige une nouvelle connexion.

Appliquer les migrations jusqu'à V8, déployer le pilote JDBC et configurer la datasource, puis exécuter `ops/wildfly/authentication.cli` **avant** de déployer le WAR. Sur une installation existante, recharger WildFly si la CLI signale `reload-required`. Ce script configure les mappings Undertow et EJB du domaine dédié TupleTrace. Le mécanisme Jakarta Security vérifie le PASETO, la clé, le `jti` et l'appartenance active. Une seule requête PostgreSQL lit les rôles, le compte, son organisation et le facteur. Le mécanisme fournit ces groupes au conteneur via Jakarta Security. Undertow et les EJB appliquent leurs contraintes avec cette identité. `GET /api/organizations/{uuid}` exige le rôle AUDITEUR et limite la lecture à l'organisation du compte. Un rôle insuffisant donne 403 et une autre organisation donne 404.

`POST /api/auth/logout` révoque le `jti` vérifié jusqu'à son expiration et renvoie 204. Sa réutilisation reçoit 401. L'opérateur peut purger les entrées expirées. Les requêtes Bearer sont traitées par Jakarta Security. Les anciens comptes BASIC du realm WildFly ne donnent plus accès à l'API.

## Autorisations et journal IAM

Pour un compte authentifié, une organisation étrangère ou inconnue donne le même statut 404 et les mêmes champs Problem Details génériques (avec une corrélation propre à chaque requête), y compris si le rôle AUDITEUR manque. Pour sa propre organisation, l'EJB vérifie AUDITEUR et renvoie 403 si ce rôle manque. La déconnexion et le retrait du facteur utilisent exclusivement le compte, le jeton et le facteur de l'identité vérifiée.

Les refus d'autorisation REST des comptes authentifiés, les refus de périmètre, la déconnexion et la révocation du facteur alimentent le journal chaîné. L'en-tête `X-Correlation-ID` permet de retrouver l'événement. Pour les deux mutations, le changement et l'écriture d'audit sont validés dans la même transaction. V8 vérifie l'organisation de l'acteur à l'ajout de l'événement. Un transfert ultérieur du compte conserve cet historique.

## Second facteur et réauthentification

SR-AUT-02 impose un TOTP aux rôles PROPRIETAIRE, ADMINISTRATEUR et AUDITEUR. Un compte ayant déjà un facteur en attente ou confirmé doit également présenter son code. À réception de 202, soumettre un nouveau POST de connexion avec le courriel, le mot de passe et le code à six chiffres. Le serveur revérifie les identifiants, le compte et l'organisation. Une promotion prend effet sur les jetons déjà émis. La signature PASETO couvre `amr=["pwd","otp"]`, `factor_id` et `auth_time`. Seule la confirmation atomique dans PostgreSQL fournit cette date.

L'authentificateur utilise HMAC-SHA-1, six chiffres et des périodes UTC de 30 secondes. Synchroniser les horloges de PostgreSQL, de WildFly et des authentificateurs. Le serveur admet les périodes précédente, courante et suivante. Un compteur accepté est consommé pour ce facteur sur toutes les instances. Cinq essais numériques infructueux par facteur dans une fenêtre de cinq minutes épuisent son quota. Un code accepté remet le compteur d'échecs à zéro. [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238)

### Enrôlement d'un authentificateur prépersonnalisé

Sur la station de provisionnement de confiance, vérifier l'identité du titulaire et le rattachement de son authentificateur au compte. Personnaliser le dispositif hors bande avec une graine aléatoire unique de 160 bits issue d'un générateur cryptographique. Utiliser un canal de provisionnement sécurisé. Le navigateur, la messagerie et les réponses REST ne transportent jamais cette graine.

Créer **une fois** la clé de chiffrement dédiée, dans le répertoire protégé et persistant `TT_KEY_DIR`, en utilisant le mot de passe injecté par le gestionnaire de secrets. Réserver l'accès en lecture aux identités WildFly et de provisionnement. En environnement multi-instance, distribuer la même clé par le canal d'exploitation sécurisé. Sauvegarder le magasin chiffré séparément de PostgreSQL. Conserver cette clé entre les redémarrages. Son remplacement exigera de rechiffrer les graines existantes ou de réenrôler les titulaires.

```sh
(umask 077; keytool -genseckey -alias tt-totp -keyalg AES -keysize 256 -storetype PKCS12 \
  -keystore "$TT_KEY_DIR/totp.p12" -storepass:env TT_KEYSTORE_PASSWORD)
```

Après le build du profil `postgres-it`, depuis la racine du projet, exécuter la commande ci-dessous sur cette station. Fournir `TT_JDBC_URL`, `TT_MIGRATION_PASSWORD`, `TT_KEY_DIR` et `TT_KEYSTORE_PASSWORD` depuis le stockage sécurisé. Utiliser une connexion PostgreSQL locale protégée ou TLS avec validation du serveur. Sous Windows, remplacer le séparateur de classpath `:` par `;`.

```sh
java --class-path "tupletrace-api/target/tupletrace/WEB-INF/lib/*:db/target/wildfly-driver/postgresql.jar" ops/accounts/EnrollTotp.java "$ACCOUNT_UUID"
```

Saisir la graine en Base32 majuscule dans la console sans écho. L'import refuse de remplacer un facteur existant. V7 conserve le chiffré AES-256-GCM avec un nonce aléatoire de 96 bits et lie son intégrité aux UUID du compte et du facteur. La première connexion avec un TOTP valable confirme l'enrôlement. Le compte SQL applicatif ne peut ni inscrire un facteur ni modifier son compteur par écriture directe.

`POST /api/auth/factor/revoke` agit exclusivement sur le facteur du porteur. PostgreSQL vérifie que ce facteur est toujours actif et que la preuve forte a au plus cinq minutes au moment de la suppression. Un jeton encore valide mais trop ancien reçoit 403. Pour renouveler cette preuve, refaire la connexion avec le mot de passe et un nouveau TOTP. La suppression rend inutilisables les jetons liés à cet enrôlement. Un compte privilégié doit être réenrôlé pour retrouver l'accès. Les futurs endpoints critiques devront imposer la même vérification au moment de leur opération. Les codes de récupération et la procédure de remplacement d'un authentificateur perdu restent à définir.

## Autorisations OAuth de distribution

Les scopes de distribution s'obtiennent séparément. Après authentification, OAuth refuse le scope si la permission correspondante manque dans l'organisation du compte, puis recontrôle cette condition au moment de l'échange du code. L'API revalide le Bearer, les permissions des rôles actifs et l'organisation à chaque appel.

| Méthode et chemin | Scope | Rôle actif |
| --- | --- | --- |
| GET ou POST /api/recipients | recipients:manage | GESTIONNAIRE |
| GET /api/recipients/{id} | recipients:manage | GESTIONNAIRE |
| POST /api/recipients/{id}/revoke | recipients:manage | GESTIONNAIRE |
| POST /api/distributions/{id}/cancel | distributions:prepare ou distributions:validate | GESTIONNAIRE avec prepare, PROPRIETAIRE avec validate |
| POST /api/distributions | distributions:prepare | GESTIONNAIRE |
| GET /api/distributions ou /api/distributions/{id} | distributions:prepare ou distributions:validate | GESTIONNAIRE avec prepare, PROPRIETAIRE avec validate |
| POST /api/distributions/{id}/validate | distributions:validate | PROPRIETAIRE avec TOTP récent |
| POST /api/distributions/{id}/revoke | distributions:validate | PROPRIETAIRE avec TOTP récent |
| GET /api/copies | copies:download | DESTINATAIRE |
| POST /api/copies/{id}/links | copies:download | DESTINATAIRE |
| GET /api/copies/{id}/download | copies:download | DESTINATAIRE avec un lien valide |

Les paramètres {id} sont des UUID. Le service métier peut appeler `public boolean hasRecentTotp(Instant now)` sur `AccessTokens.Identity`, obtenue en vérifiant le Bearer. Cette méthode utilise l'horodatage TOTP signé et accepte les âges de zéro à cinq minutes incluses. Une preuve absente, expirée, future ou de récupération est refusée. L'authentification conserve ses vérifications de concordance avec le facteur actif et l'appartenance à l'organisation.

Le téléchargement exige à la fois un Bearer et le jeton de lien transmis dans X-Download-Token. CORS accepte cet en-tête sur le précontrôle du GET de téléchargement depuis une origine OAuth enregistrée. L'en-tête n'est pas exposé en réponse. Garder sa valeur hors des URL, journaux et traces du proxy. Le format standard des journaux d'accès configuré pour WildFly n'enregistre pas cet en-tête.

V17 étend le catalogue des scopes persistés. Les services de distribution et de téléchargement doivent vérifier la propriété des copies, l'organisation, le 404 uniforme sur une ressource refusée et l'interdiction de valider sa propre préparation. V16 contrôle la consommation du lien, les quotas, la révocation et la chaîne du registre. L’annulation concerne une distribution PENDING de la même organisation. Les ressources métier sont livrées par les PR #31 à #34. Une délégation de permission conserve les exigences de rôle statutaire du contrat de distribution.

## Évolution vers OAuth

La connexion ci-dessus est propre à TupleTrace. Pour Authorization Code + PKCE, le futur client React sera un client public enregistré avec ses URI de redirection exactes. Il générera un vérificateur aléatoire, conservera en mémoire le vérificateur et l'état de la demande, puis enverra un challenge S256 à un serveur d'autorisation. Celui-ci authentifiera l'utilisateur et émettra un code court à usage unique, lié au client, à la redirection et au challenge. Son endpoint de jetons vérifiera ces liens et le vérificateur PKCE avant d'appeler le service d'émission. L'API conservera son rôle de serveur de ressources avec validation de l'émetteur, de l'audience et des autorisations courantes. [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)

## Provisionnement et vérification

V5 conserve les identités et les affectations de rôles existantes. Un compte créé avant V5 peut rester sans vérificateur. Pour l'équiper, le code de provisionnement de confiance appelle `PasswordAccounts.enroll(connection, userId, password)` sur une connexion autorisée en écriture. Un second appel pour le même utilisateur échoue. L'appelant contrôle la transaction de provisionnement et efface son tableau `char[]` après usage.

`tt.password_credential` contient l'UUID du compte, le profil cryptographique, un sel aléatoire de 16 octets et le résultat binaire de 32 octets. Le profil fixe Argon2id v19, 65 536 Kio de mémoire, trois passes et une voie, conformément au cahier conceptuel (§6.1). Bouncy Castle 1.87 est une dépendance du WAR. La saisie est encodée en UTF-8, sans troncature ni transformation des espaces, des accents ou de la casse. Le minimum est de 12 points de code Unicode. La limite d'entrée de 1 024 unités UTF-16 borne le traitement de saisies démesurées. Le profil devra être recalibré sur le serveur cible avant production. [Bouncy Castle Java](https://www.bouncycastle.org/download/bouncy-castle-java/) · [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

`PasswordAccounts.verify(email, password, peer, correlation)` est un service interne. Lui fournir la datasource applicative en dehors d'une transaction JTA ambiante, l'adresse réseau du pair observée par le serveur et un UUID de corrélation. La connexion JDBC réservée à l'appel gère sa transaction. Le résultat `VERIFIED` identifie exclusivement un premier facteur réussi. La vérification exige un utilisateur actif, une organisation active et un vérificateur. La base normalise le courriel comme en V1. Un compte inconnu, suspendu, fermé, invité ou sans mot de passe et une saisie incorrecte donnent tous `DENIED`, sans UUID. Les tentatives admises passent par un calcul Argon2id de même coût, y compris avec un vérificateur factice en l'absence de compte utilisable. La comparaison des 32 octets utilise `MessageDigest.isEqual`.

## Mesure des temps de connexion

Le mode `--timing` mesure le POST HTTPS de connexion sur la boucle locale. Utiliser la configuration d'intégration du job `build` avec un WildFly déployé, une base PostgreSQL jetable `tupletrace_test` migrée par le profil `postgres-it`, son magasin de confiance et les variables `TT_JDBC_URL` et `TT_MIGRATION_PASSWORD`. Le scénario d'autorisation ordinaire exerce lui-même le quota par origine ; lancer chaque répétition statistique dans un environnement de test indépendant.

```powershell
$deps = (Get-Content db/target/account-api-classpath -Raw).Trim()
$trust = Join-Path $env:JBOSS_HOME 'standalone/configuration/application.keystore'
java -cp "db/target/test-classes;$deps" tn.supcom.tupletrace.db.AccountApiChecks $trust --timing
```

Chaque paire utilise deux identifiants synthétiques de même longueur, chacun soumis une seule fois avec le même mot de passe erroné. Un seul des deux comptes existe et possède un vérificateur Argon2id. Après deux paires d'échauffement, huit paires sont mesurées ; chaque groupe passe quatre fois en premier, dans un ordre mélangé avec la graine 6238. La durée va de l'envoi à la réception du corps complet. Le provisionnement, la préparation du JSON et la lecture des traces SQL sont hors chronométrage.

La sortie indique pour chaque tentative sa durée en millisecondes et sa classification. Une paire est écartée si elle contient un 429 ou un 401 sans trace PostgreSQL de vérification admise. V5 enregistre alors des traces différentes : seule la décision `CHECK` conserve l'empreinte du courriel dans `login_failure`. Les limites applicatives restent actives. En dessous de quatre paires exploitables, le banc signale un échantillon insuffisant.

Le résumé donne les médianes, les 90ᵉ percentiles au rang supérieur, la médiane des différences appariées (actif moins inconnu) et la valeur p du test exact des signes bilatéral, hors égalités. Aucun seuil de latence ou de valeur p ne conditionne la réussite. Avec huit paires, le 90ᵉ percentile est le maximum observé. Une valeur p élevée ne démontre pas l'équivalence des temps.

## Limitation et audit

PostgreSQL sérialise les contrôles concurrents d'une même adresse ou d'un même identifiant sur toutes les instances. V5 réserve provisoirement l'échec avant le calcul coûteux. Un succès annule cette réservation. Un refus la confirme avec un événement `PASSWORD_CHECK_DENIED` dans le journal existant. Celui-ci contient l'UUID de corrélation et omet courriel, adresse, mot de passe et vérificateur. Le rôle `tt_app` peut appeler la fonction de réservation et lire le candidat correspondant à une tentative admise. Les deux nouvelles tables sont réservées au propriétaire SQL.

| Périmètre | Politique initiale |
| --- | --- |
| Identifiant, connu ou inconnu | Après 5 échecs sur 15 minutes glissantes, délai de 1 seconde. Chaque nouvel échec admis double le délai, jusqu'à 5 minutes. Une tentative pendant le délai reçoit le refus générique et compte pour l'origine. |
| Adresse IP | Après 20 échecs sur 15 minutes glissantes, les nouvelles tentatives renvoient `RATE_LIMITED`, quel que soit le compte. Cela borne aussi les essais répartis sur plusieurs identifiants. |
| Mémoire par instance | Jusqu'à 4 vérifications simultanées, soit au plus 256 Mio de mémoire Argon2 hors surcoût JVM pour ces appels. La saturation renvoie `RATE_LIMITED` avant ouverture de connexion. |

Les seuils par compte et par adresse reprennent SR-AUT-03 et le §6.1. Leur réglage est versionné dans la migration. Le délai plafonné évite une suspension permanente imposée par un tiers. La table temporaire au sens fonctionnel `tt.login_failure` est persistante. Elle contient l'adresse réseau et une empreinte SHA-256 du courriel normalisé pour le comptage, qui reste une donnée pseudonyme. Les décisions ignorent immédiatement les entrées de plus de 15 minutes. Les refus suivants purgent les anciennes entrées par lots de 64. En l'absence de nouveaux refus, la purge physique peut être ultérieure. Les serveurs derrière un proxy devront établir l'adresse d'origine à partir d'un relais explicitement approuvé.

## Demande de SHA3-224 côté client

La demande de préhachage vient de la consigne du professeur rapportée pour ce lot. Les documents versionnés consultés prescrivent Argon2id. Le service de cette étape traite le mot de passe directement.

Un SHA3-224 déterministe transmis tel quel devient un secret de connexion réutilisable. Celui qui obtient cette valeur pourrait la présenter au serveur, et comparer hors ligne des hypothèses à ce condensat rapide. TLS reste nécessaire. Un script compromis dans le navigateur peut lire la saisie avant le calcul. Un condensat seul empêche aussi le serveur de vérifier la longueur du mot de passe d'origine.

Si le préhachage est confirmé, il faudra spécifier l'encodage, la normalisation et la représentation exacte des 28 octets, versionner le profil d'entrée, conserver le sel et Argon2id côté serveur et définir le renouvellement des vérificateurs existants. Accepter indifféremment mot de passe et condensat pour un même compte introduirait deux secrets de connexion possibles. Cette décision précède l'intégration avec le frontend.

## Bloc C — Cycle de vie IAM

V13 exige une V12 déjà appliquée et validée par Flyway. Appliquer les deux dans l’ordre normal. Les événements DATASET_PROTECTED et DATASET_PROTECTION_REFUSED dépendent également de V13.

Le scope autonome iam:admin protège POST /api/iam/admin/{invite,grant,remove,suspend,revoke}. Un ADMINISTRATEUR actif présente une preuve TOTP de cinq minutes au plus. Il peut gérer uniquement GESTIONNAIRE, DESTINATAIRE et ENQUETEUR de sa propre organisation. Les nominations ou modifications de PROPRIETAIRE, AUDITEUR et ADMINISTRATEUR restent réservées au processus séparé. Les opérations sur soi-même et hors organisation sont refusées.

POST /api/iam/access/activate et /api/iam/access/reset reçoivent token et password dans le corps JSON. Le format du mot de passe suit le profil Argon2id existant. Les invitations expirent après 24 heures, les liens de réinitialisation après 15 minutes. Leur consommation et l’audit partagent la transaction de changement du compte. La réinitialisation conserve le facteur TOTP, invalide les sessions et les interactions OAuth antérieures, et retire les anciens codes de secours. Après réinitialisation, les comptes soumis à MFA restent soumis à ce contrôle.

POST /api/iam/access/request-reset reçoit email et répond 202 sans contenu pour une adresse connue ou inconnue. Le quota d’admission combine un plafond global et un plafond par adresse réseau du pair. La demande admise passe à un traitement asynchrone avec un quota par compte. IamDelivery constitue le contrat de transport. Le transport du bloc D est désactivé par défaut. Sans fournisseur disponible, le reset garde sa réponse uniforme et l’invitation retourne 503. Une invitation de même rôle pour un compte encore invité remplace le précédent jeton. Une erreur de transport laisse le compte en attente et permet cette reprise.

POST /api/iam/recovery exige le scope autonome iam:recovery et un nouveau TOTP. Le compte ordinaire reçoit huit codes opaques valides 90 jours, affichés une seule fois dans une réponse no-store. Le renouvellement retire le lot précédent. La connexion OAuth avec un code de secours exige le mot de passe et le scope profile. La preuve signée porte amr pwd/recovery et permet le profil et la déconnexion. Un rôle privilégié exige un TOTP réel. Faire confirmer le processus de remplacement du facteur privilégié avant d’en automatiser la gestion.

Les datasets sont protégés par PROPRIETAIRE actif. GET /api/datasets et GET /api/datasets/{uuid} exigent datasets:read. POST /api/datasets exige datasets:import. POST /api/datasets/{uuid}/protect exige datasets:protect. La PR 20 livre le POST multipart. Les autres ressources dépendent de Yosr. L’isolation et le 404 uniforme dans les services métier restent à qualifier lors de leur intégration.
### Facteur MFA perdu et transport des liens

La connexion par code de secours est une voie de secours limit?e : elle permet uniquement le profil et la d?connexion. Elle ne constitue pas une preuve TOTP r?cente, ne permet pas de renouveler les codes et ne r?tablit pas un facteur perdu. Les codes de secours sont r?serv?s aux comptes ordinaires. Un compte privil?gi? ne doit pas ?tre r?trograd? pour contourner cette r?gle.

Aucun parcours automatis? de remplacement d'un facteur perdu n'est livr? dans ce bloc. En attendant un runbook humain approuv?, suspendre l'usage du compte concern? et escalader vers les responsables IAM pour v?rification d'identit? hors bande et traitement ? deux personnes, avec r?vocation des sessions et audit. Ne pas modifier directement les tables ou ?mettre un facteur par une API administrative. Le remplacement contr?l? d'un facteur privil?gi? reste ? concevoir et ? qualifier.

IamDelivery définit le contrat de transport et le bloc D fournit les modes local et SMTP. Sans fournisseur disponible, une invitation répond 503 avant sa création et le reset conserve sa réponse 202 uniforme. Une erreur après insertion du ticket est journalisée sans détails sensibles. Le transport ne fournit ni accusé de livraison, ni reprise automatique, ni file persistante. Une nouvelle demande admise remplace le ticket antérieur selon les limites SQL.

La capacit? et le rejet de la file @Asynchronous ne sont pas qualifi?s sous WildFly. Le 202 confirme l'acceptation de la demande HTTP, pas la livraison. Avant production, ajouter un transport r?el, une observation sans donn?es sensibles, une politique de reprise born?e et une preuve de saturation/rejet. Ne pas augmenter la file sans quotas applicatifs et limites de d?bit.

## Bloc D — Livraison configurable

Le transport est désactivé par défaut. Le fournisseur configurable et les six comptes synthétiques sont décrits dans [le guide VS Code](../local/README.md). Le mode local dépose les messages dans une boîte privée sur disque. Le mode SMTP exige STARTTLS, la vérification du nom du serveur et des identifiants gérés hors code. Les liens utilisent des fragments et les routes React correspondantes restent à qualifier. Les garanties de consommation et de révocation du bloc C restent applicables.


## Contrat IAM des investigations à intégrer

Le contrat prévoit uniquement `POST /api/investigations/{uuid}` avec un corps `text/csv`. Le serveur authentifie le Bearer, vérifie le scope autonome `investigations:run`, la permission PostgreSQL du même nom et le rôle actif ENQUETEUR dans son organisation. Cette opération ne demande pas de TOTP supplémentaire. Les exigences de connexion du compte et les restrictions sur les preuves de récupération continuent de s’appliquer.

Avant activation, Cheima et Yosr doivent convenir du numéro de migration et du responsable du vocabulaire d’audit. La migration suivante devra étendre `tt.oauth_interaction.oauth_interaction_scope_check` en conservant les valeurs V19, inscrire la permission dans `tt.rbac_permission` et établir son association initiale avec ENQUETEUR. V18 refuse tout INSERT de liaison dans tt.rbac_audit_change. Prévoir dans la future migration une initialisation réservée au propriétaire SQL des six liaisons désactivées sous verrou, puis activer uniquement ENQUETEUR via tt.rbac_set_permission avec corrélation. Restaurer et vérifier les gardes dans la même transaction, sans droit supplémentaire pour tt_app. Le préfixe INVESTIGATION ne relève pas de la contrainte de distribution V15. Prévoir une contrainte ciblée si le vocabulaire de ce préfixe doit être fermé.

Cheima raccordera le catalogue OAuth, le consentement, la vérification à l’échange et à chaque requête, le précontrôle CORS (Authorization et Content-Type) et la garde Servlet au même contrat. Yosr fournit la ressource, le contrôle du CSV et de l’objet dans l’organisation, et l’écriture de INVESTIGATION_COMPLETED avec le résultat durable dans la même transaction. Ajouter cet événement au type Java métier avant compilation de la ressource. Qualifier le retrait de permission avec le même PASETO, un mauvais rôle, les autres méthodes et un UUID étranger avant ouverture.

## Administrer le RBAC PostgreSQL (V18)

La politique est commune aux organisations. Les membres et leurs rôles restent liés à une
organisation dans `tt.role_assignment`. V18 conserve ces lignes et relie leurs noms à
`tt.rbac_role`. `tt.rbac_permission` décrit les onze permissions. Chaque couple
rôle–permission possède un identifiant stable et un indicateur `enabled` dans
`tt.rbac_role_permission`. Voici les droits initiaux.

| Rôle | Permissions initiales |
| --- | --- |
| PROPRIETAIRE | datasets:read, datasets:import, datasets:protect, distributions:validate |
| GESTIONNAIRE | recipients:manage, distributions:prepare |
| DESTINATAIRE | copies:download |
| AUDITEUR | audit:read, private:read, organizations:read |
| ADMINISTRATEUR | iam:admin |
| ENQUETEUR | Aucune de ces onze permissions |

Le service Java vérifie l'identité PASETO, via le mécanisme Jakarta Security qui l'appelle,
l'organisation active, la méthode, le chemin, le scope et les groupes de permission relus
pour cette requête. Les groupes techniques `perm:…` sont également utilisés par Servlet,
EJB et Elytron. `/auth/me` continue à exposer les rôles fonctionnels. Une erreur de lecture
de la politique ferme l'accès. Appliquer V18 avant le WAR et rejouer
`ops/wildfly/authentication.cli` pour actualiser un realm préexistant.

Les scopes canoniques restent une borne fixée par le protocole de l'application. La permission de
distribution est vérifiée à l’authentification de l’interaction OAuth, à l’échange puis à la requête. Un scope dataset peut,
comme en V17, être émis avant le contrôle métier. Le service exige la permission à l'appel.
Le profil personnel, la déconnexion et la récupération restent des opérations sur son propre compte.
L'exigence de TOTP récent pour la validation de distribution et l'administration IAM reste de cinq
minutes. Le mode de récupération conserve son accès limité au profil et à la déconnexion.

### Exemple de délégation et retrait

Dans une base de qualification, avec le rôle PostgreSQL de maintenance, ces deux transactions
permettent de vérifier la lecture de datasets par un ENQUETEUR ayant une preuve TOTP et un
Bearer `datasets:read`. Exécuter la première, tester le GET avec le même jeton, puis exécuter la
seconde et répéter le GET. Le premier GET attendu est 200, le dernier 403. La visibilité des
jeux reste limitée à l'organisation du compte.

```sql
BEGIN;
SELECT tt.rbac_set_permission('ENQUETEUR','datasets:read',true,gen_random_uuid());
COMMIT;

BEGIN;
SELECT tt.rbac_set_permission('ENQUETEUR','datasets:read',false,gen_random_uuid());
COMMIT;
```

Utiliser cette fonction dans la procédure de changement approuvée. Seul le propriétaire SQL
a initialement ce droit. Le compte applicatif et l'administrateur IAM ne peuvent pas modifier
la politique. Associer la corrélation au ticket de changement pour identifier l'opérateur humain.
Le changement et le maillon d'audit global portent sur le même identifiant d'association et
sont validés ou annulés ensemble. Le trigger journalise aussi une modification directe de l'indicateur par le propriétaire SQL
et génère une corrélation lorsqu'elle manque. Les identifiants des associations sont immuables.
Un appel idempotent n'ajoute pas d'événement. Le propriétaire
de la base conserve ses pouvoirs DDL et doit rester un compte de confiance distinct de l'application.

Les décisions HTTP utilisent la politique visible au début de la requête. La révocation s'applique
à la prochaine requête, y compris avec un jeton déjà délivré. Elle n'interrompt pas une requête
déjà admise. Dans les opérations SQL protégées, `tt.rbac_allowed` verrouille l'association
utilisée jusqu'à la fin de la transaction. Les règles de nomination IAM, de propriété des copies,
de rôle statutaire dans les écritures de distribution, de registre signé et de séparation des
personnes restent des contraintes supplémentaires. Étendre ces dernières exige une décision métier
avec Yosr. La politique de récupération et le filtrage des objets par organisation restent applicables.

### Reproduire la qualification

Utiliser uniquement une instance PostgreSQL 17 éphémère, initialisée avec
`ops/postgres/bootstrap.sql`, et une base vide nommée `tupletrace_test`. Fournir
`TT_JDBC_URL`, `TT_MIGRATION_PASSWORD` et `TT_APP_PASSWORD` par le mécanisme de secrets
de test. Exécuter à la racine avec Java 25.

```powershell
.\mvnw.cmd -B -ntp -Ppostgres-it clean verify
.\mvnw.cmd -B -ntp -f db/pom.xml flyway:validate
```

Sur une seconde base jetable, également vide, qualifier la reprise.

```powershell
.\mvnw.cmd -B -ntp -f db/pom.xml "-Dflyway.target=17" flyway:migrate flyway:validate
.\mvnw.cmd -B -ntp -f db/pom.xml flyway:migrate flyway:validate
```

Le scénario HTTPS de `OAuthHttpsChecks.datasetBoundary` utilise le déploiement de
qualification WildFly et son certificat de confiance. Il retire le droit de lecture,
le rétablit puis rend temporairement la fonction de lecture de politique inaccessible,
en conservant le même Bearer. le refus et la restauration sont vérifiés sur la base jetable.
