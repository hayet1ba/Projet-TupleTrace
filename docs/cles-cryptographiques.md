# Clés cryptographiques et authentification

## Cartographie

| Usage | Matériel et emplacement | Décision |
|---|---|---|
| Jetons PASETO v4.public | `ops/keys/manage.py` génère une paire Ed25519 avec le JDK. `TT_KEY_DIR/paseto-{kid}.p12`, alias `paseto-{kid}` | `AccessTokens.sign` sélectionne la clé ACTIVE de la plateforme. `AccessKeyStore` charge la clé privée. `V4Public` signe avec JCA. |
| Vérification | Certificat du même alias, footer canonique contenant le `kid` | `TokenProfile.keyId` borne et décode le jeton. `verifySignature` vérifie l'éligibilité SQL et la signature. `TokenProfile.verify` contrôle émetteur, audience, sujet, identifiant, dates et preuves. |
| Session | `Identity.signingKeyId` conserve le `kid` après vérification de la signature | `AccessTokens.isCurrent` combine `tt.iam_token_current` et la présence d'une clé utilisable dans une seule instruction. Aucun nouveau claim ni changement de schéma. |
| JWKS | `PublicKeyCatalog.publishedIds`, `JwksResource.publicKeys` et `AccessTokens.jwks` | GET `/api/.well-known/jwks.json` fournit uniquement `kid`, `kty`, `crv` et `x`. `x` encode la clé publique Ed25519 sur 32 octets. Réponse sans mise en cache. |
| MFA | `totp.p12`, alias `tt-totp`, clé AES-256 | `TotpFactor` lie le chiffré aux UUID du sujet et du facteur. V7 réserve une tentative avant déchiffrement et refuse la réutilisation du compteur. |
| Données et marquage | `DatasetKeys`, `MarkingKeys` | Les versions nécessaires à la lecture des données et aux investigations doivent rester disponibles avec les sauvegardes. |
| Signatures métier | `Ed25519Keys` lit les magasins du registre, des rapports et du sceau avec leurs secrets dédiés | `RegistrySigner` utilise le chargeur commun et vérifie sa signature avant restitution. Les clés métier ne sont pas publiées dans le JWKS IAM. |

## Durées et révocation

V2 impose au plus une clé active par usage et organisation, y compris pour la plateforme. V4 sérialise les rotations et révocations par verrou transactionnel. La rotation contrôle l'identifiant attendu et conserve l'ancienne clé en vérification pendant 15 minutes, durée maximale d'un jeton. La vérification s'arrête strictement à `verify_until`. Les clés révoquées sont exclues immédiatement pour une lecture qui voit le commit. Voir la [procédure opérateur](../ops/keys/README.md).

Le certificat local généré par `keytool` a une validité de 3 650 jours. Il sert de conteneur de clé publique. Le code ne valide ni une chaîne PKIX ni une échéance automatique de rotation. L'état SQL pilote la sélection. Planifier les renouvellements et vérifier la disponibilité de la nouvelle clé sur chaque nœud. En cas de compromission, révoquer explicitement la clé concernée, même après avoir activé sa remplaçante.

Les émissions locale et OAuth vérifient le jeton produit avec le certificat avant remise. Un certificat incohérent empêche l'émission. Le parcours local effectue donc une lecture SQL et une ouverture de magasin supplémentaires. La relecture transactionnelle du LOT 3 vérifie aussi la clé après l'attente RBAC. Elle ne refait pas la signature et ne préempte pas une opération admise avant la révocation. Un client hors ligne ne reçoit aucune notification de révocation.

## Renouveler un facteur TOTP

1. Vérifier l'identité du titulaire et préparer le nouvel authentificateur sur le canal d'enrôlement de confiance. Prévoir une interruption entre retrait et confirmation. Pour un compte ordinaire, la politique peut ne plus exiger de MFA en l'absence de facteur.
2. Utiliser `POST /api/auth/factor/revoke` avec la preuve TOTP récente du titulaire. Vérifier le résultat et l'événement `IAM_FACTOR_REVOKED`. Une preuve de récupération ne permet pas cette opération.
3. Suivre [l'enrôlement opérateur](../ops/accounts/README.md) avec une nouvelle graine aléatoire de 20 octets. `EnrollTotp` lit la graine sans écho et `TotpFactor.enroll` crée un nouvel identifiant. La première connexion réussie confirme le nouveau facteur. Contrôler le refus de l'ancienne session.

Le format existant stocke 12 octets de nonce aléatoire, 20 octets chiffrés et 16 octets de tag GCM. Une altération du tag bloque la connexion. Le TOTP utilise HMAC-SHA1, six chiffres et un pas de 30 secondes avec tolérance d'un pas de chaque côté.

**La rotation de la graine est distincte du remplacement de la clé AES.** V7 ne stocke aucun numéro de clé d'enveloppe. Ne jamais écraser `totp.p12` pour renouveler un facteur. Le [rechiffrement hors ligne](../ops/keys/README.md#renouveler-la-clé-aes-totp-hors-ligne) conserve les graines et les facteurs existants. Il ne remédie pas à la divulgation d'une graine. Sauvegarder la base, les magasins et les secrets selon leurs périmètres de confiance.

## Protection et limites

Les lecteurs Java ouvrent les magasins avec `NOFOLLOW_LINKS` sur le composant final. Utiliser des fichiers ordinaires dans un répertoire privé contrôlé. Les liens physiques, les ancêtres, les ACL et la substitution simultanée d'un magasin restent à maîtriser par le déploiement. La correspondance entre les deux clés ne détecte pas le remplacement de la paire entière par un opérateur ayant accès au volume et au secret. Le serveur peut lire les magasins contenant les clés privées de versions en vérification seule.

## Preuves reproductibles

- `TokenProfileTest` et `TotpFactorTest` couvrent les vecteurs et les refus de format, de signature ou de preuve.
- `PostgresIT.accessKeyLifecycle` exécute `AccessKeyScenario` avec de vrais magasins temporaires et PostgreSQL. Examiner la course entre rotations, le certificat discordant, les limites du JWKS, la révocation vue par deux connexions et le rollback.
- `AccountApiChecks` sur WildFly vérifie la publication publique, le retrait du facteur, une altération temporaire du tag sur une base jetable, la nouvelle connexion et le rejet de la session précédente.
- `ops/keys/test_manage.py` simule le sous-processus pour contrôler les arguments, les environnements et les résultats incertains. Le test de rotation PostgreSQL exécute réellement `keytool` et `psql`.
