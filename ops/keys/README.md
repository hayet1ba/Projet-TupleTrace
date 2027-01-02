# Clés des jetons d’accès

Les jetons de la plateforme sont des PASETO v4.public signés avec Ed25519. L'émission OAuth suit la vérification des facteurs requis, le consentement et l'échange PKCE. Le serveur vérifie aussi [l'association persistée de la session](../../docs/iam-sessions.md). [Contrat de connexion](../accounts/README.md)

## Configurer le serveur et l’opérateur

Appliquer les migrations avec le [guide PostgreSQL](../postgres/README.md). V4 révoque les éventuelles anciennes entrées `ACCESS_TOKEN` du lot 2, dont le protocole et l’algorithme étaient indéterminés. Les usages de signature de preuves conservent leur propre cycle de vie.

| Variable | Processus | Valeur attendue |
| --- | --- | --- |
| `TT_KEY_DIR` | WildFly et opérateur | Chemin absolu d’un volume persistant, hors du dépôt, contenant les magasins PKCS#12 |
| `TT_KEYSTORE_PASSWORD` | WildFly et opérateur | Secret stable de forte entropie fourni par le gestionnaire de secrets du déploiement |
| `TT_TOKEN_ISSUER`, `TT_TOKEN_AUDIENCE` | WildFly | Identifiants stables de l’émetteur et de l’API, propres à l’environnement |
| `TT_JDBC_URL`, `TT_APP_PASSWORD` | WildFly | Paramètres de la datasource `java:/jdbc/TupleTraceDS` du lot 2 |
| `PGHOST`, `PGPORT`, `PGDATABASE`, `TT_MIGRATION_PASSWORD` | Opérateur | Connexion libpq et secret du compte administratif `tt_migrator` |

L’opérateur utilise Python 3, `psql` et le `keytool` du JDK 25 présents dans le PATH. Sous Unix, créer le répertoire avec le mode 0700. Le script crée les magasins sous un umask 0077. Sous Windows, restreindre les ACL du répertoire à l’identité de service et aux administrateurs habilités avant l’initialisation. Pour plusieurs instances, monter le même volume privé sur tous les nœuds, en lecture seule côté WildFly. Le serveur et l’opérateur doivent pouvoir lire sous l’identité prévue par les droits du volume. Seul l’opérateur a besoin de son accès en écriture et du compte de migration.

## Initialiser, renouveler, révoquer

`manage.py` prépare un environnement distinct par processus. `keytool` reçoit le mot de passe PKCS#12 par `-storepass:env`. `psql` reçoit le secret opérateur par `PGPASSWORD` et les paramètres libpq explicitement retenus dans `child_environment`. Vérifier ces paramètres, notamment le mode TLS et le certificat racine, avant déploiement. Les variables non listées ne sont pas propagées. Utiliser un PATH maîtrisé. La séparation des processus enfants ne supprime pas les secrets de l'environnement du processus Python parent.

Observer le `key_id` actif par une lecture de `tt.signing_key_version` avec `purpose = 'ACCESS_TOKEN' AND status = 'ACTIVE'`. Après injection des variables, lancer l’une des commandes suivantes depuis la racine. La rotation écrit le nouveau `kid` sur sa sortie standard.

```bash
# Première activation, ou reprise après révocation de la seule clé active
python3 ops/keys/manage.py rotate

# Renouvellement à partir de la version active observée
python3 ops/keys/manage.py rotate --expected "$ACTIVE_KID"

# Retrait immédiat d’une version active ou encore acceptée en vérification
python3 ops/keys/manage.py revoke "$KID_TO_REVOKE"
```

Chaque version a un UUID et un fichier PKCS#12 chiffré contenant une entrée `PrivateKeyEntry` Ed25519. L’opérateur crée et synchronise le fichier avant d’activer sa référence en base. Une transaction PostgreSQL verrouille le périmètre plateforme et vérifie le `kid` actif attendu. Deux rotations concurrentes à partir de la même version ont un seul gagnant. La clé précédente passe en `VERIFY_ONLY` pour 15 minutes. Une révocation la rend immédiatement inutilisable pour les vérifications internes qui commencent après le commit. Si l’unique clé active est révoquée, l’émission reprend après l’activation d’une nouvelle clé.

La table conserve l’alias, le statut, la version et les dates. Le service vérifie le statut en base à chaque opération et ouvre le magasin référencé sur le volume persistant. Sauvegarder ensemble la base et le volume, et conserver leur secret de déchiffrement dans un coffre distinct. Après un échec de rotation, comparer les alias des fichiers à la base avant de retirer un fichier orphelin, car un client peut perdre la réponse d’un commit réussi. La destruction des anciennes clés privées relève de l’opérateur et de la politique de rétention.

## Suivre les changements de clé

Pour chaque demande SQL, le script produit sur stderr deux événements JSON contenant `time` en UTC, `operation`, `kid`, `correlation` et `outcome`. La corrélation est aussi envoyée dans `PGAPPNAME` avec le préfixe `tupletrace-keys-`. Séparer stdout, qui livre le nouvel UUID de rotation, de stderr qui peut aussi contenir des diagnostics des outils. Restreindre l'accès aux journaux et ne collecter comme événements structurés que les objets attendus.

- `requested` précède l'appel de `psql`. Un échec de préparation du magasin peut survenir en amont.
- `confirmed` indique le retour réussi de la commande SQL. Une révocation répétée peut viser une clé déjà révoquée.
- `unconfirmed` ou l'absence de résultat impose un rapprochement avec la base avant toute reprise. Conserver le magasin et relever le `kid`, la version, le statut et `verify_until`. Une perte de connexion peut suivre un commit réussi.

Ces traces opérateur ne sont pas transactionnelles. Elles ne couvrent pas les commandes SQL directes. Les transmettre à un collecteur protégé et rapprocher les interventions des journaux PostgreSQL. Aucun événement de rotation n'est ajouté au journal chaîné par V4.

## Renouveler la clé AES TOTP hors ligne

`RewrapTotp.java` est un outil d'exploitation autonome du JDK 25. Il conserve l'identifiant du facteur, la graine, le dernier pas accepté (y compris NULL), les échecs et la fenêtre de limitation. Il renouvelle le nonce et le chiffré AES-256-GCM en conservant les UUID du compte et du facteur comme données authentifiées. Il ne modifie ni les fichiers PKCS#12 ni les sessions. En cas de compromission d'une graine, renouveler aussi le facteur individuel.

1. Planifier une maintenance complète. Arrêter les accès sur tous les nœuds, y compris les opérations TOTP, les applications et le provisionnement. Sauvegarder la base et le magasin actuel de manière cohérente. Vérifier les possibilités de restauration. Le verrou SQL ne protège pas la période entre le commit et la bascule des fichiers.
2. Sur la station de confiance, préparer `TT_JDBC_URL` (base cible contrôlée, connexion locale protégée ou TLS vérifié), `TT_MIGRATION_PASSWORD`, `TT_KEY_DIR` et `TT_KEYSTORE_PASSWORD`. Créer un nouveau magasin dans un emplacement privé distinct, sur un chemin absolu inexistant, selon la [commande keytool d'enrôlement](../accounts/README.md). Conserver l'alias `tt-totp` et le mot de passe du magasin. Utiliser une clé AES-256 différente. Ne pas remplacer le magasin courant.
3. Relever `SELECT count(*) FROM tt.totp_factor`. Depuis la racine, après le build `postgres-it`, lancer d'abord le contrôle. Attendre un résultat confirmé et le nombre attendu avant la seconde commande. Archiver les résultats avec l'identité de l'opérateur et la référence du changement, sans secret.

```sh
java -cp db/target/wildfly-driver/postgresql.jar ops/keys/RewrapTotp.java --check "$NEW_P12"
java -cp db/target/wildfly-driver/postgresql.jar ops/keys/RewrapTotp.java --apply "$NEW_P12"
```

4. Les deux modes demandent un verrou `SHARE ROW EXCLUSIVE NOWAIT` et vérifient chaque rechiffrement par déchiffrement. Le contrôle n'écrit aucune ligne. L'application met à jour le seul champ `ciphertext` de tous les facteurs en une transaction. Une erreur avant commit entraîne une tentative de rollback. Prévoir la durée, le volume WAL et l'espace nécessaires.
5. Après confirmation, déployer le nouveau magasin sous le nom `totp.p12` sur chaque nœud, conserver l'ancien à part. Avant réouverture, effectuer `--check` avec le nouveau magasin comme source et l'ancien comme destination de contrôle. Vérifier ensuite un compte témoin et le rejet du rejeu. Sauvegarder le nouvel ensemble.
6. En cas d'issue incertaine, rester hors ligne. Conserver les deux versions. Tester chaque sens uniquement avec `--check` et des répertoires privés distincts contenant chacun le magasin source nommé `totp.p12`. Sur une table non vide, seul le bon magasin doit déchiffrer tous les facteurs. En cas d'écart, interrompre la reprise et restaurer un ensemble cohérent. Pour revenir en arrière après un commit confirmé, rechiffrer en sens inverse avant de rétablir l'ancien magasin. Ne jamais remettre uniquement l'ancien fichier en service.

### Qualification isolée

Uniquement sur `tupletrace_test` vierge migrée jusqu'en V22 avec `TT_APP_PASSWORD` supplémentaire. Préparer deux magasins fictifs `totp.p12` et `next.p12` dans le répertoire temporaire `TT_KEY_DIR`. Compiler `RewrapTotp.java` et `RewrapTotpChecks.java` dans un répertoire temporaire avec `javac -d` et le classpath de `db/target/account-api-classpath`. Lancer `RewrapTotpChecks` avec le même classpath précédé du répertoire compilé. Ce programme crée 130 comptes de test, vérifie le rollback sur tag invalide, la rotation dans les deux sens, les métadonnées et le rejeu. Détruire uniquement la base jetable après qualification.

## Vérifier un jeton et lire le JWKS

Le footer authentifié contient le `kid`. Il sélectionne une clé autorisée du périmètre plateforme. Ed25519 vérifie ensuite la signature sur l’encodage PAE de l’en-tête, du message, du footer et de l’assertion implicite vide. Le service exige `iss`, `aud`, `sub`, `jti`, `iat`, `nbf` et `exp`. Le sujet et l’identifiant du jeton sont des UUID. La durée maximale est de 15 minutes et l’expiration est exclusive. Synchroniser les horloges de la base et de chaque instance. Le contenu d’un jeton signé est lisible par son porteur.

`GET /api/.well-known/jwks.json` distribue par HTTPS les valeurs publiques `kid`, `kty=OKP`, `crv=Ed25519` et `x` pour les seules clés encore utilisables. Un consommateur doit appliquer le protocole PASETO v4.public et les mêmes règles de claims. Une copie hors ligne des clés ne peut connaître une révocation ultérieure. Le serveur répond avec `Cache-Control: no-store`.

## Dépendances et tests

Voir [le cycle de vie et les limites de qualification](../../docs/cles-cryptographiques.md). Exécuter aussi `python -B -m unittest discover -s ops/keys -v` pour les contrôles isolés des environnements et de la journalisation.

Le module de sécurité utilise les primitives de format et de PAE de paseto4j-commons 2026.1. L’implémentation v4 complète de cette version choisit explicitement le fournisseur BC. TupleTrace confie la signature au service JCA Ed25519 du JDK 25 pour fonctionner dans WildFly sans inscription globale d’un fournisseur. Les trois vecteurs publics officiels 4-S-1 à 4-S-3 contrôlent l’interopérabilité, y compris une assertion implicite non vide au niveau protocole. Les données publiques utilisées sont accompagnées de leur licence ISC. [paseto4j](https://github.com/nbaars/paseto4j) · [Spécification v4](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version4.md) · [Vecteurs officiels](https://github.com/paseto-standard/test-vectors) · [JWK pour Ed25519](https://www.rfc-editor.org/rfc/rfc8037.html) · [Magasins de clés Elytron](https://docs.wildfly.org/42/WildFly_Elytron_Security.html)

Sur la base de test vierge préparée selon le guide PostgreSQL, exécuter `sh ./mvnw -B -ntp -Ppostgres-it clean verify` (sous Windows, `.\mvnw.cmd -B -ntp -Ppostgres-it clean verify`). La suite lance des processus de rotation concurrents sur de vraies clés. Le job `build` déploie ensuite le WAR et une sonde de test distincte. Elle émet un jeton avant l’arrêt du serveur et vérifie sa signature dans une seconde JVM WildFly utilisant le même volume et la même base. Le WAR livré contient uniquement le code applicatif.
