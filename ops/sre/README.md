# Exploitation et qualification TupleTrace

## Santé, TLS et contrats réseau

Exécuter `python ops/sre/health.py <nom-dans-le-SAN> --port 8443 --ca <CA.pem>`.
La sonde vérifie l'autorité et le nom d'hôte, impose TLS 1.3,
et produit des événements JSON sans corps HTTP. En production TLS 1.3 est
l'exigence pour le transfert des données. Côté base, contrôler séparément
`pg_isready` et la connexion au pool JTA via la tâche Pool. Les résultats de
liveness et de connexion au pool répondent à des questions distinctes.

Configurer le contexte Elytron et son certificat avant `wildfly.ps1 -Action Configure`.
Cette action applique la politique TupleTrace après les scripts du cours et avant le rechargement final.
Pour une intervention CLI sur le serveur dédié, appliquer `ops/wildfly/tls-local.cli` via la CLI de
gestion locale, puis recharger WildFly. Le script fixe `protocols` et
`cipher-suite-names` sur `TupleTraceTLSSSC`. WildFly exige les suites
nommées pour activer TLS 1.3. Vérifier le contexte sur le listener HTTPS et
confirmer TLS 1.3 avec la sonde. Vérifier séparément le refus de TLS 1.0, 1.1 et 1.2. L'opérateur définit les
domaines avec Hayet avant toute modification de virtual-host. Joindre les noms
exacts au certificat utilisé. Décliner les ressources du modèle
`/subsystem=undertow/server=default-server/host=<nom>` avec des alias explicites,
puis sélectionner le host du déploiement API à la racine. Conserver les routes
OAuth et IAM, et refuser les hôtes inconnus au point d'entrée. Ne configurer les
proxy-headers que pour un relais de confiance qui supprime les valeurs
fournies par le client. Vérifier la redirection HTTP, SNI et l'isolation entre
hosts. [WildFly 42 Elytron](https://docs.wildfly.org/42/WildFly_Elytron_Security.html)

Pour Hayet, `TT_OAUTH_CALLBACKS` est la liste d'URI HTTPS exactes, séparées par
des espaces. Les origines CORS de l'application sont dérivées de ces URI et les
méthodes et en-têtes restent ceux du contrôle existant. Les routes IAM de
cycle de vie utilisent la même origine tant que leurs preflights n'ont pas
été qualifiés. Garder le Bearer en
mémoire. Tester les preflights, X-Correlation-ID, no-store, erreurs OAuth et
Problem Details. Après qualification React, migrer les vérifications du login
JSON vers OAuth puis retirer le profil de compatibilité. Les sessions MFA de
secours restent limitées au profil et à la déconnexion.

Pour Yosr, préserver les scopes datasets autonomes, le rôle PROPRIETAIRE actif,
le filtrage organisationnel et le 404 uniforme. La limite de corps de l'import
multipart est 52 510 720 octets (CSV 50 MiB + configuration 16 KiB + enveloppe
64 KiB). Régler l'acceptation du proxy et du listener pour que ce contrat passe
sans relever arbitrairement les limites des autres routes. Tester le cas limite,
le rejet 413 et la propagation de la corrélation sur le chemin final.

## Secrets Elytron et cycles de clés

Créer le Credential Store dans un chemin local protégé uniquement après
validation de son plan. Fournir le secret maître au démarrage depuis DPAPI ou
le coffre de la plateforme. Ne pas le conserver à côté du store. Préparer des
alias distincts pour la connexion tt_app, la PKCS#12 TLS et le courrier SMTP.
Le modèle ops/wildfly/credential-store-local.cli.example exige les alias
préprovisionnés et retire le mot de passe du DataSource avant de relier le
store. Créer et alimenter le magasin hors service avec Elytron Tool en mode
interactif, sans valeurs dans les arguments, l'historique ou les journaux.
Dans l'instance de laboratoire fournir TT_ELYTRON_STORE_PATH et
TT_ELYTRON_STORE_PASSWORD par le coffre et appliquer le CLI via la gestion locale.
Le lanceur VS Code de l'instance historique conserve sa configuration
existante jusqu'à une activation explicitement approuvée. Tester les références `credential-reference={store=...,alias=...}` du
DataSource, du keystore/key-manager TLS et de la session Mail sur une instance
isolée. Supprimer une ancienne référence seulement après validation du nouveau
secret. L'application lit encore les mots de passe PKCS#12 TOTP, PASETO,
datasets, marquage, registre, rapports et sceau via son environnement.
Voir les [options du lanceur local](../local/README.md#sélection-des-secrets-pour-start).
Leur migration et l'import des clés privées
existantes exigent une qualification de compatibilité séparée.

Les magasins datasets.p12 et marking.p12 ont des usages et mots de passe
distincts. Dans une fenêtre sans écritures, associer à la sauvegarde SQL
une copie cohérente de TT_DATASET_DIR et un inventaire des versions
référencées par `tt.dataset_version.key_version`,
`tt.dataset_protection.marking_key_version` et les colonnes `key_version`
et `marking_key_version` de `tt.distribution_copy`. Inclure les versions ORIGINAL
et PROTECTED et toutes les copies, même révoquées. Sauvegarder séparément les magasins
et leurs secrets, puis vérifier les référentiels et le déchiffrement sur
un silo de restauration. Conserver tout alias tt-datasets-vN ou
tt-marking-vN encore référencé. Le script manage.py ne tourne que les clés
PASETO. Le dump logique seul ne permet pas de restaurer les protections.

PASETO : utiliser la procédure versionnée dans ops/keys, conserver les clés
d'ancienne vérification et tester rotation et redémarrage. TOTP et datasets :
conserver la correspondance entre ciphertexts, versions et magasins. Avant
toute rotation, effectuer une migration/réchiffrement contrôlée, vérifier les
restaurations et confirmer la stratégie par version avec Yosr. Audit :
conserver une clé Ed25519 dédiée, archiver chaque ancienne clé publique,
désigner le nouveau kid et faire signer le prochain reçu tout en vérifiant le
reçu précédent avec son ancien kid. Garder secrets, reçus indépendants et
dépôt séparés.

## Maintenance planifiée

Générer trois définitions XML désactivées avec ops/local/make-tasks.py et
le modèle scheduler-config.example.json dans un répertoire hors dépôt.
Choisir le compte opérateur local qui peut déchiffrer le coffre DPAPI et
renseigner une date ISO avec décalage horaire. Importer puis activer les tâches
uniquement après validation de l'opérateur. Elles n'exécutent qu'une instance
à la fois. Checkpoint tourne toutes les cinq minutes, Purge et Health toutes
les minutes. Chaque tâche charge depuis le coffre le secret prévu pour
son action. Health combine HTTPS vérifié et pg_isready sans lire le coffre.
Les commandes externes peuvent hériter d'autres variables de la session
opérateur. Voir le [nettoyage de l'environnement des tâches](../local/README.md#environnement-des-tâches-planifiées).
La purge utilise psql et le rôle tt_migrator. V11 n'autorise cette fonction
invoker qu'au migrateur. Garder son secret hors WildFly. Superviser les lots
pleins et les échecs répétés.

Le mode --anchor-directory choisit le dernier reçu du journal dans un
répertoire de confiance dédié. L'opérateur doit valider séparément le tout
premier --genesis. Le vérificateur Java contrôle le reçu précédent, sa
signature, la continuité de l'audit et le seuil de 100 événements ou une heure.
Le verrou sérialise les écrivains et la publication atomique par lien dur
n'écrase aucun reçu. Une séquence incomplète ou un reçu précédent altéré
bloque la publication. Le support externe doit prendre en charge les verrous
du système et les liens durs au sein du partage. Contrôler cette propriété
avant déploiement. Conserver une copie indépendante et une ancre de référence
au-delà du compte d'écriture pour détecter la suppression des derniers reçus.
Le mécanisme ne crée pas de WORM et ne remplace pas la protection du support.
Utiliser un rôle SQL lecteur et des ACL distinctes pour clés, reçus et
données. Le mode historique --output peut servir avec un --previous épinglé.

## Sauvegarde, reprise et qualification

À la sauvegarde et en silo de restauration, appliquer
l'[inventaire en lecture seule](../datasets/README.md#inventaire-en-lecture-seule).
Rapprocher les noms physiques de **toutes** les références
`tt.dataset_version.storage_ref` et `tt.distribution_copy.storage_ref` dans
le même instantané. Signaler les fichiers manquants. Conserver les temporaires,
les copies révoquées et toute publication dont le commit est incertain.
Suspendre le classement si une lecture échoue, si la base est indisponible
ou si la visibilité est partielle. Aucune suppression ne découle du classement.

Le test `python -B -m unittest discover -s ops/sre -p test_inventory.py`
exerce la requête documentaire avec des noms fictifs et SQLite en mémoire.
Les cas C2-T01 à C2-T08 et le contrôle des noms inconnus et fichiers manquants
ont été exécutés. L'indisponibilité est simulée en détachant le schéma.
Le profil Maven `postgres-it` exécute aussi
`PostgresV14DistributionIT.documentedInventoryProtectsVersionsAndCopiesEvenAfterRevocation`.
Ce test extrait la requête du guide, lie les noms en paramètres JDBC et
l’exécute en lecture seule avec `tt_migrator` sur les tables réelles du
cluster de test. Les lectures avant et après révocation vérifient la rétention
des versions et des copies. Le test couvre aussi les fichiers manquants,
temporaires, inconnus, incertains et orphelins confirmés. Le booléen de
réconciliation est fourni par la fixture. Il reste à justifier par l’opérateur
en exploitation, avec les droits de lecture complets du compte d’inventaire.

`SegmentedAeadStoreTest` recopie un fichier multisegment et son magasin de
test dans un autre répertoire, vérifie le refus sans clé, relit les octets
puis contrôle le rejet d’un dernier segment altéré. Compléter l’exercice en
silo par une comparaison des couples `storage_ref, key_version` des deux
tables, et des versions de marquage des protections et copies. Vérifier les
clés publiques historiques et les signatures du registre avant remise en service.

Avec les utilitaires PostgreSQL 17 et un fichier de mot de passe protégé,
utiliser la tâche Backup sur le poste Windows. Le format custom ne chiffre pas
l'archive. La tâche exige un répertoire EFS et une ACL propriétaire seule,
décode l'archive entière et émet un reçu lié au conteneur et à son empreinte.
Un dump
logique du schéma tt ne remplace pas la sauvegarde des fichiers datasets,
des certificats, des magasins de clés ou des reçus indépendants. Suspendre les
écritures le temps d'établir un point de sauvegarde cohérent. Chiffrer, conserver
les empreintes et suivre une rétention approuvée.

Pour une restauration, précréer et bootstrapper un cluster jetable sur un port
libre distinct des ports de développement et de qualification. Créer une base
`tupletrace_restore_<12 à 32 caractères alphanumériques minuscules>`. Vérifier
le rôle tt_migrator, schéma tt vide, extension et rôles du bootstrap. Lancer
`python ops/sre/backup.py restore <archive> --port <port> --database <nom>`.
Vérifier l'historique avec Flyway validate, l'ancre audit avec le vérificateur,
les comptes, les références aux clés et le déchiffrement de copies de test.
Avant retour arrière, identifier la dernière version d'application compatible
avec le schéma. Une restauration exige une validation en silo puis bascule
contrôlée. Ne pas appliquer de migration inverse improvisée.

Faire tourner `mvnw -B -ntp -Ppostgres-it clean verify` sur une base vierge
dédiée `tupletrace_test`, puis les contrôles HTTPS du workflow existant sur
l'instance WildFly éphémère. Les jobs SAST et SCA existants s'exécutent sous
CodeQL et Dependency-Check lorsqu'ils sont déclenchés ; la recherche de
secrets CI est indépendante. Consigner le statut et la phase du test qui
échoue, les ports, la présence des marqueurs de déploiement et les résultats
booléens des sondes. Éviter les dumps de fichiers de configuration, des logs
bruts, de l'environnement, du corps, des entêtes et des URLs de callback.
