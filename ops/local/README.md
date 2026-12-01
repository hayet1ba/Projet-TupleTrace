# TupleTrace local dans VS Code

Ouvrir la copie de développement contenant les outils du bloc D/E, puis
confirmer son HEAD et son état Git. Si ce lot est encore sous forme de patch,
sa présence dans la copie choisie doit être vérifiée avant de lancer les tâches. Le
worktree est distinct de la copie principale et de toute qualification. Copier
les entrées de `vscode-tasks.example.json` dans les Tasks utilisateur ou dans les
Tasks locales VS Code en conservant les tâches existantes. Pour la tâche Start,
hériter de `TT_TLS_KEYSTORE`, `TT_TOKEN_ISSUER`, `TT_TOKEN_AUDIENCE` et
`TT_OAUTH_CALLBACKS` depuis le processus VS Code ou les renseigner dans une
configuration locale non suivie. Le secret TLS ne fait pas partie de ces valeurs.

Vérifier la politique de scripts de la session VS Code avec
`Get-ExecutionPolicy -List`. Si la politique effective est Restricted,
l'exécution des tâches PowerShell exige une politique approuvée par
l'opérateur du poste. Les tâches ne changent pas cette politique.

## Secrets et remise en route

Vérifier les ACL du répertoire de configuration et de ses sous-répertoires.
Réserver l'accès aux identités Windows de l'utilisateur et de l'opérateur
autorisé. Stocker les mots de passe connus du volume et des magasins existants
dans un fichier CLIXML Windows protégé par DPAPI, hors dépôt. Cette commande
crée un fichier exclusif et demande chaque mot de passe sans écho.

```powershell
. .\ops\local\secrets.ps1
$configuration = Join-Path $env:LOCALAPPDATA 'TupleTrace\backend-ab'
$vault = Join-Path $configuration 'secrets.clixml'
Read-TupleTraceSecrets -File $vault -Initialize -Names TT_MIGRATION_PASSWORD,TT_APP_PASSWORD,TT_KEYSTORE_PASSWORD,TT_DATASET_KEYSTORE_PASSWORD,TT_MARKING_KEYSTORE_PASSWORD,TT_TLS_STORE_PASSWORD
```

DPAPI lie le fichier au compte Windows et à la machine. Conserver la sauvegarde
de référence des secrets dans un coffre indépendant. Utiliser des tâches
distinctes pour limiter les secrets hérités par Java. Docker et les identités
d'administration locales doivent rester de confiance.

1. Ouvrir Docker Desktop. Confirmer le projet et le volume sans examiner le
   tableau d'environnement du conteneur. Un conteneur arrêté peut être relancé
   avec `docker start tupletrace-dev-ab-db-1` après vérification de son identité.
2. Confirmer le projet Compose local et arrêter WildFly. Précréer, hors dépôt,
   un répertoire NTFS chiffré par EFS et accessible au seul compte opérateur.
   Configurer `TT_DEV_BACKUP_ARCHIVE` vers un nouveau fichier absolu dans ce
   répertoire. Lancer Backup, puis Migrate sous 30 minutes. Le backup custom
   n'est pas chiffré en lui-même. Backup décode l'archive entière par pg_restore,
   puis écrit un reçu lié au SHA-256 et à l'identité du conteneur. Migrate refuse
   un reçu absent, périmé, modifié ou destiné à un autre conteneur. Suspendre
   aussi les autres écrivains pendant la fenêtre. La lecture intégrale du dump
   et le reçu ne remplacent pas un exercice de restauration. Si EFS est
   indisponible, Migrate reste bloqué jusqu'à qualification d'un autre support
   chiffré sous contrôle d'accès.
   Exécuter Build et lancer Start sur l'installation WildFly dédiée.
3. Exécuter Pool et la sonde TLS décrite dans le guide SRE. Confirmer la
   configuration Elytron avec une lecture d'attribut ciblée du domaine
   `TupleTrace`, et les transactions avec la qualification PostgreSQL/HTTPS.
4. Arrêter via la tâche Stop puis relancer Start, répéter les sondes et vérifier
   le parcours OAuth et la persistance. Les ports 55432 et 55433 restent réservés
   à la qualification. Les tâches ne créent aucun conteneur.

### Nouvelle instance si le coffre d'origine reste indisponible

Après autorisation explicite, réserver un nouveau répertoire de configuration
hors Git (par exemple `TupleTrace/backend-de-next`), le projet Compose
`tupletrace-dev-de-next`, la base `tupletrace_dev_next` et un port de boucle
locale libre comme 15432. Confirmer leur absence sur le poste et conserver
le volume, le conteneur et les magasins précédents.

1. Créer le répertoire privé et son coffre DPAPI avec des secrets propres à
   l'instance. Renseigner `POSTGRES_PASSWORD`, `TT_MIGRATION_PASSWORD` et
   `TT_APP_PASSWORD` pour l'initialisation, puis les mots de passe TLS et clés
   applicatives distincts pour le nouveau WildFly.
2. Dans un processus d'initialisation dédié, définir `TT_DATABASE` et
   `TT_DB_PORT` vers les nouvelles valeurs et lancer
   `docker compose -p tupletrace-dev-de-next -f ops/postgres/compose.yaml up -d --wait`.
   Vérifier le nom et le volume créés et la liaison à la boucle locale.
3. Préparer un répertoire standalone séparé, des ports WildFly libres et des
   magasins exclusivement neufs. Préparer Flyway sur l'URL locale exacte de
   la nouvelle base, appliquer V1–V13 puis valider. Déployer, tester TLS et le
   pool, et qualifier une sauvegarde/restauration avant usage.
4. Adapter et requalifier les gardes du lanceur pour ce profil dans une revue
   distincte. Le lanceur livré reste limité à l'instance historique. Les
   bases sur 55432 et 55433 gardent leur usage de qualification.

Avant Start, placer le magasin de marquage distinct marking.p12 dans
TT_KEY_DIR et fournir TT_MARKING_KEYSTORE_PASSWORD via le coffre DPAPI. Le
lanceur vérifie la présence du fichier et transmet ce mot de passe uniquement
au processus WildFly. Préserver les alias tt-marking-vN référencés. Voir le
contrat d'exploitation métier dans ../datasets/README.md.

## Comptes et transport

Après Migrate et Build, charger dans un terminal de l'opérateur uniquement
`TT_MIGRATION_PASSWORD` et `TT_KEYSTORE_PASSWORD` via le coffre, puis définir
`TT_KEY_DIR`. Sous Windows, lancer le provisionnement interactif.

```powershell
$cp = 'tupletrace-security/target/classes;db/target/wildfly-driver/postgresql.jar;<chemin-absolu-du-jar-bcprov-lts8on>'
java -cp $cp ops/accounts/ProvisionLocal.java
```

Les six adresses suivent `<rôle en minuscules>@tupletrace.invalid`. Fournir six
mots de passe de test distincts et six graines Base32 distinctes depuis des
authentificateurs de test. Le premier TOTP valide confirme le facteur pendant
le parcours OAuth. Stocker les données uniquement dans les outils de test
locaux et fermer le terminal ensuite. L'outil écrit sous l'identité opérateur
sur la base locale déjà migrée. Les nominations privilégiées restent hors de
l'API d'administration.

Le transport est désactivé par défaut. Pour le tester, précréer un répertoire
privé hors Git et hors dossier synchronisé. Sous POSIX, mode 0700 pour le
répertoire et 0600 pour chaque message. Sous Windows, l'ACL du répertoire
doit autoriser uniquement son propriétaire et hériter ce droit sur les
fichiers. Utiliser un arbre local protégé et sans liens ou points de jonction.
Confirmer que le compte WildFly possède l'accès et qu'aucun proxy entrant
n'expose le profil d'essai. Configurer
`TT_IAM_DELIVERY=local-outbox`, `TT_IAM_OUTBOX` avec ce chemin absolu et
`TT_IAM_LINK_ORIGIN` avec une origine HTTPS de boucle locale. La tâche Start
active alors le profil local, sans proxy ni relais entrant. Nettoyer séparément
les messages expirés sous l'identité de test. Aucun envoi réseau n'est effectué
par ce transport. Le profil production ferme l'ancien login et interdit ce
transport.

Pour SMTP, configurer `TT_IAM_DELIVERY=smtp`, `TT_IAM_FROM` et
`TT_IAM_LINK_ORIGIN` au déploiement. Lier une session Jakarta Mail à
`java:/mail/TupleTraceIam` avec l'identité SMTP conservée dans Elytron.
Configurer `mail.transport.protocol=smtp`, `mail.smtp.auth=true`,
`mail.smtp.starttls.enable=true`, `mail.smtp.starttls.required=true`,
`mail.smtp.ssl.checkserveridentity=true` et les trois timeouts
`mail.smtp.{connectiontimeout,timeout,writetimeout}` en millisecondes, de 1 à
10 000. Renseigner mail.smtp.host. La session doit avoir le débogage désactivé et utiliser le magasin de
confiance administré. L'origine est exacte et fournie par l'opérateur. Les
routes client `/iam/activate` et `/iam/reset` lisent `#token=…`, retirent le
fragment de l'historique puis transmettent le jeton exclusivement dans le JSON
du POST IAM existant. Vérifier le parcours avec Hayet avant d'activer SMTP en
production. La disponibilité vérifie la liaison JNDI et la configuration de la session sans contacter le serveur de messagerie. Le transport actuel ne fournit ni file persistante ni accusé de
réception. Le 202 du reset reste uniforme. Une erreur d'invitation permet la
réémission prévue par IAM.
