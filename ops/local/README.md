# TupleTrace local dans VS Code

Ouvrir le dépôt de travail, puis confirmer son HEAD et son état Git. Copier
les entrées de `vscode-tasks.example.json` dans les Tasks utilisateur ou dans les
Tasks locales VS Code en conservant les tâches existantes. Pour la tâche Start,
hériter de `TT_TLS_KEYSTORE`, `TT_TOKEN_ISSUER`, `TT_TOKEN_AUDIENCE` et
`TT_OAUTH_CALLBACKS` depuis le processus VS Code ou les renseigner dans une
configuration locale non suivie. Le secret TLS ne fait pas partie de ces valeurs.

Vérifier la politique de scripts de la session VS Code avec
`Get-ExecutionPolicy -List`. Si la politique effective est Restricted,
l'exécution des tâches PowerShell exige une politique approuvée par
l'opérateur du poste. Les tâches ne changent pas cette politique.

## Secrets du lanceur

Préparer un répertoire privé pour le compte Windows qui utilise le coffre.
Stocker les mots de passe connus du volume et des magasins existants
dans un fichier CLIXML Windows protégé par DPAPI, hors dépôt. Cette commande
crée un fichier exclusif et demande chaque mot de passe sans écho. Exécuter
l'initialisation suivante uniquement pour un **nouveau** coffre principal.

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

### Contrôle des coffres DPAPI sous Windows PowerShell 5.1

Le lecteur commun contrôle le coffre principal, le fichier complémentaire
et le coffre des tâches planifiées. Pour deux coffres, Start vérifie les deux
chemins avant le premier import, puis le lecteur répète le contrôle avant
chaque import. Sans option de signature, le fichier complémentaire est ignoré.

- Utiliser un chemin absolu avec lettre de lecteur et barres inverses sur un
  volume NTFS fixe local, hors du dépôt. La résolution du volume par CIM
  (`Win32_Volume`) doit être disponible sous l'identité d'exécution. Les chemins
  relatifs, UNC, lecteurs réseau, périphériques, flux alternatifs, segments
  `.` ou `..` et noms contenant `~` sont refusés. Les noms réservés incluent
  `CONIN$` et `CONOUT$`, même avec extension et quelle que soit la casse.
  Le chemin est normalisé.
  Le lecteur refuse les points de réanalyse du volume au fichier, y compris
  les jonctions, ainsi que les liens signalés par le fournisseur de fichiers.
- Seul le SID courant est accepté comme propriétaire du fichier. Chaque
  répertoire, de la racine du volume au parent inclus, doit appartenir au
  SID courant, à SYSTEM (`S-1-5-18`) ou aux administrateurs locaux
  (`S-1-5-32-544`). Seuls ces trois SID sont approuvés pour les droits
  sensibles. Ces droits ne confèrent pas le contexte DPAPI de l'utilisateur.
- TrustedInstaller est admis comme propriétaire uniquement sur la racine
  du volume Windows contrôlée comme ancêtre. Le lecteur déduit la racine
  du répertoire système renvoyé par Windows et traduit
  `NT SERVICE\TrustedInstaller` en SID. Le résultat doit correspondre au SID
  attendu `S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464`.
  Une résolution impossible bloque l'exception. Les autres racines, les
  répertoires intermédiaires, le parent direct et les coffres restent
  soumis aux trois SID définis ci-dessus selon leur rôle. Les règles
  d'autorisation des ACE et les contrôles du chemin continuent à
  s'appliquer à la racine système. Ne pas changer le propriétaire d'un
  répertoire système pour satisfaire le contrôle.
- Le contrôle examine les autorisations explicites et héritées. Il refuse
  notamment la lecture du contenu ou l'écriture par un tiers, la création
  ou la suppression dans le parent et les droits de substitution, changement
  de permissions ou de propriétaire sur le chemin. Les autorisations du
  parent transmissibles au fichier sont vérifiées, y compris celles qui
  s'appliquent uniquement par héritage. CREATOR OWNER est admis dans ce
  dernier cas sous réserve du contrôle du propriétaire après création.
- Le contrôle est conservateur. Il ne calcule pas les droits effectifs
  complets de Windows. Une autorisation sensible reste bloquante même avec
  une règle de refus. Une ACL illisible, non canonique ou non interprétable
  bloque l'opération. EFS reste réservé aux exigences de sauvegarde.

Pendant l'initialisation, le répertoire et l'absence de la cible sont
vérifiés avant la saisie et avant l'export exclusif. Le fichier créé est
ensuite contrôlé. En cas de refus, arrêter l'utilisation et faire vérifier
le chemin, le compte et les ACL par l'opérateur. Même après un échec du
contrôle final, le script ne supprime rien, ne réécrit aucun coffre et ne
change ni propriétaire ni permissions. Les contrôles par chemin laissent
une fenêtre de substitution concurrente entre vérification et ouverture
(TOCTOU). La validation ne garantit pas que le même objet sera ouvert.
Éviter toute modification concurrente du chemin et de ses permissions.

Les tâches Checkpoint et Purge utilisent le jeton interactif de l'opérateur
à privilèges minimaux. Choisir le compte qui possède le coffre et peut en
déchiffrer les entrées sur cette machine. Le format CLIXML historique est
conservé. Un emplacement historique non conforme sera refusé.

### Environnement des tâches planifiées

Avant tout appel externe, `scheduled.ps1` retire du processus les huit
secrets applicatifs `TT_APP_PASSWORD`, `TT_KEYSTORE_PASSWORD`,
`TT_DATASET_KEYSTORE_PASSWORD`, `TT_MARKING_KEYSTORE_PASSWORD`,
`TT_TLS_STORE_PASSWORD`, `TT_REGISTRY_KEYSTORE_PASSWORD`,
`TT_REPORT_KEYSTORE_PASSWORD` et `TT_SEAL_KEYSTORE_PASSWORD`.
Il retire aussi `POSTGRES_PASSWORD`, `TT_MIGRATION_PASSWORD`,
`TT_AUDIT_READER_PASSWORD`, `PGPASSWORD` et toutes les variables dont le
nom commence par `PG` ou `DOCKER_`.

Checkpoint charge `TT_AUDIT_READER_PASSWORD`. Purge charge
`TT_MIGRATION_PASSWORD`, le transmet à libpq par `PGPASSWORD` et retire
aussitôt la variable d'origine. Health ne charge aucun secret depuis le
coffre. Le bloc de nettoyage retire les valeurs du catalogue nommé.

Les autres variables du parent peuvent être héritées par les commandes
externes, par exemple `PATH`, `JAVA_HOME`, `JAVA_TOOL_OPTIONS` ou
`TT_ELYTRON_STORE_PASSWORD` si elle est présente. Utiliser une session
opérateur dépourvue de secrets et d'options d'exécution sans rapport avec
la tâche. Ce nettoyage porte sur le catalogue connu. Pour WildFly,
`guards.ps1` reconstruit l'environnement enfant sur liste blanche.

### Cibles du lanceur

`-Target` choisit une entrée d'un catalogue fermé dans `guards.ps1`. Projet, port et base ne se règlent pas
séparément. Toute autre valeur est refusée, et seule la liaison `127.0.0.1` est acceptée.

| Cible | Projet Compose | Port | Base | Répertoires |
|---|---|---|---|---|
| `dev-ab` (défaut) | `tupletrace-dev-ab` | 5432 | `tupletrace` | inchangés, hors de `TupleTrace-lab` |
| `lab` | `tupletrace-lab` | 25432 | `tupletrace_test` | tous sous `%LOCALAPPDATA%\TupleTrace-lab` |

`lab` sert aux essais jetables avec des données et secrets fictifs. Ses répertoires WildFly, configuration,
TLS et coffre de signature doivent se trouver sous `TupleTrace-lab`, à créer sans héritage d'ACL. Passer
`-Configuration` et `-WildFly` explicitement. `Backup` et `Migrate` y sont refusés. Appliquer les migrations avec
`flyway:migrate` sur l'URL du laboratoire. Les ports WildFly restent 8080, 8443 et 9990 : une seule instance
à la fois.

### Réglages contrôlés avant Start

| Variable | Contrôle |
|---|---|
| `TT_TOKEN_ISSUER`, `TT_TOKEN_AUDIENCE` | Obligatoires |
| `TT_OAUTH_CALLBACKS` | Obligatoire. URI HTTPS séparées par des espaces, sans identifiants, requête ni fragment. Sans elle, l'application démarre mais aucune connexion OAuth n'est possible. |
| `TT_VALIDATION_TIMEOUT_MINUTES` | Facultative, de 1 à 1440 |
| `TT_WEB_ROOT` | Facultative, répertoire absolu existant |
| `TT_IAM_DELIVERY` | Absente, `disabled`, `local-outbox` ou `smtp`, avec les variables du mode choisi |

Start refuse aussi un WildFly où une archive `tupletrace*.war` a été enregistrée par `jboss-cli`
(par exemple par `ops/scripts/wildfly.ps1`) : le serveur s'arrêterait sur une ressource en double, ou servirait une
ancienne version. Retirer ces archives avec `undeploy` avant Start.

Backup, Purge et Health utilisent les outils PostgreSQL du `PATH`. À défaut, le lanceur ajoute pour la durée de
l'action le répertoire `-PostgresBin` (ou `postgresBin` dans la configuration des tâches planifiées).

### Sélection des secrets pour Start

| Variable | Usage | Quand la fournir |
|---|---|---|
| `TT_APP_PASSWORD` | Datasource `tt_app` | Obligatoire |
| `TT_TLS_STORE_PASSWORD` | Magasin TLS local | Obligatoire |
| `TT_KEYSTORE_PASSWORD` | PASETO et TOTP | Obligatoire |
| `TT_DATASET_KEYSTORE_PASSWORD` | `datasets.p12` | Obligatoire pour ce lanceur |
| `TT_MARKING_KEYSTORE_PASSWORD` | `marking.p12` | Obligatoire pour ce lanceur |
| `TT_REGISTRY_KEYSTORE_PASSWORD` | Signature du registre ou vérification en investigation | `-WithRegistry` ou `-WithReport` |
| `TT_REPORT_KEYSTORE_PASSWORD` | Signature des rapports | `-WithReport` |
| `TT_SEAL_KEYSTORE_PASSWORD` | Protection avec clé SEAL active ou vérification d'un sceau retrouvé | `-WithSeal` |

Sans option, le coffre historique suffit pour les cinq secrets de base.
Ajouter les options aux arguments de la tâche Start selon les usages prévus.
Le lanceur ne consulte pas le catalogue SQL des clés. Prévoir les magasins
`<store_alias>.p12` correspondants dans `TT_KEY_DIR`. Omettre une option
nécessaire peut rendre l'opération indisponible (503). Avec l'option, une
entrée manquante ou invalide bloque Start avant toute copie de déploiement.
Le lanceur ne vérifie pas les mots de passe contre les magasins.

Par défaut, les entrées sélectionnées sont lues dans `secrets.clixml`.
Pour préserver un coffre existant, ouvrir une session dédiée et créer **un
autre fichier** sous les mêmes ACL. Exemple pour les investigations sans
sceau, avec `$configuration` défini comme plus haut.

```powershell
. .\ops\local\secrets.ps1
$signing = Join-Path $configuration 'signing.clixml'
Read-TupleTraceSecrets -File $signing -Initialize -Names TT_REGISTRY_KEYSTORE_PASSWORD,TT_REPORT_KEYSTORE_PASSWORD
```

Passer `-WithReport -SigningSecretFile <chemin-absolu-du-coffre-complémentaire>`
à Start. Si le sceau est nécessaire, inclure aussi `TT_SEAL_KEYSTORE_PASSWORD`
à la création et ajouter `-WithSeal` au lancement. Le fichier complémentaire
fournit toutes les entrées de signature demandées. Le coffre principal reste
inchangé. Toute initialisation refuse un chemin existant et conserve
`Export-Clixml -NoClobber`.

Start reconstruit l'environnement du processus enfant sur liste blanche.
Les valeurs sélectionnées passent directement dans `ProcessStartInfo` pour
`cmd.exe` puis `standalone.bat` et sa JVM. Elles restent disponibles dans
cet arbre de processus. Le lanceur libère les BSTR et vide sa copie de
l'environnement dès la création du processus ou en cas d'échec. Ne jamais
mettre de mot de passe dans les arguments, les tâches, les journaux ou les
variables Windows persistantes. Les secrets opérateurs (`POSTGRES_PASSWORD`,
`TT_MIGRATION_PASSWORD`, `TT_AUDIT_READER_PASSWORD`, paramètres libpq)
restent exclus, même présents dans le coffre ou la session. Le Credential
Store Elytron de laboratoire reste hors de ce profil.

Le contrôle `check-guards.ps1 -InMemory` (processus de test sous `RemoteSigned`)
a couvert C1-T01 à C1-T10 et D01-T01 à D01-T35 sous Windows avec des
SecureString fictifs et une sérialisation DPAPI en mémoire. Les volumes,
fichiers, ACL, accès CLIXML et lancements sont simulés. Les archives sur
disque sont exclues. Qualifier séparément sur un poste isolé la visibilité
CIM, les ACL et leur héritage NTFS, les liens, la création concurrente,
les tâches réelles et le démarrage JVM.

## Remise en route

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
   la nouvelle base, appliquer les migrations V1 à V22 de `db/migration`
   puis exécuter `flyway:validate`. Déployer, tester TLS et le
   pool, et qualifier une sauvegarde/restauration avant usage.
4. Adapter et requalifier les gardes du lanceur pour ce profil dans une revue
   distincte. Le catalogue livré ne contient que `dev-ab` et `lab`. Les
   bases sur 55432 et 55433 gardent leur usage de qualification.

Avant Start, placer le magasin de marquage distinct `marking.p12` dans
`TT_KEY_DIR`. Le lanceur vérifie la présence du fichier.
Préserver les alias tt-marking-vN référencés. Voir le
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
