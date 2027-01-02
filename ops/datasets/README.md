# Stockage chiffré des jeux de données

Ce document décrit l'exploitation de l'import `POST /api/datasets`. Chaque jeu importé est stocké sous forme canonique, chiffré en AES-256-GCM par segments de 64 Kio. Chaque fichier `<uuid>.ttseg` est placé dans `TT_DATASET_DIR`. La base PostgreSQL ne contient que les métadonnées : nom du fichier, SHA-256 du clair canonique, version de clé et version de format.

## Variables d'environnement de WildFly

| Variable | Rôle |
|---|---|
| `TT_KEY_DIR` | Répertoire privé des magasins de clés (déjà utilisé pour `totp.p12`). Il contient `datasets.p12`. |
| `TT_DATASET_KEYSTORE_PASSWORD` | Mot de passe de `datasets.p12` pour les versions, copies et extraits temporaires. `DatasetKeys` efface le tableau de caractères après chargement. La variable reste dans l’environnement du processus. |
| `TT_DATASET_DIR` | Répertoire absolu des fichiers chiffrés `.ttseg`. |
| `TT_MARKING_KEYSTORE_PASSWORD` | Mot de passe de `marking.p12` dans `TT_KEY_DIR`. La protection, la génération de copies et les investigations utilisent ce magasin. |

Ces valeurs ne vont **jamais** dans Git, dans le WAR ou dans une image. Le WAR exclut d'ailleurs déjà les fichiers `*.p12`.

Si une variable ou un magasin manque, l'application démarre quand même. Tout est chargé à la première utilisation, jamais au démarrage :
- les opérations synchrones dépendantes peuvent répondre `503`. Une validation asynchrone déjà acceptée peut signaler `UNAVAILABLE` dans le suivi ;
- les routes de lecture `GET /api/datasets` n'ont besoin que de la base ;
- un jeu absent donne toujours `404`, même sans configuration de stockage.

## Créer la clé maîtresse (une fois)

Ouvrez une session sur la station d'exploitation de confiance et fournissez le mot de passe depuis le stockage sécurisé :

```sh
(umask 077; keytool -genseckey -alias tt-datasets-v1 -keyalg AES -keysize 256 -storetype PKCS12 \
  -keystore "$TT_KEY_DIR/datasets.p12" -storepass:env TT_DATASET_KEYSTORE_PASSWORD)
```

- **Alias** : il suit la forme `tt-datasets-v<n>`. Le numéro `n` est la version de clé, inscrite dans chaque fichier et dans `tt.dataset_version.key_version`.
- **Lecture** : seule l'identité de service WildFly peut lire `datasets.p12` (`chmod 600`).
- **Sauvegarde** : sauvegardez `datasets.p12` séparément de PostgreSQL et de `TT_DATASET_DIR`. **Sans cette clé, les jeux sont définitivement illisibles.** Une copie de la clé avec les fichiers chiffrés réduirait le chiffrement à rien.

## Préparer le répertoire des fichiers

```sh
install -d -m 700 -o wildfly -g wildfly "$TT_DATASET_DIR"
```

Les fichiers temporaires (`.import-<uuid>.tmp`) sont créés **dans ce même répertoire**. Utiliser un volume qui prend en charge les liens physiques et la création exclusive d’une entrée, par exemple NTFS ou ext4. Avant déploiement, vérifier ce droit avec le compte WildFly sur un répertoire de qualification du même volume. Sans ce support, la publication échoue et le service refuse l’opération.

Après chiffrement, synchronisation et fermeture du fichier, `SegmentedAeadStore.publish` crée le nom définitif `<uuid>.ttseg` par `Files.createLink`. Cette opération échoue si le nom est déjà pris, même entre deux publications concurrentes. Un déplacement `ATOMIC_MOVE` précédé d’un contrôle d’existence pouvait remplacer une cible apparue entre les deux appels. Le service retire ensuite le nom temporaire. Un arrêt entre ces deux opérations peut laisser deux noms pour les mêmes octets. Ne jamais tronquer ou réécrire un temporaire retrouvé. Préserver les deux noms jusqu’à réconciliation.

Les ouvertures de fichiers temporaires et la lecture des fichiers publiés refusent de suivre un lien symbolique final. Ces contrôles supposent un répertoire privé, des ancêtres de confiance et une seule instance active. Ils ne protègent pas contre toutes les substitutions concurrentes par un autre écrivain local. La création exclusive du nom ne rend pas atomiques ensemble PostgreSQL et le stockage.

Un fichier temporaire est créé avec les droits `rw-------` sous Linux. Il ne contient que des données déjà chiffrées.

## Rotation de la clé

1. Ajoutez une version supérieure dans le **même** magasin, par exemple
   `tt-datasets-v2`, avec la même commande `keytool` et le nouvel alias.
   Le chiffrement sélectionne la plus grande version présente. Vérifiez sur
   toutes les instances qui écrivent que les nouvelles publications utilisent
   la nouvelle version. Avant de rouvrir les écritures après une restauration,
   vérifiez également que la version courante attendue est disponible.
2. Conservez l'ancien alias pour déchiffrer les fichiers historiques. La
   bascule des nouvelles écritures ne révoque pas l'ancienne clé et ne
   rechiffre pas les fichiers existants. Le magasin AES de stockage ne
   consulte aucun statut SQL de révocation par alias. En cas de compromission
   suspectée, déclenchez la procédure de réponse à incident et interdisez
   les nouvelles utilisations de la clé concernée. Sa conservation sous
   contrôle d'accès pour les lectures historiques et son retrait définitif
   font l'objet de décisions distinctes.
3. Avant tout retrait définitif, suspendez les écritures et attendez la
   fin des traitements. Sur la base primaire, vérifiez toutes les
   organisations avec un compte d'exploitation autorisé. Remplacez `1`
   par le numéro de l'alias examiné. Comptez les copies avec leur propre
   `key_version`, dans tous les états de distribution, y compris les
   copies révoquées encore conservées.

   ```sql
   WITH cible(version) AS (VALUES (1))
   SELECT 'dataset_version' AS source, count(*) AS nb_references
   FROM tt.dataset_version v JOIN cible c ON v.key_version = c.version
   UNION ALL
   SELECT 'distribution_copy', count(*)
   FROM tt.distribution_copy d JOIN cible c ON d.key_version = c.version;
   ```

4. Rapprochez ces résultats de l'inventaire physique ci-dessous et
   réconciliez les publications dont la transaction est incertaine.
   Examinez aussi les sauvegardes SQL et leurs fichiers chiffrés associés,
   les snapshots et les archives conservés. Pour chaque ensemble de
   restauration, rapprochez les versions de clés de ses métadonnées et
   du magasin disponible. Consignez le périmètre, les résultats et les
   contrôles de lecture en silo nécessaires à la restauration.
5. Autorisez le retrait uniquement si les deux compteurs valent zéro
   et si aucun fichier ni ensemble de restauration conservé ne dépend
   de l'alias. Si une lecture est impossible, une référence incertaine
   ou un ensemble de restauration incomplet, conservez la clé. Le
   rechiffrement des anciens fichiers n'est pas encore outillé.

## Clé de marquage (`marking.p12`)

La protection marque les données avec une clé dérivée d'un secret d'exploitation. Ce secret vit dans un magasin **séparé** de `datasets.p12`, pour que les deux clés tournent indépendamment.

```sh
(umask 077; keytool -genseckey -alias tt-marking-v1 -keyalg AES -keysize 256 -storetype PKCS12 \
  -keystore "$TT_KEY_DIR/marking.p12" -storepass:env TT_MARKING_KEYSTORE_PASSWORD)
```

- **Alias** : `tt-marking-v<n>`. La **version courante** est le plus grand `n` présent dans le magasin ; il n'y a pas de variable pour la fixer. Ce numéro est enregistré dans `tt.dataset_protection.marking_key_version`.
- **Dérivation** : chaque protection utilise `HKDF-SHA256(secret_n, "TupleTrace marking master v1" ‖ 0x00 ‖ organisation ‖ jeu ‖ version source)`, chaque UUID sur 16 octets. La base contient tous ces éléments sauf le secret : la détection pourra redériver la même clé.
- **Confidentialité** : ni le secret ni la clé dérivée ne vont en base, dans le journal ou dans une réponse.
- **Droits et sauvegarde** : comme pour `datasets.p12` (`chmod 600`, sauvegarde séparée). **Sans ce secret, un filigrane existant ne peut plus être détecté.**

### Rotation du secret de marquage

1. Ajoutez `tt-marking-v2` dans le **même** `marking.p12`, avec la commande ci-dessus et le nouvel alias.
2. Les nouvelles protections utilisent automatiquement la plus grande version.
3. Gardez les anciennes versions tant que des protections, copies ou sauvegardes en dépendent. Vérifiez les deux sources, y compris les copies révoquées.

   ```sql
   SELECT 'protection' AS source, marking_key_version, count(*) FROM tt.dataset_protection GROUP BY 2
   UNION ALL
   SELECT 'copy', marking_key_version, count(*) FROM tt.distribution_copy GROUP BY 2
   ORDER BY 2, 1;
   ```

   Une protection n'est jamais refaite : retirer une ancienne version revient à renoncer à détecter les copies concernées.

## Limite de débit : une seule instance WildFly

`ImportLimiter` garde ses compteurs **en mémoire**. Il est partagé par l'import et la protection :
- une seule opération lourde à la fois par organisation, sinon `429` ;
- 4 opérations à la fois sur le serveur, sinon `503`.

Une double protection reste impossible même avec plusieurs instances : la transition `IMPORTED → PROTECTED` verrouille la ligne du jeu en base, et la seconde protection obtient `409`.

Cette limite suppose **une seule instance de WildFly**. Avec plusieurs instances derrière un répartiteur, chacune appliquerait ses propres compteurs. Une organisation pourrait alors lancer un import par instance. Il faudra alors un verrou partagé, par exemple un verrou consultatif PostgreSQL.

## Taille maximale des requêtes (Undertow)

Le serveur lit au plus 50 Mio de CSV, plus 16 Kio de configuration, plus 64 Kio d'en-têtes multipart, soit **52 510 720 octets**. `max-post-size` d'Undertow (configuration WildFly, périmètre de Hayet) doit être au moins égal à cette valeur. Sinon, Undertow coupe la requête avant l'application.

## Inventaire en lecture seule

**Conserver tous les fichiers pendant l'inventaire.** Le même `TT_DATASET_DIR`
contient trois catégories de fichiers publiés et des temporaires.

| Fichier | Référence ou usage | Décision |
|---|---|---|
| Original | `tt.dataset_version.storage_ref`, `kind = 'ORIGINAL'` (V10) | Conserver |
| Version protégée | Même colonne, `kind = 'PROTECTED'`. V12 lie la protection à la version | Conserver |
| Copie distribuée | `tt.distribution_copy.storage_ref` (V14). `CopyGenerator` publie un UUID propre à la copie | Conserver, y compris après révocation |
| `.import-<uuid>.tmp` | Écriture en cours ou interrompue, y compris l'extrait chiffré d'une investigation | Conserver à part, quel que soit l'âge |

1. Vérifier la correspondance entre le répertoire et la base primaire. Suspendre
   les écrivains sur toutes les instances et attendre la fin des traitements.
   Relever sans récursion les noms exacts des fichiers ordinaires, y compris
   les fichiers cachés. Ne suivre aucun lien. Isoler les anomalies pour examen.
2. Utiliser un compte d'exploitation autorisé à lire **toutes** les organisations
   des deux tables. Ne filtrer ni par destinataire ni par état de distribution
   (`PENDING`, `VALIDATED`, `FAILED`, `REVOKED`). La révocation bloque le
   téléchargement et ne met pas fin à la rétention.
3. Exécuter la requête ci-dessous en lecture seule sur PostgreSQL 17. Remplacer
   la ligne fictive par la liste complète des noms, avec `FALSE` au premier
   passage. Utiliser des paramètres liés pour les noms, sans interpolation
   de texte provenant du disque. Les deux tables sont lues dans le même instantané.
   **Abandonner tout classement** si PostgreSQL est indisponible, si le périmètre
   est incertain, si une lecture échoue ou si un résultat est partiel ou
   anormalement vide. Ne jamais réutiliser un relevé ancien après une erreur.

```sql
WITH fichiers(nom, reconcilie) AS (
    VALUES ('00000000-0000-0000-0000-000000000000.ttseg', FALSE)
), refs AS (
    SELECT storage_ref, kind AS origine FROM tt.dataset_version
    UNION ALL
    SELECT storage_ref, 'COPY' FROM tt.distribution_copy
)
SELECT f.nom, CASE
    WHEN r.storage_ref IS NOT NULL THEN r.origine
    WHEN f.nom LIKE '.import-%.tmp' THEN 'TEMPORAIRE'
    WHEN f.reconcilie IS TRUE AND regexp_like(f.nom,
        '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[.]ttseg$')
        THEN 'ORPHELIN'
    ELSE 'A_CONSERVER'
END AS classement
FROM fichiers f LEFT JOIN refs r ON r.storage_ref = f.nom
UNION ALL
SELECT r.storage_ref, 'MANQUANT'
FROM refs r WHERE NOT EXISTS (SELECT 1 FROM fichiers f WHERE f.nom = r.storage_ref);
```

4. Une référence prime toujours. Signaler toute référence sans fichier
   (`MANQUANT`) ou affectation multiple et vérifier la cohérence de la sauvegarde
   avant de poursuivre. Un fichier sans référence reste `A_CONSERVER`.
   L'import, la protection et la validation peuvent publier avant le commit.
   En cas de `OutcomeUnknownException` ou de `OUTCOME_UNKNOWN`, rapprocher
   l'opération, l'audit, l'état final en base et la récupération transactionnelle.
   Si le fichier ne peut pas être rattaché avec certitude, le conserver.
5. Répéter les deux relevés sans écritures. Passer à `TRUE` **uniquement**
   pour un nom canonique toujours absent des deux tables dont la publication
   abandonnée est démontrée et toute transaction résolue. `ORPHELIN` est un
   constat à consigner, sans autorisation de suppression. Ni l'âge ni un
   échec de téléchargement ne constituent cette preuve.

Le traitement `OrphanCleanup` au démarrage vise uniquement les fichiers
ordinaires `.import-<uuid>.tmp` avec UUID canonique en minuscules, modifiés
il y a plus de 15 minutes. Il ignore les noms inattendus et les liens
symboliques, et suppose une instance unique. Il ne traite aucun
`.ttseg`. Ne pas redémarrer pour réaliser l'inventaire.

## Journal

Chaque refus est journalisé par le serveur, au niveau INFO, avec son motif. Exemples : `CSV_REJECTED DUPLICATE_KEY ligne 5`, `PARTS_OUT_OF_ORDER`, `TOO_LARGE`. Chaque ligne porte aussi le `correlation_id` de la requête, que l'on retrouve dans `tt.audit_event` et dans le `traceId` renvoyé au client.

Aucune valeur du fichier n'est journalisée.
