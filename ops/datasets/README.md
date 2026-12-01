# Stockage chiffré des jeux de données

Ce document décrit l'exploitation de l'import `POST /api/datasets`. Chaque jeu importé est stocké sous forme canonique, chiffré en AES-256-GCM par segments de 64 Kio. Chaque fichier `<uuid>.ttseg` est placé dans `TT_DATASET_DIR`. La base PostgreSQL ne contient que les métadonnées : nom du fichier, SHA-256 du clair canonique, version de clé et version de format.

## Variables d'environnement de WildFly

| Variable | Rôle |
|---|---|
| `TT_KEY_DIR` | Répertoire privé des magasins de clés (déjà utilisé pour `totp.p12`). Il contient `datasets.p12`. |
| `TT_DATASET_KEYSTORE_PASSWORD` | Mot de passe de `datasets.p12`. Il est injecté par le gestionnaire de secrets, comme `TT_KEYSTORE_PASSWORD` pour `totp.p12`. Il est relu à chaque import et effacé de la mémoire après usage. |
| `TT_DATASET_DIR` | Répertoire absolu des fichiers chiffrés `.ttseg`. |

| `TT_MARKING_KEYSTORE_PASSWORD` | Mot de passe de `marking.p12` (même répertoire `TT_KEY_DIR`), demandé seulement par la protection `POST /api/datasets/{id}/protect`. Il est injecté et effacé de la même façon. |

Ces valeurs ne vont **jamais** dans Git, dans le WAR ou dans une image. Le WAR exclut d'ailleurs déjà les fichiers `*.p12`.

Si une variable ou un magasin manque, l'application démarre quand même. Tout est chargé à la première utilisation, jamais au démarrage :
- seule la route concernée répond `503` (import ou protection) jusqu'à ce que la configuration soit corrigée ;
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

Les fichiers temporaires (`.import-<uuid>.tmp`) sont créés **dans ce même répertoire**. Le renommage final en `<uuid>.ttseg` reste donc sur le même système de fichiers, ce qui le rend atomique. Ne placez pas `TT_DATASET_DIR` sur un montage réseau qui ne garantit pas un `rename` atomique.

Un fichier temporaire est créé avec les droits `rw-------` sous Linux. Il ne contient que des données déjà chiffrées.

## Rotation de la clé

1. Ajoutez une nouvelle clé `tt-datasets-v2` dans le **même** magasin, avec la même commande `keytool` et le nouvel alias.
2. Les nouveaux imports utilisent automatiquement la plus grande version présente.
3. Les anciens fichiers restent lisibles avec `tt-datasets-v1`. Ne supprimez une ancienne clé qu'une fois cette requête revenue à 0 :

   ```sql
   SELECT count(*) FROM tt.dataset_version WHERE key_version = 1;
   ```

   Le re-chiffrement des anciens fichiers n'est pas encore outillé.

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
3. Gardez les anciennes versions **tant qu'une protection les référence**, sinon la détection de ces copies devient impossible :

   ```sql
   SELECT marking_key_version, count(*) FROM tt.dataset_protection GROUP BY 1 ORDER BY 1;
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

## Nettoyage des fichiers orphelins

Deux cas peuvent laisser un fichier orphelin :
- un arrêt brutal pendant un import laisse un `.import-*.tmp` ;
- une issue de transaction incertaine laisse volontairement un `.ttseg` non référencé, car il est conservé tant qu'on ne sait pas si la base y fait référence.

Ces fichiers ne contiennent que du chiffré. Pour les supprimer, travaillez seulement sur des fichiers vieux de plus d'une heure, pour ne jamais toucher un import en cours :

```sh
# 1. Fichiers temporaires abandonnés
find "$TT_DATASET_DIR" -maxdepth 1 -name '.import-*.tmp' -mmin +60 -delete

# 2. Fichiers .ttseg absents de la base (lecture par un compte d'exploitation)
psql -At -c "SELECT storage_ref FROM tt.dataset_version" | sort > /tmp/references
find "$TT_DATASET_DIR" -maxdepth 1 -name '*.ttseg' -mmin +60 -printf '%f\n' | sort > /tmp/fichiers
comm -13 /tmp/references /tmp/fichiers   # à vérifier avant toute suppression
```

## Journal

Chaque refus est journalisé par le serveur, au niveau INFO, avec son motif. Exemples : `CSV_REJECTED DUPLICATE_KEY ligne 5`, `PARTS_OUT_OF_ORDER`, `TOO_LARGE`. Chaque ligne porte aussi le `correlation_id` de la requête, que l'on retrouve dans `tt.audit_event` et dans le `traceId` renvoyé au client.

Aucune valeur du fichier n'est journalisée.
