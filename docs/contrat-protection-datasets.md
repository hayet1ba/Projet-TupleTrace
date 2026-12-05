# Contrat REST : lecture et protection d'un jeu de données

Ce contrat décrit trois routes côté serveur :
- `GET /api/datasets` : liste des jeux de l'organisation ;
- `GET /api/datasets/{id}` : détail d'un jeu ;
- `POST /api/datasets/{id}/protect` : protection d'un jeu par filigrane QIM.

L'import (`POST /api/datasets`) est décrit dans [contrat-import-datasets.md](contrat-import-datasets.md).

Ces routes suivent toutes les mêmes règles :
- en-tête `Authorization: Bearer <jeton>` ;
- rôle `PROPRIETAIRE` ;
- **un scope par route** : un jeton `datasets:read` ne peut pas protéger, un jeton `datasets:protect` ne peut pas lister ;
- l'organisation vient toujours du jeton, jamais de l'URL ni du corps ;
- aucun paramètre de requête (`?…`) n'est accepté : sa présence donne `400`.

## Champs renvoyés

Les réponses ne contiennent **que** les champs ci-dessous.

| Champ | Contenu |
|---|---|
| `id` | Identifiant du jeu (UUID). |
| `name` | Nom du jeu (nom du fichier importé). |
| `version` | Numéro de la dernière version : 1 après l'import, 2 après la protection. |
| `rows` | Nombre de lignes. |
| `status` | `IMPORTED`, `PROTECTED` ou `FAILED`. |
| `protection` | Détail seulement : `null` si le jeu n'est pas protégé, sinon `{gamma, quality}`. |

Ne sortent **jamais** :
- nom de fichier de stockage, empreinte SHA-256 ou numéro de version de clé ;
- identifiant d'organisation ou d'auteur ;
- valeur extrême d'une colonne.

## `GET /api/datasets`

Scope `datasets:read`. Renvoie `200` avec la liste des jeux de l'organisation, du plus récent au plus ancien, 1 000 au plus :

```json
[{"id": "6f1c…", "name": "mesures.csv", "version": 2, "rows": 600, "status": "PROTECTED"}]
```

Une organisation sans jeu reçoit `[]`.

## `GET /api/datasets/{id}`

Scope `datasets:read`. Réponse `200` :

```json
{"id": "6f1c…", "name": "mesures.csv", "version": 2, "rows": 600, "status": "PROTECTED",
 "protection": {"gamma": 5, "quality": { … }}}
```

Un jeu inexistant et un jeu d'une autre organisation donnent **le même `404`** (anti-IDOR).

## `POST /api/datasets/{id}/protect`

Scope `datasets:protect`. La route protège la version `ORIGINAL` du jeu :
- le moteur QIM marque la copie ;
- la copie marquée est stockée chiffrée (AES-256-GCM), comme une nouvelle version `PROTECTED` ;
- le jeu passe à `PROTECTED`.

**Un jeu ne se protège qu'une fois.**

### Corps (facultatif)

| Corps | Effet |
|---|---|
| vide (avec ou sans `Content-Type`) | Valeurs par défaut. |
| `{}` | Valeurs par défaut. |
| `{"gamma": n}` | `n` entier de 2 à 20. Environ 1 ligne sur `n` porte le filigrane. Défaut : 5, soit environ 20 % des lignes. |

Un corps non vide doit être en `application/json` (un paramètre `charset` est accepté) et faire **1 Kio au plus**.

Le JSON est strict :
- tout champ inconnu est refusé, comme toute clé en double ;
- `"5"`, `5.0`, `5e0` et `05` sont refusés.

Le reste n'est pas réglable par le client : version de la clé de marquage (toujours la courante), algorithme (`scheme_version` 1), format et limites.

```ts
await fetch(`/api/datasets/${id}/protect`, {
  method: 'POST',
  headers: {Authorization: `Bearer ${token}`, 'Content-Type': 'application/json'},
  body: JSON.stringify({gamma: 5}),
});
```

### Réponse en cas de succès : `201 Created`

```json
{"id": "6f1c…", "name": "mesures.csv", "version": 2, "rows": 600, "status": "PROTECTED",
 "protection": {"gamma": 5, "quality": {
   "tuples": 600, "selectedRows": 121, "watermarkRows": 121, "markedCells": 121, "skippedNullCells": 0,
   "columns": [{"attributeId": 3, "name": "temperature", "values": 600, "markedCells": 121,
                "changedCells": 64, "maxAbsoluteError": 0.03, "meanAbsoluteError": 0.012,
                "meanBefore": 24.85, "meanAfter": 24.851, "varianceBefore": 208.2, "varianceAfter": 208.19}],
   "seal": {"status": "INSUFFICIENT_CAPACITY", "keyId": null, "sealCells": 41, "positionsCovered": 41,
            "worstBlockErasures": 178}}}}
```

### Rapport de qualité `quality` (BF-WM-02)

**Pour l'ensemble du jeu :**

| Champ | Contenu |
|---|---|
| `tuples` | Nombre de lignes. |
| `selectedRows` | Lignes sélectionnées par la clé. |
| `watermarkRows` | Lignes qui portent un bit du filigrane. |
| `markedCells` | Cellules marquées (filigrane, plus sceau quand il est inséré). |
| `skippedNullCells` | Cellules vides ignorées. |
| `seal` | État du sceau caché, voir ci-dessous. |

**Pour chaque colonne `ELIGIBLE` :**

| Champ | Contenu |
|---|---|
| `values` | Nombre de valeurs. |
| `markedCells` | Cellules marquées. |
| `changedCells` | Cellules réellement modifiées. |
| `maxAbsoluteError`, `meanAbsoluteError` | Écart maximal et écart moyen. |
| `meanBefore`, `meanAfter` | Moyenne avant et après. |
| `varianceBefore`, `varianceAfter` | Variance avant et après. |

Si une moyenne ou une variance n'est pas calculable (colonne vide), elle vaut `null`.

**Sceau caché `seal` (BF-STG-01) :**

| `status` | Sens |
|---|---|
| `EMBEDDED` | Sceau signé et chiffré inséré. `keyId` désigne la clé SEAL qui l'a signé. |
| `INSUFFICIENT_CAPACITY` | Jeu trop petit pour le sceau : il est protégé sans sceau, normalement. Il faut environ 200 000 lignes avec `gamma` = 5, ou 80 000 avec `gamma` = 2. |
| `NO_SEAL_KEY` | L'organisation n'a pas de clé SEAL active : jeu protégé sans sceau. Seul ce champ `status` est présent. |

- **Autres champs :**
  - `sealCells` : cellules qui portent (ou porteraient) un bit du sceau ;
  - `positionsCovered` : positions couvertes, sur 2 848 ;
  - `worstBlockErasures` : pire nombre d'octets manquants par bloc Reed-Solomon. Le sceau n'est inséré que si cette valeur est au plus 44.
- **Interface :** afficher l'état du sceau à côté du rapport de qualité, par exemple « Sceau inséré » ou « Sceau non inséré : jeu trop petit ».
- **Persistance :** cet objet est enregistré avec le rapport (`tt.dataset_protection.quality_report`), donc relu par `GET /api/datasets/{id}`.

Les extrêmes (`minBefore`, `maxBefore`, `minAfter`, `maxAfter`) ne sont **jamais** renvoyés ni stockés. Ce sont de vraies valeurs de lignes, et la base les refuse à toute profondeur du JSON (CHECK de V12).

## Erreurs

Toutes les erreurs répondent en `application/problem+json`, avec `traceId` et sans aucun détail, comme pour l'import. Les codes `429` et `503` portent `Retry-After`.

| Code | Cas |
|---|---|
| `400` | Paramètre d'URL présent ; JSON invalide (syntaxe, champ inconnu, clé en double, `gamma` non entier, UTF-8 invalide) ; corps interrompu. |
| `401` | Jeton absent ou invalide. |
| `403` | Mauvais scope pour la route, rôle autre que `PROPRIETAIRE`, ou identifiant qui n'est pas un UUID. |
| `404` | Jeu inexistant **ou** appartenant à une autre organisation (même réponse). |
| `409` | Jeu déjà `PROTECTED`, ou `FAILED`. Également une protection concurrente du même jeu : une seule réussit. |
| `413` | Corps de plus de 1 Kio. |
| `415` | Corps non vide qui n'est pas `application/json`. |
| `422` | `gamma` hors de [2, 20] ; ou refus **déterministe** du moteur : aucune colonne `ELIGIBLE`, précision ou tolérance impossible à respecter, type ou schéma incompatible. Dans ce second cas, le jeu passe à `FAILED`, ce qui est **définitif**. |
| `429` | Un import ou une protection est déjà en cours pour l'organisation. Le limiteur est partagé avec l'import. |
| `503` | Service indisponible : capacité du serveur, configuration ou clé absente, stockage, base, audit. Également une clé SEAL **déclarée** mais illisible (fichier `.p12`, mot de passe `TT_SEAL_KEYSTORE_PASSWORD`) : jamais de sceau absent sans le dire. Également un **contrôle d'intégrité en échec** : fichier source altéré, empreinte ou nombre de lignes différents de la base, source modifiée entre les deux passes du moteur. Le jeu reste alors `IMPORTED`. |

L'ordre des contrôles est fixe : jeton, scope et rôle, puis paramètres, puis limiteur, puis existence du jeu. Un jeu absent donne donc toujours `404`, même si le stockage ou les clés ne sont pas configurés.

## Audit

| Événement | Cas | Cible |
|---|---|---|
| `DATASET_PROTECTED` | Protection réussie, dans la même transaction que la version, la ligne `tt.dataset_protection` et le passage à `PROTECTED`. | Le jeu |
| `DATASET_PROTECTION_REFUSED` | Chaque refus `4xx` décidé par le service (`400`, `404`, `409`, `413`, `415`, `422`, `429`), dans sa propre transaction. Pour un refus déterministe du moteur, le passage à `FAILED` se fait **dans cette même transaction**. | Le jeu s'il appartient à l'organisation, sinon `null`. L'identifiant d'un jeu d'une autre organisation n'est jamais écrit. |

Les refus `401` et `403` sont décidés avant la ressource, par l'IAM. Les `503` ne sont pas audités : ce ne sont pas des décisions sur la requête.

## Clé de marquage

La clé n'est jamais stockée en base, jamais journalisée et jamais renvoyée. La base ne garde que son numéro, `marking_key_version`.

- **Secret** : alias `tt-marking-v<n>` dans `TT_KEY_DIR/marking.p12`, avec le mot de passe `TT_MARKING_KEYSTORE_PASSWORD`.
- **Version courante** : le plus grand `n` présent dans le magasin. Il n'y a pas de variable pour la fixer.
- **Clé d'une protection** : `HKDF-SHA256(secret_n, info)`, avec `info = "TupleTrace marking master v1" ‖ 0x00 ‖ organisation ‖ jeu ‖ version source`.
  - Chaque UUID est encodé sur 16 octets binaires. La longueur est fixe, donc la concaténation n'a aucune ambiguïté.
  - Tous ces éléments figurent dans `tt.dataset_protection`, ce qui permet de redériver la même clé pour la détection.

Rotation : voir [ops/datasets/README.md](../ops/datasets/README.md).

## Hors de ce lot

| Fonction | Ce qu'il manque | À demander |
|---|---|---|
| Téléchargement de la copie protégée | Aucun scope n'existe aujourd'hui. Il faudra aussi la neutralisation des formules à l'export (D4 / SR-INT-03). | Un scope dédié, à l'IAM |
| Détection | — | Un scope dédié, à l'IAM |
| Copies individualisées par destinataire | — | Un scope dédié, à l'IAM |

**L'original n'est jamais téléchargeable (SR-CON-02).**
