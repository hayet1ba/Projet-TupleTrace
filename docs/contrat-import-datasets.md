# Contrat REST : import d'un jeu de données (D1)

Ce contrat décrit l'import `POST /api/datasets` côté serveur. Le serveur et le frontend doivent être **déployés ensemble**, car l'ordre des parties et la forme de `config` changent par rapport au code actuel.

## Requête

`POST /api/datasets`, avec un corps `multipart/form-data` et l'en-tête `Authorization: Bearer <jeton>`.

| Condition | Valeur exigée |
|---|---|
| Scope OAuth | `datasets:import` |
| Rôle | `PROPRIETAIRE` |
| Paramètres d'URL | Aucun. L'organisation vient du jeton, jamais du client. |

Deux parties, **dans cet ordre** :

1. **`config`** : champ texte JSON de 16 Kio au plus. Son type est absent, `text/plain` ou `application/json`.
2. **`file`** : le fichier CSV en UTF-8, de 50 Mio et 1 000 000 de lignes au plus.
   - Types acceptés : `text/csv`, `application/vnd.ms-excel`, `application/octet-stream` ou `text/plain`.
   - Son `filename` devient le nom du jeu : sans chemin, 200 caractères au plus.

Toute autre partie, une partie en double ou `file` placée avant `config` entraîne un refus (`400`).

```ts
const fd = new FormData();
fd.append('config', JSON.stringify(config)); // d'abord la configuration
fd.append('file', draft.file);               // ensuite le fichier
```

### `config`

```json
{
  "format": "COMMA_DOT",
  "columns": [
    {"name": "record_id",   "type": "INTEGER",  "role": "CLE"},
    {"name": "sensor_id",   "type": "CATEGORY", "role": "INTERDIT"},
    {"name": "temperature", "type": "DECIMAL", "precision": 5, "scale": 2,
     "role": "ELIGIBLE", "tolerance": 0.05, "step": 0.01}
  ]
}
```

| Champ | Obligatoire | Valeurs |
|---|---|---|
| `format` | non (défaut : `COMMA_DOT`) | `COMMA_DOT` (`,` entre champs, `.` décimal) ou `SEMICOLON_COMMA` (`;` et `,`) |
| `columns` | oui | De 1 à 64 colonnes. La position dans la liste donne l'identifiant de l'attribut (1, 2, 3…). |
| `name` | oui | Nom exact de la colonne dans l'en-tête du CSV, unique sans tenir compte de la casse. |
| `type` | oui | `INTEGER`, `DECIMAL`, `TEXT`, `DATE` ou `CATEGORY` |
| `precision`, `scale` | seulement pour `DECIMAL` | Entiers : 1 ≤ `precision` ≤ 18 et 0 ≤ `scale` ≤ `precision` |
| `role` | oui | `CLE` (au moins une colonne), `INTERDIT` ou `ELIGIBLE` |
| `tolerance` | oui pour `ELIGIBLE`, interdit sinon | Nombre > 0 |
| `step` | non, `ELIGIBLE` seulement | Doit vérifier 0 < `step` ≤ `tolerance`, et ne pas être plus fin que la résolution de la colonne. S'il est absent, il vaut la résolution : 1 pour `INTEGER`, 10^-`scale` pour `DECIMAL`. |

Règles d'écriture de `config` :
- **Format des nombres** : nombres JSON décimaux simples, comme `0.05`. Pas d'exposant (`1e-2`), pas de zéro initial (`01`), pas de chaîne (`"0.05"`).
- **Champs** : tout champ inconnu, et toute clé répétée, entraîne un refus. Par exemple, l'ancien champ `pk` est refusé : la clé est désormais déclarée par `role: "CLE"`. Une organisation transmise dans la config est refusée aussi.
- **En-tête du CSV** : il doit contenir exactement les colonnes déclarées. L'ordre des colonnes dans le fichier est libre.

## Réponse en cas de succès : `201 Created`

```json
{"id": "6f1c…", "name": "mesures_capteurs.csv", "version": 1, "rows": 3, "status": "IMPORTED"}
```

C'est la même forme `{id, name, version, rows, status}` que la liste attendue par le frontend. L'en-tête `X-Correlation-ID` est toujours présent.

## Erreurs

Toutes les erreurs répondent en `application/problem+json`, avec le format commun du projet (filtre `ProblemResponses`) :

```json
{"type": "about:blank", "title": "Bad Request", "status": 400,
 "instance": "urn:uuid:…", "traceId": "…"}
```

Le corps ne contient **jamais** de détail : ni ligne, ni colonne, ni valeur. Pour le diagnostic, il suffit de transmettre le `traceId` : il retrouve le motif exact dans le journal serveur et dans l'audit.

| Code | Cas |
|---|---|
| `400` | Multipart mal formé ; `file` avant `config` ; partie inconnue, en double ou manquante ; nom de fichier absent ou invalide ; JSON de `config` invalide (syntaxe, champ inconnu, clé en double, nombre mal écrit) ; paramètre d'URL présent. |
| `401` | Jeton absent ou invalide. |
| `403` | Scope autre que `datasets:import`, ou rôle autre que `PROPRIETAIRE`. |
| `413` | Corps, `config` ou fichier trop gros, ou plus de 1 000 000 de lignes. |
| `415` | Corps qui n'est pas du `multipart/form-data`, ou type de partie refusé. |
| `422` | Schéma incohérent (par exemple `step` > `tolerance`, aucune `CLE`), ou CSV contraire au schéma : en-tête, type, valeur hors plage, **doublon de clé**, encodage. **Le fichier entier est refusé.** |
| `429` | Un import est déjà en cours pour l'organisation. Réessayer après `Retry-After` secondes. |
| `503` | Service indisponible : clé, stockage, base, audit, ou capacité du serveur. Réessayer après `Retry-After` secondes. |

Le limiteur des `429` et `503` (capacité) est **partagé avec la protection** : une protection en cours pour l'organisation bloque aussi un import, et inversement.

## Lecture et protection

`GET /api/datasets`, `GET /api/datasets/{id}` (scope `datasets:read`) et `POST /api/datasets/{id}/protect` (scope `datasets:protect`) sont décrits dans [contrat-protection-datasets.md](contrat-protection-datasets.md).
