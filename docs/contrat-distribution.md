# Contrat REST : destinataires et préparation des distributions (lot 3b-1)

Ce contrat décrit les routes servies par le lot 3b-1. La validation, la révocation (3b-2) et les copies (3b-3) viendront ensuite. Le modèle de données est décrit dans [modele-distribution.md](modele-distribution.md).

Règles communes à toutes ces routes :
- en-tête `Authorization: Bearer <jeton>` ;
- **un scope par opération** ;
- l'organisation, l'auteur et le préparateur viennent toujours du jeton, jamais du corps ni de l'URL ;
- aucun paramètre de requête (`?…`) n'est accepté : sa présence donne `400` ;
- un identifiant d'URL qui n'est pas un UUID canonique donne `404` (ou `403` s'il est refusé avant la ressource) ;
- toutes les réponses portent `Cache-Control: no-store`.

## Routes

| Route | Scope | Rôle | Succès |
|---|---|---|---|
| `POST /api/recipients` | `recipients:manage` | GESTIONNAIRE | `201`, le profil |
| `GET /api/recipients` | `recipients:manage` | GESTIONNAIRE | `200`, liste (1 000 au plus, du plus récent au plus ancien) |
| `GET /api/recipients/{id}` | `recipients:manage` | GESTIONNAIRE | `200`, le profil |
| `POST /api/recipients/{id}/revoke` | `recipients:manage` | GESTIONNAIRE | `200`, le profil révoqué |
| `POST /api/distributions` | `distributions:prepare` | GESTIONNAIRE | `201`, le détail |
| `GET /api/distributions` | `distributions:prepare` ou `distributions:validate` | GESTIONNAIRE ou PROPRIETAIRE | `200`, liste (1 000 au plus) |
| `GET /api/distributions/{id}` | `distributions:prepare` ou `distributions:validate` | GESTIONNAIRE ou PROPRIETAIRE | `200`, le détail |
| `POST /api/distributions/{id}/cancel` | `distributions:prepare` | GESTIONNAIRE | `200`, le détail |

**Hors lot** :
- il n'y a ni `PATCH` ni `DELETE` : la validité d'un profil ne se raccourcit pas par l'API ;
- `GET /api/recipients/{id}`, `POST /api/recipients/{id}/revoke` et `POST /api/distributions/{id}/cancel` sont servies, mais restent fermées par le RBAC (`403`) tant que le correctif de l'IAM n'est pas fusionné.

## Corps des requêtes

Le JSON est strict :
- `Content-Type: application/json` obligatoire ;
- UTF-8 valide, clés en double refusées, aucun champ inconnu ni manquant ;
- 4 Kio au plus pour un destinataire, 8 Kio pour une distribution.

### `POST /api/recipients`

```json
{"userId": "8f0c…", "purpose": "Étude de calibration des capteurs", "validUntil": "2027-01-31T23:59:59Z"}
```

| Champ | Règle |
|---|---|
| `userId` | UUID canonique d'un compte **ACTIVE** de la même organisation, avec le rôle `DESTINATAIRE` (vérifié par la base). |
| `purpose` | 1 à 500 caractères, au moins un caractère utile, aucun caractère de contrôle. |
| `validUntil` | Instant ISO-8601 avec fuseau, dans le futur, à 10 ans au plus. |

Un compte n'a qu'**un profil ACTIVE** à la fois. Après une révocation, un nouveau profil peut être créé pour le même compte.

### `POST /api/distributions`

```json
{"datasetId": "6f1c…", "recipients": [{"recipientId": "a31e…", "quota": 3}, {"recipientId": "c92b…", "quota": 1}]}
```

| Champ | Règle |
|---|---|
| `datasetId` | Jeu de l'organisation. La distribution porte **toujours sur sa dernière version PROTECTED**, jamais sur l'original (SR-CON-02). Le client ne choisit pas la version. |
| `recipients` | 1 à 30 profils distincts, ACTIVE et non expirés, de l'organisation. |
| `quota` | Entier de 1 à 10 : téléchargements permis pour la copie de ce destinataire. |

La base limite aussi à **30 destinataires distincts par jeu**, toutes distributions non FAILED confondues (CdC, OM-2).

## Réponses

**Profil :**

```json
{"id": "a31e…", "userId": "8f0c…", "email": "dest@example.org", "purpose": "Étude…",
 "validUntil": "2027-01-31T23:59:59Z", "status": "ACTIVE", "createdAt": "2026-12-02T10:00:00.123456Z"}
```

**Distribution** :
- la liste contient des résumés ;
- le détail ajoute `recipients`.

```json
{"id": "d07a…", "datasetId": "6f1c…", "datasetName": "mesures.csv", "state": "PENDING", "failureCode": null,
 "recipientCount": 2, "preparedBy": "…", "preparedAt": "…", "validatedBy": null, "validatedAt": null,
 "endedAt": null,
 "recipients": [{"recipientId": "a31e…", "userId": "8f0c…", "email": "dest@example.org", "quota": 3}]}
```

`state` vaut `PENDING`, `VALIDATED`, `FAILED` ou `REVOKED`. Une annulation donne `FAILED` avec `failureCode` `CANCELLED`.

**Champs internes** : aucun ne sort. Ni organisation, ni version du jeu, ni nom de fichier, ni empreinte, ni version de clé.

L'association entre destinataires et distribution n'est visible que des rôles GESTIONNAIRE et PROPRIETAIRE de l'organisation (SR-PRV-01).

## Erreurs

Toutes les erreurs sont en `application/problem+json`, avec `traceId` et sans aucun détail. Les codes `503` portent `Retry-After`.

| Code | Cas |
|---|---|
| `400` | Corps vide, JSON invalide, champ inconnu ou manquant, mauvais type, UUID non canonique, destinataire en double, plus de 30 destinataires, paramètre d'URL. |
| `401` / `403` | Jeton absent ou invalide ; mauvais scope ou rôle (avant la ressource). Également un préparateur ou un acteur que la base ne reconnaît plus comme GESTIONNAIRE actif. |
| `404` | Profil, distribution ou jeu inexistant **ou** d'une autre organisation (même réponse). |
| `409` | Profil déjà ACTIVE pour ce compte ; profil déjà révoqué ; distribution qui n'est plus PENDING ; jeu sans version PROTECTED. |
| `413` | Corps trop gros. |
| `415` | Corps non vide qui n'est pas `application/json`. |
| `422` | Compte non éligible (inconnu, d'une autre organisation, inactif, sans rôle DESTINATAIRE) ; finalité ou validité hors règles ; destinataire inconnu, d'une autre organisation, révoqué ou expiré ; quota hors de 1 à 10 ; plus de 30 destinataires distincts pour le jeu. Les causes ne sont pas distinguées. |
| `503` | Base indisponible. |

## Audit (V15)

| Action réussie | Événement | Cible |
|---|---|---|
| Création d'un profil | `RECIPIENT_REGISTERED` | le profil |
| Révocation d'un profil | `RECIPIENT_REVOKED` | le profil |
| Préparation | `DISTRIBUTION_PREPARED` | la distribution |
| Annulation | `DISTRIBUTION_FAILED` | la distribution |

Chaque événement est écrit dans la même transaction que la modification : soit les deux sont écrits, soit aucun.

Les refus `4xx` de routine ne sont pas audités. Aucune violation des quatre yeux n'est possible dans ce lot : elle relève de la validation (3b-2), qui utilisera `ACCESS_DENIED`.
