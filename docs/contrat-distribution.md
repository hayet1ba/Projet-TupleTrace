# Contrat REST : destinataires et distributions (lots 3b-1 et 3b-2)

Ce contrat décrit les destinataires, la préparation, la validation, l'annulation et la révocation des distributions. Les copies, les liens et le téléchargement sont décrits dans [contrat-copies.md](contrat-copies.md) (3b-3). Le modèle de données est décrit dans [modele-distribution.md](modele-distribution.md) et [registre-et-telechargements.md](registre-et-telechargements.md).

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
| `POST /api/distributions/{id}/cancel` | `distributions:prepare` ou `distributions:validate` | GESTIONNAIRE ou PROPRIETAIRE (le scope doit correspondre au rôle) | `200`, le détail |
| `POST /api/distributions/{id}/validate` | `distributions:validate` | PROPRIETAIRE, **MFA récente** (5 min) | `202`, le détail avec `validation.running = true` |
| `POST /api/distributions/{id}/revoke` | `distributions:validate` | PROPRIETAIRE, **MFA récente** (5 min) | `200`, le détail |

**Hors lot** :
- il n'y a ni `PATCH` ni `DELETE` : la validité d'un profil ne se raccourcit pas par l'API ;
- `GET /api/recipients/{id}`, `POST /api/recipients/{id}/revoke` et l'annulation sont servies, mais le RBAC de l'IAM peut encore les fermer (`403`) tant que son correctif n'est pas fusionné. La MFA de `/revoke` est revérifiée par la ressource, même si le filtre ne l'exige pas encore.

## Corps des requêtes

Le JSON est strict :
- `Content-Type: application/json` obligatoire ;
- UTF-8 valide, clés en double refusées, aucun champ inconnu ni manquant ;
- 4 Kio au plus pour un destinataire, 8 Kio pour une distribution.

`/validate`, `/revoke` et `/cancel` n'ont pas de corps.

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
- le détail ajoute `recipients` et `validation`.

```json
{"id": "d07a…", "datasetId": "6f1c…", "datasetName": "mesures.csv", "state": "PENDING", "failureCode": null,
 "recipientCount": 2, "preparedBy": "…", "preparedAt": "…", "validatedBy": null, "validatedAt": null,
 "endedAt": null,
 "recipients": [{"recipientId": "a31e…", "userId": "8f0c…", "email": "dest@example.org", "quota": 3}],
 "validation": {"running": false, "lastFailure": null}}
```

`state` vaut `PENDING`, `VALIDATED`, `FAILED` ou `REVOKED`. Une annulation donne `FAILED` avec `failureCode` `CANCELLED`.

`validation` vaut `{"running": true|false, "lastFailure": null|"<code>"}` pour une distribution PENDING, et `null` sinon. Cet état est **en mémoire** : il est perdu au redémarrage du serveur (la distribution reste PENDING et peut être revalidée).

**Champs internes** : aucun ne sort. Ni organisation, ni version du jeu, ni nom de fichier, ni empreinte, ni version de clé.

L'association entre destinataires et distribution n'est visible que des rôles GESTIONNAIRE et PROPRIETAIRE de l'organisation (SR-PRV-01).

## Validation (`POST /api/distributions/{id}/validate`)

### Contrôles synchrones, avant la réponse

1. Scope `distributions:validate`, rôle PROPRIETAIRE et MFA récente : sinon `403`.
2. Distribution absente ou d'une autre organisation : `404`. Pas PENDING : `409`.
3. **Quatre yeux** (SR-AUZ-03) : si le validateur est le préparateur, `403`, audité `ACCESS_DENIED` (cible la distribution) dans sa propre transaction.
4. Version PROTECTED sans protection, algorithme de marquage inconnu ou schéma illisible : `503` (intégrité).
5. Une validation déjà en cours pour cette distribution : `409`.
6. Limiteur propre à la validation (distinct de celui de l'import) : **une** validation par organisation, **deux** au total. Plein : `429` avec `Retry-After`.

Puis la réponse est `202`, et le travail continue en arrière-plan.

### Travail asynchrone, hors transaction

- Clé REGISTRY active de l'organisation, et clé de marquage **de la protection** : `marking_key_version` et `scheme_version` sont lus dans `tt.dataset_protection`, et la clé est dérivée exactement comme lors de la protection.
- Pour chaque destinataire prévu, **en séquence** :
  - déchiffrement en flux de la version PROTECTED ;
  - `TupleTraceEngine.individualize` (deux passes, échec fermé, vérification du filigrane de la source) ;
  - chiffrement de la copie, liée à `(organisation, jeu, id_copie)` comme le lit le téléchargement ;
  - contrôle du SHA-256 et du nombre de lignes de la source par rapport à la base ;
  - publication exclusive du fichier terminé par lien physique, puis retrait du nom temporaire.
- Délai maximal : `TT_VALIDATION_TIMEOUT_MINUTES` (30 par défaut, de 1 à 1 440). Il ne s'applique **jamais** une fois la transaction finale commencée.

### Une transaction courte, dans l'ordre des verrous de V16

1. Insertion des copies.
2. Pour chaque copie : `append_registry_copy`, signature Ed25519 en mémoire (vérifiée aussitôt avec le certificat), insertion de la signature.
3. Passage à `VALIDATED`.
4. Audit `DISTRIBUTION_VALIDATED`, en dernier.

La base revérifie le validateur (PROPRIETAIRE actif, autre que le préparateur) et chaque destinataire. La clé REGISTRY est décrite dans [ops/registry/README.md](../ops/registry/README.md).

### Échecs (`validation.lastFailure`)

| Code | Cause | Distribution | Audit |
|---|---|---|---|
| `TOLERANCE_EXCEEDED` | Refus déterministe du moteur (précision, tolérance, type, schéma). | `FAILED`, `failureCode = TOLERANCE_EXCEEDED`, sans acteur de fin | `DISTRIBUTION_FAILED` |
| `INTEGRITY` | Source non protégée par cette clé, source modifiée, empreinte ou nombre de lignes différent, fichier altéré. | reste `PENDING` | aucun (journal d'erreur) |
| `REFUSED` | La base refuse la transaction finale : destinataire révoqué ou expiré, compte inéligible, validateur sans rôle, état changé. | reste `PENDING` : le gestionnaire annule et prépare de nouveau | aucun |
| `TIMEOUT` | Délai dépassé avant la transaction finale. | reste `PENDING` | aucun |
| `UNAVAILABLE` | Base, stockage, magasin de clés ou clé REGISTRY indisponible. | reste `PENDING` | aucun |
| `OUTCOME_UNKNOWN` | Issue de la transaction finale inconnue. | à vérifier | aucun |

**Échec de validation** — le service tente de retirer les fichiers de la tentative en cas d’échec connu. Une issue de commit incertaine impose de conserver les fichiers pour réconciliation. Après commit réussi, une défaillance de journalisation du message de succès ne déclenche aucun retrait. L’audit transactionnel reste obligatoire. Le créneau de la tentative est libéré même en cas d’erreur de nettoyage.

**À prévoir plus tard** : un événement d'audit dédié aux erreurs d'intégrité de la validation serait souhaitable. Aujourd'hui elles ne laissent qu'un journal d'erreur et `lastFailure = INTEGRITY`, car aucun événement de V15 ne convient sans dire FAILED.

**Fichiers orphelins** — au démarrage, seuls les fichiers ordinaires `.import-<uuid>.tmp` au nom canonique inchangés depuis plus de 15 minutes sont candidats au nettoyage. Cela suppose **une seule instance WildFly** sur ce répertoire. Après une interruption, consulter [la procédure d’inventaire](../ops/datasets/README.md#inventaire-en-lecture-seule). Aucun fichier `.ttseg` n’est supprimé au démarrage, y compris après révocation.

## Révocation (`POST /api/distributions/{id}/revoke`)

Pour un PROPRIETAIRE avec une MFA récente, dans une seule transaction :
1. `append_registry_revocation` (entrée `DISTRIBUTION_REVOKED`) ;
2. sa signature Ed25519, puis son insertion ;
3. passage à `REVOKED` ;
4. audit `DISTRIBUTION_REVOKED`.

Distribution absente : `404`. Pas VALIDATED : `409`. Aucune clé REGISTRY active : `503`.

Les nouveaux téléchargements sont refusés aussitôt. Une copie déjà obtenue hors de la plateforme n'est pas « reprise » (BF-FP-05).

## Annulation (`POST /api/distributions/{id}/cancel`)

Une distribution PENDING peut être annulée par un GESTIONNAIRE (`distributions:prepare`) ou par un PROPRIETAIRE (`distributions:validate`) : elle passe à `FAILED`, avec `failureCode = CANCELLED` et `ended_by` = l'acteur. Pendant qu'une validation tourne, l'annulation répond `409`.

## Erreurs

Toutes les erreurs sont en `application/problem+json`, avec `traceId` et sans aucun détail. Les codes `429` et `503` portent `Retry-After`.

| Code | Cas |
|---|---|
| `400` | Corps vide, JSON invalide, champ inconnu ou manquant, mauvais type, UUID non canonique, destinataire en double, plus de 30 destinataires, paramètre d'URL. |
| `401` / `403` | Jeton absent ou invalide ; mauvais scope ou rôle (avant la ressource) ; MFA non récente pour valider ou révoquer ; validateur = préparateur. Également un acteur que la base ne reconnaît plus dans son rôle. |
| `404` | Profil, distribution ou jeu inexistant **ou** d'une autre organisation (même réponse). |
| `409` | Profil déjà ACTIVE pour ce compte ; profil déjà révoqué ; distribution qui n'est plus PENDING (ou pas VALIDATED pour la révocation) ; jeu sans version PROTECTED ; validation déjà en cours. |
| `413` | Corps trop gros. |
| `415` | Corps non vide qui n'est pas `application/json`. |
| `422` | Compte non éligible (inconnu, d'une autre organisation, inactif, sans rôle DESTINATAIRE) ; finalité ou validité hors règles ; destinataire inconnu, d'une autre organisation, révoqué ou expiré ; quota hors de 1 à 10 ; plus de 30 destinataires distincts pour le jeu. Les causes ne sont pas distinguées. |
| `429` | Limiteur de validations plein. |
| `503` | Base, stockage ou clés indisponibles ; source incohérente (intégrité). |

## Audit (V15)

| Action réussie | Événement | Cible |
|---|---|---|
| Création d'un profil | `RECIPIENT_REGISTERED` | le profil |
| Révocation d'un profil | `RECIPIENT_REVOKED` | le profil |
| Préparation | `DISTRIBUTION_PREPARED` | la distribution |
| Annulation | `DISTRIBUTION_FAILED` | la distribution |
| Validation | `DISTRIBUTION_VALIDATED` | la distribution |
| Refus déterministe du moteur | `DISTRIBUTION_FAILED` | la distribution |
| Révocation | `DISTRIBUTION_REVOKED` | la distribution |

Chaque événement est écrit dans la même transaction que la modification : soit les deux sont écrits, soit aucun.

Les refus `4xx` de routine ne sont pas audités. Seule exception : la violation des quatre yeux détectée par le service (validateur = préparateur) est auditée `ACCESS_DENIED`, dans sa propre transaction.
