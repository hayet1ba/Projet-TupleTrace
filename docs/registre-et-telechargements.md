# Registre signé et téléchargements (V16)

> **Prérequis de fusion : la V15 de Chaima (vocabulaire d'audit) doit être fusionnée AVANT cette V16.**
> Une base persistante (dev, recette) qui aurait déjà appliqué V16 refuserait ensuite V15, que Flyway jugerait « hors ordre ». La CI n'est pas concernée, car elle repart d'une base vide à chaque passage. Aucune migration n'est renumérotée.

Ce document décrit `db/migration/V16__registry_downloads.sql`. Elle complète la distribution de V14 ([modele-distribution.md](modele-distribution.md)).

Références :
- cahier conceptuel §2.5, §4 (F3), §5.3 et §6.4 ;
- SR-INT-05, SR-NRP-04, SR-AUT-06, SR-AUZ-05, SR-AUZ-07, SR-CON-06, SR-LOG-04.

## Tables

| Table | Contenu | Écriture par `tt_app` |
|---|---|---|
| `tt.registry_entry` | Registre chaîné **par organisation** : une entrée `COPY_ISSUED` par copie, `DISTRIBUTION_REVOKED`, `CORRECTION`. | Aucun `INSERT` direct : seulement les fonctions `tt.append_registry_*`. |
| `tt.registry_signature` | Signature Ed25519 (64 octets) de chaque entrée. | `INSERT`, contrôlé par déclencheur. |
| `tt.download_link` | Lien de téléchargement créé par le destinataire. Ne contient que le SHA-256 du jeton ; expiration de 24 h au plus ; 1 à 10 usages. | `INSERT`, contrôlé par déclencheur. |
| `tt.copy_download` | Journal des téléchargements **réussis**. | Aucun `INSERT` direct : seulement `tt.consume_download`. |

Les quatre tables sont **en ajout seul** : `UPDATE`, `DELETE` et `TRUNCATE` sont refusés, même pour `tt_migrator`.

**Le quota n'est jamais un compteur modifiable.** On compte les lignes de `tt.copy_download`.

## Fonctions appelées par le service

| Fonction | Compte exigé (vérifié par la base : membre de l'organisation, `ACTIVE`, rôle) | Renvoie |
|---|---|---|
| `tt.append_registry_copy(org, copie, acteur)` | `GESTIONNAIRE` ou `PROPRIETAIRE`. La distribution doit être `PENDING`. | L'entrée créée (`sequence_no`, `entry_hash`, …) |
| `tt.append_registry_revocation(org, distribution, acteur)` | `PROPRIETAIRE`. La distribution doit être `VALIDATED`. | L'entrée créée |
| `tt.append_registry_correction(org, n° corrigé, acteur, motif)` | `PROPRIETAIRE`. Motif parmi `ERRONEOUS_RECIPIENT`, `ERRONEOUS_HASH`, `ADMINISTRATIVE`. | L'entrée créée |
| `tt.consume_download(org, compte, copie, sha256_jeton, corrélation)` | Le compte du destinataire de la copie, `ACTIVE`, avec le rôle `DESTINATAIRE`. | L'identifiant du téléchargement, ou `NULL` pour tout refus |
| `tt.registry_verify(org)` | Aussi accessible à `tt_audit_reader`. | `NULL` si la chaîne est intacte, sinon le premier numéro en défaut |

Les refus des fonctions `append_registry_*` utilisent les codes suivants :
- `42501` : compte, rôle ou statut refusé ;
- `23503` : objet d'une autre organisation ;
- `23514` : mauvais état ;
- `23505` : copie déjà inscrite.

`consume_download` répond toujours `NULL` : le service répond alors `404`, sans dire pourquoi.

## Contenu haché et message signé

```
contenu    = "TupleTrace registry v1" 0x00 | previous_hash (32) | sequence_no (int8) | recorded_at (timestamptz_send)
             | organisation | distribution | acteur                          (UUID, 16 octets chacun)
             | [copie] | [destinataire] | [compte du destinataire] | [jeu] | [version source]   (UUID)
             | [content_sha256 (32)] | [marking_key_version (int4)] | [scheme_version (int2)] | [corrects_sequence_no (int8)]
             | entry_type (UTF-8) 0x00 | reason_code (UTF-8, vide si absent)
entry_hash = SHA-256(contenu)
message    = "TupleTrace registry v1" 0x00 | organisation (16) | sequence_no (int8) | entry_hash (32)
signature  = Ed25519(clé REGISTRY active de l'organisation, message)
```

Conventions d'encodage :
- **`[x]`** désigne un champ facultatif : un octet de présence (`0x00` absent, `0x01` présent) précède la valeur.
- **Entiers** : grand-boutiens (big-endian).
- **`recorded_at`** : le format binaire de PostgreSQL, en microsecondes depuis le 2000-01-01 UTC, sur un int8.
- **Première entrée** : `previous_hash` vaut 32 octets nuls.

**L'algorithme est fixé à Ed25519 pour l'usage `REGISTRY`**, puisque `tt.signing_key_version` n'a pas de colonne d'algorithme.

## Ordre des verrous

Pour éviter tout interblocage, un service qui écrit dans le registre respecte toujours cet ordre :

1. **Lignes métier** (distribution, copie, quota, lien), prises par les déclencheurs et les fonctions.
2. **Verrou consultatif du registre** de l'organisation (`pg_advisory_xact_lock(817040, hashtext(org))`), pris dans `tt.registry_append`.
3. **Verrou de l'audit** (`tt.append_audit_event`, `LOCK TABLE tt.audit_event`).

Le registre est donc toujours écrit **avant** l'événement d'audit dans une même transaction, jamais après.

Transaction de validation :
1. insérer les copies ;
2. appeler `append_registry_copy` pour chaque copie, puis insérer sa signature ;
3. passer la distribution à `VALIDATED` ;
4. écrire l'audit.

Révocation : `append_registry_revocation`, puis la signature, puis `REVOKED`, puis l'audit.

## Ce que la base vérifie, et ce que seul le service vérifie

| Vérifié par la base | Vérifié par le service seulement |
|---|---|
| Continuité de chaque chaîne, maillons, hash recalculé (`tt.registry_verify`) | **Validité cryptographique de la signature Ed25519**, que PostgreSQL ne sait pas vérifier |
| L'instantané de chaque `COPY_ISSUED` correspond toujours à la copie et à son destinataire (SR-LOG-04) | Lecture de la clé privée dans le credential store ; construction du message signé |
| `VALIDATED` exige une entrée `COPY_ISSUED` signée par copie ; `REVOKED`, une entrée `DISTRIBUTION_REVOKED` signée | Que `content_sha256` correspond bien aux octets du fichier chiffré (contrôle de cohérence) |
| Signature : clé `REGISTRY` `ACTIVE` de la même organisation, 64 octets | Génération du jeton (256 bits aléatoires), transmis seulement dans `X-Download-Token`, haché avant l'appel |
| Comptes, rôles et statuts des acteurs ; le destinataire crée son propre lien | MFA récente pour valider ; réponse `404` uniforme ; audit des refus (événements de l'IAM) |
| Lien : 24 h au plus ; **max_uses des liens valides + téléchargements faits par les liens expirés + nouveau lien ≤ quota** | Durée de vie du lien choisie dans la limite de 24 h |
| Téléchargement : hash du jeton, expiration, usages du lien et quota de la copie **comptés** sous verrou, distribution `VALIDATED`, destinataire `ACTIVE` non expiré, compte actif | Flux de la copie déchiffrée, après la réussite de la transaction |

## Quota et liens

Plusieurs liens peuvent exister pour une même copie. À la création d'un lien, la base réserve :
- le `max_uses` de chaque lien encore valide (ses téléchargements y sont déjà compris) ;
- plus les téléchargements déjà faits par des liens expirés.

Cette réserve, plus le nouveau lien, ne dépasse jamais le quota de la copie. Au téléchargement, la base recompte aussi les téléchargements de la copie contre son quota.

Une tentative d'un autre compte, avec un mauvais jeton ou sur une distribution révoquée, ne consomme rien : elle ne verrouille pas le lien et n'écrit aucune ligne. Deux téléchargements simultanés sur un lien à usage unique n'en servent qu'un.
