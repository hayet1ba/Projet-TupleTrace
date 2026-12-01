# Modèle de données : distribution de copies individualisées (V14)

Ce document décrit la migration `db/migration/V14__distribution.sql`. Elle prépare la distribution de copies individualisées d'un jeu protégé :
- un **gestionnaire** prépare la distribution ;
- un **propriétaire** différent la valide (quatre yeux) ;
- chaque **destinataire** reçoit sa propre copie.

Les services REST viendront dans un lot ultérieur.

Références :
- cahier conceptuel §2.5 et §5.2 à 5.5 ;
- CdC §6.7 et objectif OM-2 ;
- SR-CON-02, SR-CON-05, SR-AUZ-02, SR-AUZ-03, SR-AUZ-04, SR-INT-06, SR-PRV-01.

## Tables

| Table | Contenu | Écriture par `tt_app` |
|---|---|---|
| `tt.recipient` | Profil de destinataire : un compte de l'organisation, avec sa finalité et sa date de fin de validité. | `INSERT` ; `UPDATE` de `status` et `valid_until` seulement |
| `tt.distribution` | Demande de distribution d'une version `PROTECTED` : préparateur, validateur, état, fin. | `INSERT` ; `UPDATE` de `state`, `validated_by`, `ended_by`, `failure_code` seulement |
| `tt.distribution_recipient` | Destinataires prévus et quota de téléchargements (1 à 10), fixés pendant `PENDING`. | `INSERT` seulement |
| `tt.distribution_copy` | Copie individualisée : une par destinataire prévu, avec son fichier `.ttseg` et son SHA-256. | `INSERT` seulement |

Règles communes à ces tables :
- **aucune suppression**, même pour le propriétaire du schéma ;
- chaque table porte `organization_id`, et des clés étrangères composites empêchent toute référence à une autre organisation ;
- les horodatages (`created_at`, `prepared_at`, `validated_at`, `ended_at`) sont posés par la base, pas par l'application.

## Règles vérifiées par la base

| Règle | Où |
|---|---|
| Un destinataire est un compte **ACTIVE** de la même organisation, avec le rôle `DESTINATAIRE`, au moment de créer son profil, de le prévoir et de produire sa copie. | Déclencheurs de `recipient`, `distribution_recipient`, `distribution_copy` |
| Un seul profil `ACTIVE` par compte. Un profil `REVOKED` est définitif ; un nouveau profil peut alors être créé. | Index unique partiel, déclencheur de mise à jour |
| `valid_until` peut seulement diminuer, jamais être prolongé ; la finalité et le compte ne changent pas. | Déclencheur de mise à jour |
| On ne distribue **que** une version `PROTECTED`, jamais l'original (SR-CON-02). | Déclencheur d'insertion de `distribution` |
| Le préparateur est un `GESTIONNAIRE` actif. Le validateur est un `PROPRIETAIRE` actif **différent du préparateur**, même si le préparateur a aussi le rôle `PROPRIETAIRE` (SR-AUZ-03). | Déclencheurs et `CHECK (validated_by <> prepared_by)` |
| États : `PENDING → VALIDATED`, `PENDING → FAILED`, `VALIDATED → REVOKED` ; toute autre transition est refusée. `FAILED` et `REVOKED` sont finaux. | Déclencheur de mise à jour |
| Une annulation est `PENDING → FAILED` avec `failure_code = 'CANCELLED'`, signée par un `GESTIONNAIRE` ou un `PROPRIETAIRE`. Un échec système (`GENERATION_FAILED`, `TOLERANCE_EXCEEDED`, `AUTHORIZATION_REVOKED`, `TIMEOUT`) peut être sans auteur. | `CHECK` et déclencheur |
| Une révocation est signée par un `PROPRIETAIRE` actif. | Déclencheur |
| `VALIDATED` exige au moins un destinataire prévu et **exactement une copie par destinataire prévu**. `FAILED` exige qu'il n'existe aucune copie. | `tt.check_distribution_publishable(uuid)` |
| Les destinataires et les copies ne s'ajoutent que pendant `PENDING`. L'association copie–destinataire ne change plus jamais (CA-17). | Déclencheurs ; tables en ajout seul |
| Une copie dérive de la version `PROTECTED` de sa distribution (`dataset_id`, `source_version_id`). | Déclencheur d'insertion de `distribution_copy` |
| Une copie par destinataire **et par distribution**. Une même personne peut recevoir une copie dans une autre distribution. | `UNIQUE (distribution_id, recipient_id)` |
| **Au plus 30 destinataires distincts par jeu** (CdC, OM-2 : « ≤ 30 destinataires par jeu »). La limite compte les comptes distincts de toutes les distributions non `FAILED` du jeu. Elle est définie à un seul endroit, `tt.distribution_max_recipients_per_dataset()`. | Déclencheur de `distribution_recipient`, avec un verrou sur le jeu |

## Sous-clé d'une copie

Aucune sous-clé n'est stockée (SR-CON-05). Une copie conserve tout ce qu'il faut pour la redériver plus tard avec le secret de marquage :
- `organization_id`, `dataset_id` ;
- `source_version_id` : la version `PROTECTED` d'origine ;
- `id`, l'identifiant de la copie ;
- `recipient_id` ;
- `marking_key_version` et `scheme_version`.

## Registre signé (comblé par V16)

Le CdC demande qu'une distribution ne passe à `VALIDATED` **qu'après signature du registre de distribution** (SR-INT-05, SR-NRP-04, cahier conceptuel §4, F3). V14 seule n'exigeait qu'une copie par destinataire prévu.

**Depuis V16** (voir [registre-et-telechargements.md](registre-et-telechargements.md)), `CREATE OR REPLACE` a renforcé deux contrôles :
- `tt.check_distribution_publishable(uuid)` exige en plus, pour chaque copie, une entrée de registre `COPY_ISSUED` **signée**, dont l'instantané correspond toujours à la copie ;
- `tt.guard_distribution_update()` exige, avant `VALIDATED → REVOKED`, une entrée `DISTRIBUTION_REVOKED` **signée**.

Les déclencheurs n'ont pas été recréés.

## Limites connues

- **Destinataires externes** : un destinataire est un compte de l'organisation propriétaire. Les partenaires appartenant à une autre organisation inscrite sont hors périmètre.
- **Téléchargement** : les liens (jeton haché, expiration de 24 h, usages bornés) et le journal des téléchargements, avec le quota contrôlé par comptage, sont dans V16. Voir [registre-et-telechargements.md](registre-et-telechargements.md).
- **Audit** : V14 ne modifie aucune contrainte d'audit. Les noms d'événements de distribution et leur contrainte éventuelle relèvent de l'IAM (V15).
- **Unicité des fichiers** : `storage_ref` est unique dans chaque table, mais pas entre `dataset_version` et `distribution_copy`. Les noms sont des UUID aléatoires, et ce risque est accepté.
