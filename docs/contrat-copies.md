# Contrat REST : copies, liens et téléchargement (lot 3b-3)

Ce contrat décrit les routes du destinataire (BF-FP-04). Il complète [contrat-distribution.md](contrat-distribution.md). Le modèle de données (liens, journal des téléchargements, `tt.consume_download`) est décrit dans [registre-et-telechargements.md](registre-et-telechargements.md).

## Règles communes

- **Accès** : en-tête `Authorization: Bearer <jeton>`, scope `copies:download`, rôle **DESTINATAIRE**.
- **Identité** : l'organisation et le compte viennent du jeton, jamais de la requête.
- **Copie d'autrui** : une copie d'un autre compte ou d'une autre organisation est introuvable (`404`).
- **Paramètres de requête** : aucun n'est accepté (`?…` donne `400`).
- **Cache** : toutes les réponses portent `Cache-Control: no-store`.

## Routes

| Route | Succès |
|---|---|
| `GET /api/copies` | `200`, liste de ses copies |
| `POST /api/copies/{id}/links` | `201`, le lien et son jeton (rendu une seule fois) |
| `GET /api/copies/{id}/download` avec `X-Download-Token` | `200`, le fichier CSV |

### `GET /api/copies`

```json
[{"id": "a31e…", "datasetName": "mesures.csv", "rowCount": 12000, "remainingDownloads": 2}]
```

- `remainingDownloads` est le quota moins les téléchargements réussis, **comptés** dans `tt.copy_download`. Ce n'est jamais un compteur modifiable. Il ne descend jamais sous 0.
- Seules les copies **servables** apparaissent : la distribution est VALIDATED, et le profil destinataire du compte est ACTIVE et non expiré. Une copie révoquée disparaît de la liste.
- Aucun champ interne n'apparaît : ni fichier, ni empreinte, ni version de clé, ni distribution.
- La liste contient au plus 1 000 copies.

### `POST /api/copies/{id}/links`

```json
{"maxUses": 2, "ttlMinutes": 60}
```

| Champ | Règle |
|---|---|
| `maxUses` | 1 à 10 |
| `ttlMinutes` | 1 à 1 440 (24 h au plus, SR-AUT-06) |

Le JSON est strict (comme ailleurs) et le corps fait 1 Kio au plus.

La base vérifie trois choses :
- la distribution est VALIDATED ;
- l'auteur est bien le destinataire, avec un profil actif ;
- le lien tient dans le quota : `max_uses` des liens encore valides + téléchargements faits par les liens expirés + nouveau lien ≤ quota.

Réponse `201` :

```json
{"id": "5c0e…", "token": "<43 caractères base64url>", "maxUses": 2, "expiresAt": "2026-12-02T11:00:00.123456Z"}
```

**Le jeton** :
- c'est 32 octets de `SecureRandom`, écrits en base64url sans remplissage ;
- il n'apparaît **que dans cette réponse** ;
- la base n'en garde que le SHA-256 (des 32 octets) ;
- il n'est jamais journalisé.

### `GET /api/copies/{id}/download`

Le jeton est envoyé dans l'en-tête `X-Download-Token`, **jamais dans l'URL**. Un en-tête répété compte comme absent.

**Étapes, dans cet ordre :**
1. Le jeton (43 caractères base64url canoniques) et l'identifiant sont contrôlés.
2. Lecture seule : on vérifie que la copie est servable pour ce compte et qu'un lien non expiré de cette copie porte ce jeton.
3. **Intégrité, avant toute consommation** : le fichier chiffré est déchiffré une première fois (AES-GCM authentifie chaque segment), et le SHA-256 du contenu doit être égal à `content_sha256` (SR-INT-04). En cas d'échec : `503`. Rien n'est consommé ni envoyé, un journal d'erreur est écrit, et le refus est audité (`COPY_DOWNLOAD_REFUSED`, cible = la copie) dans sa propre transaction.
4. **Une transaction** : `tt.consume_download`, qui décide sous verrou (quota compté, usages du lien, état, compte), puis l'audit `COPY_DOWNLOADED`. Les deux sont écrits, ou aucun.
5. **Après la validation** de cette transaction seulement, le fichier est envoyé. C'est une seconde lecture, authentifiée et hachée à nouveau : si le fichier a changé entre-temps, l'envoi est interrompu.

**En-têtes du succès :**
- `Content-Type: text/csv; charset=utf-8` ;
- `Content-Disposition: attachment; filename="copie-tupletrace.csv"` ;
- `Cache-Control: no-store` ;
- `X-Content-Type-Options: nosniff`.

**Ce qui est envoyé** : seul le fichier de `tt.distribution_copy.storage_ref` est lu, **jamais celui d'une version du jeu, donc jamais l'original**.

**Chiffrement des copies** : chaque fichier de copie est chiffré et lié à `ObjectId(organisation, jeu, id_copie)`. La génération des copies (lot 3b-2) doit utiliser cette même identité.

## Refus

**Téléchargement** : tout refus donne un `404` uniforme, sans motif. Sont concernés :
- un jeton absent, mal formé, faux ou expiré ;
- un lien épuisé, ou un quota atteint ;
- la copie d'un autre compte ou d'une autre organisation ;
- une distribution révoquée, ou un profil révoqué.

Chacun écrit `COPY_DOWNLOAD_REFUSED` dans **sa propre transaction**. La cible est la copie si elle appartient à l'organisation de l'appelant, et `null` sinon. Un refus ne consomme rien.

**Autres codes** :

| Code | Cas |
|---|---|
| `400` | Corps vide, JSON invalide, champ inconnu ou manquant, mauvais type ; paramètre d'URL. |
| `403` | Mauvais scope ou rôle (avant la ressource). |
| `404` | Lien : copie inconnue, d'un autre compte ou d'une autre organisation. Téléchargement : tout refus. |
| `409` | Lien : quota réservé dépassé, distribution non VALIDATED, profil révoqué ou expiré. |
| `413` / `415` | Corps trop gros, ou corps qui n'est pas `application/json`. |
| `422` | `maxUses` ou `ttlMinutes` hors bornes. |
| `503` | Base ou stockage indisponible ; copie illisible ou altérée (`Retry-After`). |

## Audit (V15)

| Action | Événement | Cible | Transaction |
|---|---|---|---|
| Création d'un lien | `DOWNLOAD_LINK_CREATED` | la copie | celle du lien |
| Téléchargement réussi | `COPY_DOWNLOADED` | la copie | celle de `consume_download` |
| Téléchargement refusé (404) | `COPY_DOWNLOAD_REFUSED` | la copie de l'organisation, sinon `null` | la sienne |
| Copie illisible ou altérée (503) | `COPY_DOWNLOAD_REFUSED` | la copie | la sienne |

## Configuration

Le stockage utilise les mêmes variables que les jeux : `TT_KEY_DIR` (`datasets.p12`), `TT_DATASET_KEYSTORE_PASSWORD` et `TT_DATASET_DIR`. Il est assemblé au premier téléchargement : si une variable manque, on obtient `503` sur cette seule route.
