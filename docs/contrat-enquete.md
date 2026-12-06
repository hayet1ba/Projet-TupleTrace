# Contrat de l'enquête (proposition)

Statut : **service, ressource et audit codés et testés** (`InvestigationResource`, `tupletrace-api/.../investigation`), test d'intégration PostgreSQL dans `DistributionValidationIT`. La route reste **fermée (403)** tant que la couche IAM (lot V20 de Cheima) n'émet pas le scope `investigations:run` et n'admet pas la route : voir « Dépendances » en bas.

## Route

`POST /api/investigations/{datasetId}`

| | |
|---|---|
| Rôle | `ENQUETEUR` (`@RolesAllowed("ENQUETEUR")`) **et** permission RBAC `perm:investigations:run`, revérifiée dans la ressource |
| Scope OAuth | `investigations:run`, revérifié dans la ressource |
| MFA récente | non exigée (README : l'enquêteur n'est pas un rôle MFA) |
| Corps | l'extrait suspect brut, `Content-Type: text/csv` (charset accepté), 50 Mio au plus |
| Paramètres | aucun (`?…` → 400) |

Le corps est l'extrait tel qu'il a été trouvé : en-tête obligatoire (noms de colonnes), colonnes dans n'importe quel ordre, lignes dans n'importe quel ordre, sous-ensemble de lignes accepté. Séparateur `,`, décimales `.`.

## Réponses

| Code | Cas |
|---|---|
| 200 | Rapport signé (ci-dessous), **y compris** pour `NO_MARK` et `INDETERMINATE` |
| 400 | Flux interrompu, paramètre de requête |
| 403 | Scope ou rôle absent |
| 404 | Jeu inexistant ou d'une autre organisation |
| 409 | Jeu jamais protégé |
| 413 | Extrait au-delà de 50 Mio |
| 415 | Corps qui n'est pas `text/csv` |
| 422 | Extrait refusé par les bornes du lecteur (ligne > 16 Kio, > 64 colonnes, > 1 M lignes) |
| 429 | Une enquête déjà en cours pour cet enquêteur, ou deux sur le serveur (`Retry-After`) |
| 503 | Clés, stockage ou base indisponibles, incohérence d'intégrité, ou audit impossible (aucun rapport n'est alors rendu) |

Corps d'erreur : problem+json (RFC 9457), sans détail.

## Corps 200

```json
{
  "investigationId": "…",
  "report": {
    "format": "tupletrace-investigation-report/1",
    "investigationId": "…", "organizationId": "…", "datasetId": "…", "investigatorId": "…",
    "createdAt": "2026-12-05T10:00:00Z",
    "extract": { "sha256": "…", "bytes": 12345 },
    "conclusion": "COPY_IDENTIFIED | MARK_RECOGNIZED | INDETERMINATE | NO_MARK",
    "reasons": ["…"],
    "detection": {
      "comparisons": 2, "engineThreshold": 1.0E-6, "correctedThreshold": 5.0E-7,
      "correction": "BONFERRONI", "minimumBits": 20,
      "protections": [{
        "protectionId": "…", "protectedVersionId": "…", "protectedVersionNo": 2, "schemaVersion": 1,
        "schemeVersion": 1, "markingKeyVersion": 1,
        "engineVerdict": "POSITIF", "recognized": true, "reason": "NONE",
        "n": 120, "k": 120, "pValue": 7.5E-37, "log10PValue": -36.1,
        "extractRead": { "rowsRead": 300, "rowsSkipped": 0, "rowsWithRepeatedKey": 0,
                         "keyColumnsPresent": true, "ambiguousHeader": false }
      }]
    },
    "identification": {
      "protectionId": "…", "candidates": 3, "skippedBecause": null,
      "engineVerdict": "IDENTIFIEE", "reason": "NONE", "alpha": 0.001, "threshold": 3.3E-4,
      "cellsRead": 0, "positionsWithVotes": 0, "positionsDecided": 0, "minimumPositions": 16,
      "minorityShare": 0.0, "maximumMinorityShare": 0.15,
      "scores": [{ "copyId": "…", "recipientId": "…", "distributionId": "…",
                   "matches": 40, "pValue": 9.1E-13, "log10PValue": -12.04 }],
      "extractRead": { "…": "…" },
      "copy": {
        "copyId": "…", "recipientId": "…", "recipientUserId": "…", "distributionId": "…",
        "registry": { "sequenceNo": 7, "entryHash": "…", "contentSha256": "…", "signingKeyId": "…",
                      "signatureVerified": true, "corrected": false }
      }
    },
    "seal": {
      "protectionId": "…", "status": "RECOVERED",
      "cellsRead": 9980, "positionsCovered": 2701, "erasedBytes": 61, "correctedErrors": 0,
      "content": { "format": 1, "datasetId": "…", "sealedAt": "2026-12-05T12:00:00Z", "keyId": "…",
                   "signatureVerified": true, "publicKeyMatchesCertificate": true, "datasetMatches": true,
                   "organizationMatches": true, "originalMatches": true, "consistent": true }
    },
    "limits": ["Retrouver la copie d'un destinataire ne prouve pas que cette personne a divulgué les données : …", "…"]
  },
  "signedReport": "<Base64 des octets exacts de report>",
  "reportSha256": "…",
  "signature": { "algorithm": "Ed25519", "keyId": "…", "label": "TupleTrace investigation report v1", "value": "<Base64>" }
}
```

`identification` et `seal` valent `null` quand aucune protection n'est reconnue. `copy` vaut `null` quand aucune copie n'est attribuée.

## Sceau caché (BF-STG-02)

Le sceau est lu pour la protection reconnue seulement si elle en porte un (`scheme_version` 2). Il ne change **pas** la conclusion : il atteste l'origine du jeu, pas le destinataire.

| `seal.status` | Sens |
|---|---|
| `RECOVERED` | Sceau reconstruit et authentifié (AES-GCM). `content` donne ses champs et les vérifications. |
| `INSUFFICIENT_DATA` | Extrait trop petit ou trop abîmé (il faut environ 70 % des lignes). `content` vaut `null`. |
| `NOT_AUTHENTIC` | Un mot a été reconstruit mais ne s'authentifie pas. `content` vaut `null`. |
| `NOT_EXPECTED` | La protection reconnue ne porte pas de sceau (jeu trop petit, ou protégé avant le sceau). |
| `MISSING_KEY_COLUMN`, `AMBIGUOUS_HEADER` | Extrait illisible pour le sceau, comme pour le filigrane. |

**Dans `content` :**
- `keyId` : la clé SEAL de l'organisation (active ou retirée) qui correspond au sceau, ou `null` si aucune ;
- `signatureVerified` : signature vérifiée avec le **certificat** de cette clé ;
- `publicKeyMatchesCertificate` : la clé publique transportée par le sceau est celle du certificat ;
- `datasetMatches`, `organizationMatches`, `originalMatches` : comparaison avec la base (jeu, organisation, SHA-256 de l'original) ;
- `consistent` : tout est vrai.

À afficher à côté des métadonnées du registre (BF-STG-02), par exemple « Sceau vérifié : publié par votre organisation le … ». Si `consistent` vaut `false`, afficher un avertissement.

## Conclusions (les 4 verdicts du README)

| `conclusion` | Quand | `reasons` possibles |
|---|---|---|
| `COPY_IDENTIFIED` | Une seule protection reconnue, une seule copie au-dessus du seuil α/N, entrée du registre signée, signature revérifiée, non corrigée | — |
| `MARK_RECOGNIZED` | Marque reconnue, mais pas d'attribution sûre | `NO_COPY_ISSUED`, `TOO_MANY_CANDIDATES`, `CONFLICTING_VOTES`, `INSUFFICIENT_POSITIONS`, `SEVERAL_PLAUSIBLE`, `NO_CANDIDATE_ABOVE_THRESHOLD`, `REGISTRY_SIGNATURE_NOT_VERIFIED`, `REGISTRY_ENTRY_CORRECTED`, … |
| `NO_MARK` | Chaque protection testée avec au moins 20 bits, aucune reconnue | — |
| `INDETERMINATE` | Tout le reste (SR-INT-14) | `INSUFFICIENT_BITS`, `MISSING_KEY_COLUMN`, `AMBIGUOUS_HEADER`, `NOT_SIGNIFICANT_AFTER_CORRECTION`, `SEVERAL_PROTECTIONS_MATCH` |

Les valeurs `n`, `k`, p-valeur et seuils viennent **toujours** du serveur (SR-INT-10).

## Justification statistique

- **Détection** (par protection) : test binomial unilatéral, H0 = bits au hasard (p = 1/2), seuil 10⁻⁶, n ≥ 20.
- **Comparaisons multiples entre protections** : un jeu protégé k fois donne k tests sur le même extrait ; une protection n'est retenue que si p < 10⁻⁶ / k (Bonferroni), au plus 10 protections testées. Le risque global de fausse reconnaissance reste ≤ 10⁻⁶.
- **Identification** : vote par bit, test binomial par candidat au seuil α/N avec α = 10⁻³ (Bonferroni entre les N ≤ 30 copies), m ≥ 16 positions décidées, part de votes contraires ≤ 0,15 (au-delà : mélange de copies). Voir [qim-empreinte.md](qim-empreinte.md).
- **Traçabilité** : les candidats sont lus dans le **registre signé** (entrées `COPY_ISSUED` de la version protégée), pas seulement dans la table des copies ; la signature Ed25519 de l'entrée identifiée est revérifiée avec le certificat REGISTRY avant toute attribution.

## Dépendances

**Déjà fait (métier) :** `INVESTIGATION_COMPLETED` dans `AuditTrail.Event`, sans migration, puisque aucune contrainte SQL ne ferme l'espace de noms `INVESTIGATION_` et que `tt.append_audit_event` n'a pas de liste blanche. Permission `perm:investigations:run` exigée dans la ressource, en plus du rôle et du scope. Test d'intégration du service sur PostgreSQL : rapport signé vérifié avec le certificat REPORT, audit, isolation entre organisations, extrait temporaire supprimé.

**Lot V20 (IAM, Cheima) :**

1. Scope `investigations:run` accepté par `tt.oauth_interaction` et délivrable à un `ENQUETEUR` qui a la permission.
2. Permission RBAC `investigations:run`, attribuée au rôle `ENQUETEUR`.
3. Admission de la route par l'IAM : `AccountAuthentication.scopeAllows` pour `POST /api/investigations/{uuid}` avec ce scope, `AuthorizationService.allows` (rôle `ENQUETEUR` et permission, pas de MFA récente), et `web.xml` (contrainte sur `/api/investigations/*`, `security-role` `perm:investigations:run`).

**Après V20 (métier) :** attentes d'`OAuthHttpsChecks` pour cette route, et qualification HTTPS de bout en bout.
