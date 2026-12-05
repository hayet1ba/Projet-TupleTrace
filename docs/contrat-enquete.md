# Contrat de l'enquête (proposition)

Statut : **service codé et testé** (`tupletrace-api/.../investigation`), **route pas encore ouverte**. Elle attend l'autorisation côté IAM (scope, rôle, contrainte web.xml, événement d'audit) : voir « Dépendances » en bas.

## Route

`POST /api/investigations/{datasetId}`

| | |
|---|---|
| Rôle | `ENQUETEUR` (proposé : aussi `PROPRIETAIRE`, à arbitrer) |
| Scope OAuth | `investigations:run` (proposé) |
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
    "limits": ["Retrouver la copie d'un destinataire ne prouve pas que cette personne a divulgué les données : …", "…"]
  },
  "signedReport": "<Base64 des octets exacts de report>",
  "reportSha256": "…",
  "signature": { "algorithm": "Ed25519", "keyId": "…", "label": "TupleTrace investigation report v1", "value": "<Base64>" }
}
```

`identification` vaut `null` quand aucune protection n'est reconnue. `copy` vaut `null` quand aucune copie n'est attribuée.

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

## Dépendances (IAM, Chaima)

1. Scope `investigations:run` accepté par `tt.oauth_interaction` (migration de l'IAM).
2. Route `POST /api/investigations/{uuid}` autorisée pour `ENQUETEUR` avec ce scope (contrôle d'accès + `web.xml`).
3. Événement d'audit `INVESTIGATION_COMPLETED` dans `AuditTrail.Event` (et, si l'espace de noms `INVESTIGATION_` est fermé comme `DATASET_`/`DISTRIBUTION_`, dans la contrainte SQL).

Dès que ces trois points sont fusionnés : ressource JAX-RS `InvestigationResource` (`@RolesAllowed("ENQUETEUR")`, revérification du scope), branchement de l'audit, test d'intégration PostgreSQL et attentes d'`OAuthHttpsChecks`.
