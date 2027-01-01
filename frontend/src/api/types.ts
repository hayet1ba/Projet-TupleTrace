// Contrats TypeScript du recueil (§3). À aligner avec le backend de Cheima.
export type Role = 'owner' | 'manager' | 'recipient' | 'investigator' | 'admin' | 'auditor';

export interface SessionUser {
  id: string;
  displayName: string;
  /** Un compte peut cumuler plusieurs rôles (seul ADMINISTRATEUR est exclusif, cf. V1). */
  roles: Role[];
  /** Fin de validité du jeton (ms). Pas de refresh côté API : après 15 min, nouvelle connexion. */
  expiresAt?: number;
  /** Date de la dernière preuve TOTP (claim auth_time), pour la ré-authentification ≤ 5 min. */
  strongAuthAt?: number;
  /** Permissions effectives du profil (GET /api/auth/me). Absentes d'un serveur plus ancien : alors seuls les rôles décident de l'affichage. */
  permissions?: string[];
}

export type DatasetStatus = 'IMPORTED' | 'PROTECTED' | 'FAILED';
/** Rapport de qualité d'une protection (BF-WM-02). Jamais de min/max : ce sont de vraies valeurs de lignes. */
export interface QualityColumn {
  attributeId: number; name: string; values: number; markedCells: number; changedCells: number;
  maxAbsoluteError: number | null; meanAbsoluteError: number | null;
  meanBefore: number | null; meanAfter: number | null; varianceBefore: number | null; varianceAfter: number | null;
}
export interface Protection {
  gamma: number;
  quality: { tuples: number; selectedRows: number; watermarkRows: number; markedCells: number; skippedNullCells: number; columns: QualityColumn[] };
}
/** docs/contrat-import-datasets.md et docs/contrat-protection-datasets.md : `protection` seulement sur le détail et la protection. */
export interface Dataset {
  id: string;
  name: string;
  version: number;
  rows: number;
  status: DatasetStatus;
  protection?: Protection | null;
}

/** Opérations livrées par POST /api/iam/admin/{action} (docs : catalogue IAM). Aucune liste ni réactivation. */
export type AdminAction = 'invite' | 'grant' | 'remove' | 'suspend' | 'revoke';
export type ManageableRole = 'GESTIONNAIRE' | 'DESTINATAIRE' | 'ENQUETEUR';

export type DistributionState = 'PENDING' | 'VALIDATED' | 'FAILED' | 'REVOKED';

/** Les 4 statuts de verdict imposés (BF-INV-04). */
export type Verdict = 'MARK_RECOGNIZED' | 'COPY_IDENTIFIED' | 'INDETERMINATE' | 'NO_MARK';

/** RFC 9457 */
export interface ProblemDetails {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  traceId?: string;
}

export interface ColumnConfig { name: string; tolerance: number }
/** docs/contrat-distribution.md : résumé (liste). */
export interface Distribution {
  id: string; datasetId: string; datasetName: string; state: DistributionState;
  failureCode: string | null; recipientCount: number; preparedBy: string;
}
export interface DistributionDetail extends Distribution {
  recipients: { recipientId: string; userId: string; email: string; quota: number }[];
  validation: { running: boolean; lastFailure: string | null } | null;
}
export interface RecipientPlan { recipientId: string; quota: number }
export interface Recipient {
  id: string; userId: string; email: string; purpose: string; validUntil: string; status: string;
}
/** docs/contrat-copies.md : seules les copies servables sont listées. */
export interface MyCopy { id: string; datasetName: string; rowCount: number; remainingDownloads: number }
/** Le jeton n'est rendu qu'une fois : mémoire uniquement. */
export interface DownloadLink { id: string; token: string; maxUses: number; expiresAt: string }
/** Les valeurs n, k, p, seuil viennent TOUJOURS du serveur (SR-INT-10). */
export interface InvestigationResult {
  id: string; verdict: Verdict; reason: string; n?: number; k?: number; pValue?: number; threshold?: number;
  /** Codes de raison du rapport (docs/contrat-enquete.md). */
  reasons?: string[];
  /** Copie attribuée : seulement pour COPY_IDENTIFIED. Un indice technique, pas une preuve de responsabilité. */
  copy?: { recipientUserId: string; distributionId: string; signatureVerified: boolean };
  seal?: { status: string; consistent: boolean | null; details: [string, string][] };
  /** Entrée du registre signé de la copie attribuée, à comparer au sceau (BF-STG-02). */
  registry?: [string, string][];
  limits?: string[];
  /** Réponse complète du serveur (rapport + signature) : gardée en mémoire pour l'export, jamais stockée. */
  signed?: unknown;
}
/** GET /api/audit : ni acteur ni empreinte ne sont exposés par le serveur. */
export interface AuditEvent { position: number; occurredAt: string; event: string; traceId: string }
