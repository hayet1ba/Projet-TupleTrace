// Une seule couche d'accès : mocks si VITE_USE_MOCKS=true, vraies routes du recueil (§3) sinon.
import { buildImportConfig } from '../lib/importConfig';
import { parseInvestigation } from '../lib/investigation';
import type { AdminAction, AuditEvent, ColumnConfig, Dataset, Distribution, DistributionDetail, DownloadLink, InvestigationResult, ManageableRole, MyCopy, Recipient, RecipientPlan } from './types';
import { ApiError, api, apiBlob } from './client';
import { MOCK_DATASETS, USE_MOCKS, USE_MOCK_AUTH } from '../mocks/data';
import type { CsvDraft } from '../lib/csv';

const ok = <T,>(v: T) => Promise.resolve(structuredClone(v));
// Hors mode simulé, aucune donnée de démonstration ne doit subsister dans le build (voir scripts/check-pwa.mjs --no-mocks).
let datasets: Dataset[] = USE_MOCKS ? [...MOCK_DATASETS] : [];
let distributions: Distribution[] = [];
let seq = 100;

export const listDatasets = (): Promise<Dataset[]> => USE_MOCKS ? ok(datasets) : api('/datasets');
export const getDataset = async (id: string): Promise<Dataset> => {
  if (!USE_MOCKS) return api(`/datasets/${encodeURIComponent(id)}`);
  const found = datasets.find((d) => d.id === id);
  if (!found) throw new ApiError('not_found', 404, 'Ressource introuvable.');
  return ok(found);
};

export async function createDataset(draft: CsvDraft, pk: string, columns: ColumnConfig[]): Promise<Dataset> {
  if (USE_MOCKS) {
    const d: Dataset = { id: `mock-${++seq}`, name: draft.file.name, version: 1, rows: draft.sampleRows, status: 'IMPORTED' };
    datasets = [d, ...datasets];
    return ok(d);
  }
  const fd = new FormData();
  // Contrat : `config` AVANT `file` (le serveur lit la config en premier).
  fd.append('config', JSON.stringify(buildImportConfig(draft, pk, columns)));
  fd.append('file', draft.file);
  return api('/datasets', { method: 'POST', body: fd });
}

export async function protectDataset(id: string): Promise<Dataset> {
  if (USE_MOCKS) { datasets = datasets.map((d) => d.id === id ? { ...d, status: 'PROTECTED' } : d); return getDataset(id); }
  // Corps vide = valeurs par défaut (gamma 5). Réponse 201 avec le rapport de qualité.
  return api(`/datasets/${id}/protect`, { method: 'POST' });
}

/** Activation d'un compte invité (24 h) ou réinitialisation (15 min) : routes publiques, corps {token, password} exactement. */
export async function redeemAccess(kind: 'activate' | 'reset', token: string, password: string): Promise<void> {
  if (USE_MOCKS) return;
  await api(`/iam/access/${kind}`, { method: 'POST', body: JSON.stringify({ token, password }) });
}

/** Réponse 202 uniforme, que l'adresse existe ou non. */
export async function requestReset(email: string): Promise<void> {
  if (USE_MOCKS) return;
  await api('/iam/access/request-reset', { method: 'POST', body: JSON.stringify({ email }) });
}

/** Renouvelle les codes de secours (scope iam:recovery). Ils ne sont rendus qu'une fois : mémoire uniquement. */
export async function generateRecoveryCodes(otp: string): Promise<string[]> {
  if (USE_MOCK_AUTH) return ['code-simule-1', 'code-simule-2'];
  return (await api<{ codes: string[] }>('/iam/recovery', { method: 'POST', body: JSON.stringify({ otp }) })).codes;
}

export const listDistributions = (): Promise<Distribution[]> => USE_MOCKS ? ok(distributions) : api('/distributions');

const mockDetail = (id: string): Promise<DistributionDetail> => {
  const d = distributions.find((x) => x.id === id)!;
  return ok({ ...d, recipients: [], validation: d.state === 'PENDING' ? { running: false, lastFailure: null } : null });
};
const distributionPath = (id: string) => `/distributions/${encodeURIComponent(id)}`;

export const getDistribution = (id: string): Promise<DistributionDetail> => USE_MOCKS ? mockDetail(id) : api(distributionPath(id));

export async function prepareDistribution(datasetId: string, recipients: RecipientPlan[], userId: string): Promise<Distribution> {
  if (USE_MOCKS) {
    const name = datasets.find((d) => d.id === datasetId)?.name ?? datasetId;
    const d: Distribution = { id: `dist-${++seq}`, datasetId, datasetName: name, state: 'PENDING', failureCode: null, recipientCount: recipients.length, preparedBy: userId };
    distributions = [d, ...distributions];
    return ok(d);
  }
  return api('/distributions', { method: 'POST', body: JSON.stringify({ datasetId, recipients }) });
}

/** 202 : la validation continue en arrière-plan, suivre `validation.running`. */
export async function validateDistribution(id: string): Promise<DistributionDetail> {
  if (USE_MOCKS) {
    distributions = distributions.map((d) => d.id === id ? { ...d, state: 'VALIDATED' } : d);
    return mockDetail(id);
  }
  return api(`${distributionPath(id)}/validate`, { method: 'POST' });
}

export async function revokeDistribution(id: string): Promise<DistributionDetail> {
  if (USE_MOCKS) {
    distributions = distributions.map((d) => d.id === id ? { ...d, state: 'REVOKED' } : d);
    return mockDetail(id);
  }
  return api(`${distributionPath(id)}/revoke`, { method: 'POST' });
}

/** POST /api/distributions/{id}/cancel : abandon d'une distribution encore en attente (200 + détail). */
export async function cancelDistribution(id: string): Promise<DistributionDetail> {
  if (USE_MOCKS) {
    distributions = distributions.filter((d) => d.id !== id);
    return ok({ id, datasetId: '', datasetName: '', state: 'REVOKED', recipients: [] } as unknown as DistributionDetail);
  }
  return api(`${distributionPath(id)}/cancel`, { method: 'POST' });
}

let recipientProfiles: Recipient[] = [];
export const listRecipients = (): Promise<Recipient[]> => USE_MOCKS ? ok(recipientProfiles) : api('/recipients');
export async function registerRecipient(userId: string, purpose: string, validUntil: string): Promise<Recipient> {
  if (USE_MOCKS) {
    const r: Recipient = { id: `rec-${++seq}`, userId, email: 'destinataire@demo.local', purpose, validUntil, status: 'ACTIVE' };
    recipientProfiles = [r, ...recipientProfiles];
    return ok(r);
  }
  return api('/recipients', { method: 'POST', body: JSON.stringify({ userId, purpose, validUntil }) });
}

/** POST /api/recipients/{id}/revoke : révoque l'inscription (200 + destinataire). */
export async function revokeRecipient(id: string): Promise<Recipient> {
  if (USE_MOCKS) {
    recipientProfiles = recipientProfiles.map((r) => r.id === id ? { ...r, status: 'REVOKED' } : r);
    return ok(recipientProfiles.find((r) => r.id === id) as Recipient);
  }
  return api(`/recipients/${encodeURIComponent(id)}/revoke`, { method: 'POST' });
}

export const listCopies = (): Promise<MyCopy[]> => USE_MOCKS
  ? ok([{ id: 'copy-demo', datasetName: 'mesures_capteurs_demo.csv', rowCount: 10000, remainingDownloads: 2 }])
  : api('/copies');

/** Lien à usage unique et de courte durée (5 min). */
export const createDownloadLink = (copyId: string): Promise<DownloadLink> => USE_MOCKS
  ? ok({ id: 'link-demo', token: 'jeton-simule', maxUses: 1, expiresAt: new Date(Date.now() + 5 * 60_000).toISOString() })
  : api(`/copies/${encodeURIComponent(copyId)}/links`, { method: 'POST', body: JSON.stringify({ maxUses: 1, ttlMinutes: 5 }) });

/** Le jeton voyage dans un en-tête, jamais dans l'URL. */
export const downloadCopy = async (copyId: string, token: string): Promise<Blob> => USE_MOCKS
  ? new Blob(['COPIE SIMULÉE : aucune donnée réelle\n'], { type: 'text/csv' })
  : apiBlob(`/copies/${encodeURIComponent(copyId)}/download`, { 'X-Download-Token': token });

/**
 * POST /api/investigations/{datasetId}, corps text/csv (docs/contrat-enquete.md). Scope investigations:run, rôle ENQUETEUR.
 * Le client n'envoie que l'extrait : toutes les valeurs du verdict viennent du serveur (SR-INT-10).
 */
export async function submitInvestigation(datasetId: string, file: File): Promise<InvestigationResult> {
  if (USE_MOCKS) {
    return ok({ id: 'inv-demo', verdict: 'INDETERMINATE', reason: 'Résultat simulé : extrait trop petit pour conclure.' } as InvestigationResult);
  }
  const body = await api<unknown>(`/investigations/${encodeURIComponent(datasetId)}`, {
    method: 'POST', headers: { 'Content-Type': 'text/csv' }, body: file,
  });
  return parseInvestigation(body);
}

/**
 * POST /api/iam/admin/{action} (scope iam:admin, preuve TOTP de 5 min). Corps : chaînes seulement.
 * invite {email, role} ; grant/remove {user, role} ; suspend/revoke {user}. 204 sans corps.
 * Pas de liste de comptes côté serveur : on agit sur l'identifiant communiqué par la personne.
 */
export async function adminAction(action: AdminAction, p: { email?: string; user?: string; role?: ManageableRole }): Promise<void> {
  if (USE_MOCKS) return;
  const body = action === 'invite' ? { email: p.email, role: p.role }
    : action === 'grant' || action === 'remove' ? { user: p.user, role: p.role } : { user: p.user };
  await api(`/iam/admin/${action}`, { method: 'POST', body: JSON.stringify(body) });
}
export const AUDIT_PAGE = 50;
/** `after` : position du dernier événement déjà vu (0 pour le début). */
export const listAudit = (after = 0): Promise<AuditEvent[]> => USE_MOCKS
  ? ok(after > 0 ? [] : [{ position: 1, occurredAt: '2026-11-22T10:00:00Z', event: 'DATASET_IMPORTED', traceId: '00000000-0000-4000-8000-000000000001' }])
  : api(`/audit?after=${after}&limit=${AUDIT_PAGE}`);
