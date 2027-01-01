import type { InvestigationResult, Verdict } from '../api/types';

const VERDICT_CODES: readonly Verdict[] = ['MARK_RECOGNIZED', 'COPY_IDENTIFIED', 'INDETERMINATE', 'NO_MARK'];

/** Explications des codes de raison (docs/contrat-enquete.md). Un code inconnu reste affiché tel quel, sans interprétation. */
export const REASONS: Record<string, string> = {
  NO_COPY_ISSUED: 'Aucune copie n’a été émise pour cette version du jeu.',
  TOO_MANY_CANDIDATES: 'Trop de copies candidates pour attribuer l’extrait.',
  CONFLICTING_VOTES: 'Les indices se contredisent (mélange possible de copies).',
  INSUFFICIENT_POSITIONS: 'Trop peu de positions exploitables dans l’extrait.',
  SEVERAL_PLAUSIBLE: 'Plusieurs copies restent plausibles.',
  NO_CANDIDATE_ABOVE_THRESHOLD: 'Aucune copie ne dépasse le seuil statistique.',
  REGISTRY_SIGNATURE_NOT_VERIFIED: 'La signature du registre n’a pas pu être vérifiée.',
  REGISTRY_ENTRY_CORRECTED: 'L’entrée du registre a été corrigée : attribution refusée.',
  INSUFFICIENT_BITS: 'L’extrait contient trop peu de bits pour conclure.',
  MISSING_KEY_COLUMN: 'La colonne clé est absente de l’extrait.',
  AMBIGUOUS_HEADER: 'L’en-tête de l’extrait est ambigu.',
  NOT_SIGNIFICANT_AFTER_CORRECTION: 'Résultat non significatif après correction des comparaisons multiples.',
  SEVERAL_PROTECTIONS_MATCH: 'Plusieurs protections correspondent à l’extrait.',
};
export const reasonText = (code: string): string => REASONS[code] ?? `Raison : ${code}`;

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);
const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);

/** Transforme les champs connus d'un objet du rapport en paires « libellé, valeur » ; un champ absent est ignoré. */
function rows(o: Record<string, unknown> | undefined, labels: Record<string, string>): [string, string][] {
  return Object.entries(labels).flatMap(([key, label]): [string, string][] => {
    const v = o?.[key];
    if (typeof v === 'boolean') return [[label, v ? 'oui' : 'non']];
    return typeof v === 'string' || typeof v === 'number' ? [[label, String(v)]] : [];
  });
}
const SEAL_FIELDS = {
  sealedAt: 'Scellé le', datasetId: 'Jeu inscrit dans le sceau', keyId: 'Clé du sceau',
  signatureVerified: 'Signature vérifiée', publicKeyMatchesCertificate: 'Clé conforme au certificat',
  datasetMatches: 'Même jeu que la base', organizationMatches: 'Même organisation', originalMatches: 'Même original (SHA-256)',
};
const REGISTRY_FIELDS = {
  sequenceNo: 'Numéro d’entrée', entryHash: 'Empreinte de l’entrée', contentSha256: 'SHA-256 du contenu',
  signingKeyId: 'Clé de signature', corrected: 'Entrée corrigée',
};

/**
 * Lit la réponse 200 de POST /api/investigations/{id}. Tolérant : un champ absent ou inattendu ne fait jamais planter
 * l'écran, et une conclusion inconnue devient INDETERMINATE (jamais un verdict positif par défaut).
 */
export function parseInvestigation(body: unknown): InvestigationResult {
  const root = isObj(body) ? body : {};
  const report = isObj(root.report) ? root.report : {};
  const conclusion = str(report.conclusion);
  const verdict = VERDICT_CODES.find((v) => v === conclusion) ?? 'INDETERMINATE';
  const reasons = strings(report.reasons);

  const detection = isObj(report.detection) ? report.detection : {};
  const protections = Array.isArray(detection.protections) ? detection.protections.filter(isObj) : [];
  const shown = protections.find((p) => p.recognized === true) ?? protections[0];

  const identification = isObj(report.identification) ? report.identification : undefined;
  const copyRaw = identification && isObj(identification.copy) ? identification.copy : undefined;
  const registry = copyRaw && isObj(copyRaw.registry) ? copyRaw.registry : {};
  const copy = copyRaw && str(copyRaw.recipientUserId) && str(copyRaw.distributionId)
    ? { recipientUserId: copyRaw.recipientUserId as string, distributionId: copyRaw.distributionId as string, signatureVerified: registry.signatureVerified === true }
    : undefined;

  const sealRaw = isObj(report.seal) ? report.seal : undefined;
  const sealContent = sealRaw && isObj(sealRaw.content) ? sealRaw.content : undefined;
  const seal = sealRaw && str(sealRaw.status)
    ? { status: sealRaw.status as string, consistent: sealContent && typeof sealContent.consistent === 'boolean' ? sealContent.consistent : null, details: rows(sealContent, SEAL_FIELDS) }
    : undefined;

  return {
    id: str(root.investigationId) ?? 'inconnu',
    verdict,
    reason: reasons.map(reasonText).join(' ') || '',
    reasons,
    n: num(shown?.n), k: num(shown?.k), pValue: num(shown?.pValue),
    threshold: num(detection.correctedThreshold),
    copy, seal,
    registry: copy ? rows(registry, REGISTRY_FIELDS) : [],
    limits: strings(report.limits),
    signed: body,
  };
}

/** Nom de fichier sûr pour l'export du rapport signé. */
export const reportFileName = (id: string): string => `rapport-enquete-${id.replace(/[^A-Za-z0-9-]/g, '').slice(0, 40) || 'rapport'}.json`;

/** Contenu exporté : la réponse complète du serveur (le champ signedReport permet la vérification hors de TupleTrace). */
export const reportJson = (r: InvestigationResult): string => JSON.stringify(r.signed ?? {}, null, 2);

const SEAL_LABELS: Record<string, string> = {
  RECOVERED: 'Sceau reconstruit et authentifié',
  INSUFFICIENT_DATA: 'Extrait trop petit ou trop abîmé pour lire le sceau',
  NOT_AUTHENTIC: 'Sceau non authentique',
  NOT_EXPECTED: 'Aucun sceau attendu pour cette protection',
  MISSING_KEY_COLUMN: 'Colonne clé absente : sceau illisible',
  AMBIGUOUS_HEADER: 'En-tête ambigu : sceau illisible',
};
export const sealText = (status: string): string => SEAL_LABELS[status] ?? `Sceau : ${status}`;
