import type { RecipientPlan } from '../api/types';

export const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/** Une ligne par destinataire : « identifiant » ou « identifiant,quota » (quota 1 par défaut). Bornes du contrat. */
export function parsePlans(text: string): { plans: RecipientPlan[] } | { error: string } {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 1 || lines.length > 30) return { error: 'Indiquez entre 1 et 30 destinataires.' };
  const plans: RecipientPlan[] = [];
  for (const line of lines) {
    const [id, q = '1', ...rest] = line.split(',').map((x) => x.trim());
    const recipientId = id.toLowerCase();
    const quota = Number(q);
    if (rest.length || !UUID.test(recipientId)) return { error: `Identifiant de destinataire invalide : « ${line} ».` };
    if (!Number.isInteger(quota) || quota < 1 || quota > 10) return { error: 'Le quota doit être un entier de 1 à 10.' };
    if (plans.some((p) => p.recipientId === recipientId)) return { error: 'Un destinataire figure deux fois.' };
    plans.push({ recipientId, quota });
  }
  return { plans };
}

export const FAILURES: Record<string, string> = {
  TOLERANCE_EXCEEDED: 'Marquage refusé : tolérance dépassée.',
  INTEGRITY: 'Contrôle d’intégrité en échec.',
  REFUSED: 'Refusée : un destinataire ou le validateur n’est plus éligible. Préparez une nouvelle distribution.',
  TIMEOUT: 'Délai de validation dépassé.',
  UNAVAILABLE: 'Service indisponible. Réessayez plus tard.',
  OUTCOME_UNKNOWN: 'Résultat inconnu : à vérifier avant toute nouvelle tentative.',
  CANCELLED: 'Annulée.',
};
export const failureText = (code: string) => FAILURES[code] ?? 'Échec de la distribution.';
