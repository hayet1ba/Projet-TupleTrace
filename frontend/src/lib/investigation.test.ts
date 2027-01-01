import { describe, expect, it } from 'vitest';
import { parseInvestigation, reasonText, reportFileName, reportJson, sealText } from './investigation';

const identified = {
  investigationId: '11111111-2222-4333-8444-555555555555',
  report: {
    conclusion: 'COPY_IDENTIFIED',
    reasons: [],
    detection: {
      correctedThreshold: 5e-7,
      protections: [
        { recognized: false, n: 30, k: 15, pValue: 0.5 },
        { recognized: true, n: 120, k: 120, pValue: 7.5e-37 },
      ],
    },
    identification: {
      copy: { recipientUserId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', distributionId: 'bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee', registry: { signatureVerified: true } },
    },
    seal: { status: 'RECOVERED', content: { consistent: true } },
    limits: ['Retrouver la copie ne prouve pas la divulgation.'],
  },
  signedReport: 'QUJD',
  signature: { value: 'c2ln' },
};

describe('lecture de la réponse d’enquête', () => {
  it('copie identifiée : verdict, valeurs de la protection reconnue, copie, sceau et limites', () => {
    const r = parseInvestigation(identified);
    expect(r.id).toBe('11111111-2222-4333-8444-555555555555');
    expect(r.verdict).toBe('COPY_IDENTIFIED');
    expect([r.n, r.k, r.pValue, r.threshold]).toEqual([120, 120, 7.5e-37, 5e-7]);
    expect(r.copy).toEqual({ recipientUserId: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', distributionId: 'bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee', signatureVerified: true });
    expect(r.seal).toMatchObject({ status: 'RECOVERED', consistent: true });
    expect(r.limits).toHaveLength(1);
  });

  it('une conclusion inconnue ou absente devient INDETERMINATE, jamais un verdict positif', () => {
    expect(parseInvestigation({ report: { conclusion: 'GUILTY' } }).verdict).toBe('INDETERMINATE');
    expect(parseInvestigation({}).verdict).toBe('INDETERMINATE');
    expect(parseInvestigation(null).verdict).toBe('INDETERMINATE');
    expect(parseInvestigation('texte').verdict).toBe('INDETERMINATE');
  });

  it('champs absents : aucun plantage, pas de copie ni de sceau', () => {
    const r = parseInvestigation({ investigationId: 'x', report: { conclusion: 'NO_MARK', identification: null, seal: null, detection: {} } });
    expect(r.verdict).toBe('NO_MARK');
    expect(r.copy).toBeUndefined();
    expect(r.seal).toBeUndefined();
    expect(r.n).toBeUndefined();
  });

  it('copie incomplète : pas d’attribution affichée', () => {
    const r = parseInvestigation({ report: { conclusion: 'MARK_RECOGNIZED', identification: { copy: { recipientUserId: 'a' } } } });
    expect(r.copy).toBeUndefined();
  });

  it('raisons : texte français pour les codes connus, code brut pour les autres', () => {
    expect(parseInvestigation({ report: { conclusion: 'INDETERMINATE', reasons: ['INSUFFICIENT_BITS'] } }).reason).toBe(reasonText('INSUFFICIENT_BITS'));
    expect(reasonText('CODE_FUTUR')).toBe('Raison : CODE_FUTUR');
    expect(sealText('NOT_AUTHENTIC')).toMatch(/non authentique/i);
  });

  it('export : la réponse complète du serveur, nom de fichier assaini', () => {
    const r = parseInvestigation(identified);
    expect(JSON.parse(reportJson(r)).signedReport).toBe('QUJD');
    expect(reportFileName('../../x y')).toBe('rapport-enquete-xy.json');
    expect(reportFileName('')).toBe('rapport-enquete-rapport.json');
  });
});
