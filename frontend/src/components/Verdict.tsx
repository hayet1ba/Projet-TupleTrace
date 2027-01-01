import type { InvestigationResult, Verdict } from '../api/types';
import { sealText } from '../lib/investigation';

export const VERDICTS: Record<Verdict, { label: string; cls: string; icon: string; meaning: string }> = {
  MARK_RECOGNIZED: { label: 'Marque reconnue', cls: 'ok', icon: '✔', meaning: 'La marque du propriétaire a été retrouvée dans l’extrait.' },
  COPY_IDENTIFIED: { label: 'Copie identifiée', cls: 'ok', icon: '✔', meaning: 'L’empreinte correspond à une copie distribuée. C’est un indice technique, pas une preuve de responsabilité.' },
  INDETERMINATE: { label: 'Indéterminé', cls: 'warn', icon: '?', meaning: 'Les données sont insuffisantes ou dégradées : aucune conclusion n’est tirée.' },
  NO_MARK: { label: 'Aucune marque détectée', cls: 'neutral', icon: '–', meaning: 'Aucune marque du propriétaire n’a été trouvée dans l’extrait.' },
};

function Fields({ title, items }: { title: string; items?: [string, string][] }) {
  if (!items?.length) return null;
  return (
    <>
      <h3>{title}</h3>
      <dl>{items.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
    </>
  );
}

export default function VerdictCard({ r }: { r: InvestigationResult }) {
  const v = VERDICTS[r.verdict];
  return (
    <section className={`card verdict ${v.cls}`} aria-live="polite">
      <h2><span aria-hidden="true">{v.icon} </span>{v.label}</h2>
      <p>{v.meaning}</p>
      {r.reason && <p>{r.reason}</p>}
      {r.n !== undefined && (
        <dl>
          <dt>Cellules testées (n)</dt><dd>{r.n}</dd>
          <dt>Concordances (k)</dt><dd>{r.k}</dd>
          <dt>p-valeur</dt><dd>{r.pValue}</dd>
          <dt>Seuil corrigé</dt><dd>{r.threshold}</dd>
        </dl>
      )}
      {r.copy && (
        <dl>
          <dt>Compte destinataire de la copie</dt><dd><code>{r.copy.recipientUserId}</code></dd>
          <dt>Distribution</dt><dd><code>{r.copy.distributionId}</code></dd>
          <dt>Signature du registre</dt><dd>{r.copy.signatureVerified ? 'vérifiée' : 'non vérifiée'}</dd>
        </dl>
      )}
      {r.seal && (
        <p>{sealText(r.seal.status)}{r.seal.consistent === false && ' — attention : le sceau est incohérent avec la base.'}</p>
      )}
      <Fields title="Métadonnées du sceau" items={r.seal?.details} />
      <Fields title="Entrée du registre" items={r.registry} />
      {r.limits && r.limits.length > 0 && (
        <details>
          <summary>Limites de cette analyse</summary>
          <ul>{r.limits.map((l) => <li key={l}>{l}</li>)}</ul>
        </details>
      )}
    </section>
  );
}
