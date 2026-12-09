import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { errorMessage } from '../api/client';
import { getDataset, protectDataset } from '../api/services';
import type { Dataset } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { ScopePrompt } from '../components/RequireScope';
import { Status } from '../components/State';
import { useAsync } from '../lib/useAsync';
import { DATASET_LABEL } from './Datasets';

const num = (n: number | null | undefined) => (n === null || n === undefined ? '—' : String(Math.round(n * 1e4) / 1e4));

function QualityReport({ d }: { d: Dataset }) {
  const q = d.protection?.quality;
  if (!d.protection || !q) return null;
  return (
    <div>
      <h2>Rapport de qualité</h2>
      <p>Paramètre γ : {d.protection.gamma} · {q.tuples} lignes · {q.watermarkRows} lignes filigranées · {q.markedCells} cellules marquées{q.skippedNullCells > 0 ? ` · ${q.skippedNullCells} vides ignorées` : ''}</p>
      <div className="scroll">
        <table>
          <caption className="sr">Impact du marquage par colonne</caption>
          <thead><tr><th>Colonne</th><th>Cellules marquées</th><th>Modifiées</th><th>Écart max</th><th>Écart moyen</th><th>Moyenne avant → après</th><th>Variance avant → après</th></tr></thead>
          <tbody>{q.columns.map((c) => (
            <tr key={c.attributeId}><th scope="row">{c.name}</th><td>{c.markedCells}</td><td>{c.changedCells}</td>
              <td>{num(c.maxAbsoluteError)}</td><td>{num(c.meanAbsoluteError)}</td>
              <td>{num(c.meanBefore)} → {num(c.meanAfter)}</td><td>{num(c.varianceBefore)} → {num(c.varianceAfter)}</td></tr>
          ))}</tbody>
        </table>
      </div>
    </div>
  );
}

/**
 * Un jeton porte UN scope. Consulter demande datasets:read, protéger demande datasets:protect : la protection se
 * fait donc après une autorisation dédiée (mot de passe + second facteur), sur un écran de confirmation qui n'a plus
 * besoin de lire le jeu (la réponse 201 renvoie le jeu protégé et son rapport).
 */
export default function DatasetDetail() {
  const { hasScope } = useAuth();
  if (hasScope('datasets:read')) return <DatasetView />;
  if (hasScope('datasets:protect')) return <ProtectPanel />;
  return <section><h1>Jeu de données</h1><ScopePrompt scope="datasets:read" /></section>;
}

function DatasetView() {
  const { id = '' } = useParams();
  const { data, error, loading, reload } = useAsync(() => getDataset(id));
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const { hasScope, startLogin } = useAuth();

  async function protect() {
    setMsg(null); setBusy(true);
    try {
      // Pas de jeton datasets:protect : autorisation dédiée, puis retour sur cette page (écran de confirmation).
      if (!hasScope('datasets:protect')) return await startLogin(['datasets:protect'], `/datasets/${id}`);
      await protectDataset(id); reload();
    } catch (e) { setMsg(errorMessage(e)); }
    finally { setBusy(false); }
  }
  return (
    <section>
      <h1>{data?.name ?? 'Jeu de données'}</h1>
      <p><Link to="/datasets">Retour à mes jeux de données</Link></p>
      <Status loading={loading} error={error} onRetry={reload} />
      {data && (
        <div className="card">
          <p>Version {data.version} · {data.rows} lignes · Statut : <strong>{DATASET_LABEL[data.status]}</strong></p>
          <p>Identifiant du jeu (à communiquer au gestionnaire) : <code>{data.id}</code></p>
          {data.status === 'IMPORTED' && (
            <>
              <p>La protection insère le filigrane. Elle demande une autorisation dédiée avec votre second facteur : vous serez redirigé, puis ramené ici pour confirmer.</p>
              <button disabled={busy} onClick={() => void protect()}>{busy ? 'Protection en cours…' : 'Protéger'}</button>
            </>
          )}
          {data.status === 'PROTECTED' && <p>Ce jeu est protégé. Vous pouvez préparer une distribution.</p>}
          {data.status === 'FAILED' && <p>La protection de ce jeu a échoué de façon définitive : réimportez le fichier.</p>}
          {msg && <p className="error" role="alert">{msg}</p>}
          <QualityReport d={data} />
        </div>
      )}
    </section>
  );
}

function ProtectPanel() {
  const { id = '' } = useParams();
  const [result, setResult] = useState<Dataset | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function confirm() {
    setMsg(null); setBusy(true);
    try { setResult(await protectDataset(id)); }
    catch (e) { setMsg(errorMessage(e)); }
    finally { setBusy(false); }
  }
  if (result) {
    return (
      <section>
        <h1>{result.name}</h1>
        <div className="card">
          <p role="status">Jeu protégé : version {result.version}, {result.rows} lignes.</p>
          <QualityReport d={result} />
          <Link to="/datasets">Retour à mes jeux de données</Link>
        </div>
      </section>
    );
  }
  return (
    <section>
      <h1>Protéger ce jeu</h1>
      <div className="card">
        <p>Confirmez la protection du jeu. Un jeu ne se protège qu’une fois et l’opération est définitive.</p>
        {msg && <p className="error" role="alert">{msg}</p>}
        <button type="button" disabled={busy} onClick={() => void confirm()}>{busy ? 'Protection en cours…' : 'Confirmer la protection'}</button>
      </div>
    </section>
  );
}
