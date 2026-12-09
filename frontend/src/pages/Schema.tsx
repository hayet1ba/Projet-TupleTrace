import { useState } from 'react';
import { Link, Navigate } from 'react-router-dom';
import { errorMessage } from '../api/client';
import { createDataset } from '../api/services';
import type { Dataset } from '../api/types';
import { getDraft, setDraft } from '../lib/csv';
import { toleranceError } from '../lib/importConfig';

const fmt = (n?: number) => (n === undefined ? '' : String(Math.round(n * 1e4) / 1e4));

export default function Schema() {
  const draft = getDraft();
  const [marked, setMarked] = useState<Record<string, boolean>>({});
  const [tol, setTol] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<Dataset | null>(null);
  const [busy, setBusy] = useState(false);
  if (created) {
    return (
      <section>
        <h1>Jeu importé</h1>
        <p role="status">« {created.name} » est importé ({created.rows} lignes, statut {created.status === 'IMPORTED' ? 'importé' : created.status}).</p>
        <p>Pour le consulter ou le protéger, le serveur demandera une autorisation dédiée. <Link to="/datasets">Voir mes jeux de données</Link></p>
      </section>
    );
  }
  if (!draft || !draft.pk) return <Navigate to="/datasets/import" replace />;

  const isForbidden = (name: string, f: boolean) => f || name === draft.pk;

  async function save() {
    const cols = draft!.columns.filter((c) => marked[c.name]);
    if (!cols.length) return setError('Choisissez au moins une colonne à marquer.');
    for (const c of cols) {
      const msg = toleranceError(c.name, Number((tol[c.name] ?? '').replace(',', '.')), c.scale ?? 0);
      if (msg) return setError(msg);
    }
    setError(null); setBusy(true);
    try {
      const d = await createDataset(draft!, draft!.pk!, cols.map((c) => ({ name: c.name, tolerance: Number((tol[c.name] ?? '').replace(',', '.')) })));
      setDraft(null);
      setCreated(d);
    } catch (e) { setError(errorMessage(e)); }
    finally { setBusy(false); }
  }

  return (
    <section>
      <h1>Colonnes et tolérances</h1>
      <p>Clé stable : <strong>{draft.pk}</strong>. Seules les colonnes numériques avec une tolérance peuvent être marquées.</p>
      <div className="scroll">
        <table>
          <caption className="sr">Profil des colonnes</caption>
          <thead><tr><th>Colonne</th><th>Type</th><th>Min</th><th>Max</th><th>Moyenne</th><th>Marquer</th><th>Tolérance</th></tr></thead>
          <tbody>
            {draft.columns.map((c) => {
              const off = isForbidden(c.name, c.forbidden);
              const why = c.name === draft.pk ? 'Clé stable' : c.reason;
              return (
                <tr key={c.name} className={off ? 'muted' : ''}>
                  <th scope="row">{c.name}</th>
                  <td>{c.type === 'number' ? 'Numérique' : 'Texte'}</td>
                  <td>{fmt(c.min)}</td><td>{fmt(c.max)}</td><td>{fmt(c.mean)}</td>
                  <td>
                    <input type="checkbox" aria-label={`Marquer ${c.name}`} disabled={off} checked={!!marked[c.name]}
                      onChange={(e) => setMarked({ ...marked, [c.name]: e.target.checked })} />
                    {off && <small> {why}</small>}
                  </td>
                  <td>
                    <input aria-label={`Tolérance de ${c.name}`} inputMode="decimal" size={6} disabled={off || !marked[c.name]}
                      value={tol[c.name] ?? ''} onChange={(e) => setTol({ ...tol, [c.name]: e.target.value })} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {error && <p className="error" role="alert">{error}</p>}
      <button disabled={busy} onClick={() => void save()}>{busy ? 'Envoi en cours…' : 'Enregistrer le jeu'}</button>
    </section>
  );
}
