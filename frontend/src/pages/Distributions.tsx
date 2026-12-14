import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { errorMessage } from '../api/client';
import { cancelDistribution, getDistribution, listDistributions, prepareDistribution, revokeDistribution, validateDistribution } from '../api/services';
import type { Distribution, DistributionDetail } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { ScopePrompt } from '../components/RequireScope';
import StepUpForm from '../components/StepUpForm';
import { Status } from '../components/State';
import { UUID, failureText, parsePlans } from '../lib/distribution';
import { useAsync } from '../lib/useAsync';
import { USE_MOCKS } from '../mocks/data';

const STATE: Record<string, string> = { PENDING: 'En attente de validation', VALIDATED: 'Validée', FAILED: 'Échec', REVOKED: 'Révoquée', CANCELLED: 'Annulée', CANCELED: 'Annulée' };
const POLL_MS = 3000;

/** Un jeton porte un seul scope : préparer (gestionnaire) ou valider (propriétaire). */
export default function Distributions() {
  const { user, hasScope } = useAuth();
  const manager = !!user?.roles.includes('manager');
  const owner = !!user?.roles.includes('owner');
  const canPrepare = manager && hasScope('distributions:prepare');
  const canValidate = owner && hasScope('distributions:validate');
  return (
    <section>
      <h1>Distributions</h1>
      {manager && <p><Link to="/recipients">Gérer les destinataires</Link></p>}
      {manager && !canPrepare && <ScopePrompt scope="distributions:prepare" />}
      {owner && !canValidate && <ScopePrompt scope="distributions:validate" />}
      {(canPrepare || canValidate) && <Board canPrepare={canPrepare} canValidate={canValidate} />}
    </section>
  );
}

function Board({ canPrepare, canValidate }: { canPrepare: boolean; canValidate: boolean }) {
  const list = useAsync(listDistributions);
  const [selected, setSelected] = useState<string | null>(null);
  return (
    <>
      {canPrepare && <PrepareForm onDone={list.reload} />}
      <h2>Suivi</h2>
      <button type="button" onClick={list.reload}>Actualiser</button>
      <Status loading={list.loading} error={list.error} />
      {list.data && list.data.length === 0 && <p>Aucune distribution.</p>}
      {list.data && list.data.length > 0 && (
        <div className="scroll">
          <table>
            <caption className="sr">Suivi des distributions</caption>
            <thead><tr><th>Jeu</th><th>Destinataires</th><th>État</th><th>Action</th></tr></thead>
            <tbody>{list.data.map((d: Distribution) => (
              <tr key={d.id}>
                <th scope="row">{d.datasetName}</th><td>{d.recipientCount}</td>
                <td><span className={`badge b-${d.state}`}>{STATE[d.state] ?? d.state}</span>{d.failureCode && <small> {failureText(d.failureCode)}</small>}</td>
                <td><button type="button" aria-label={`Détail de la distribution de ${d.datasetName}`} onClick={() => setSelected(d.id)}>Détail</button></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      )}
      {selected && <Detail key={selected} id={selected} canValidate={canValidate} onChange={list.reload} />}
    </>
  );
}

function PrepareForm({ onDone }: { onDone: () => void }) {
  const { user } = useAuth();
  const [datasetId, setDatasetId] = useState('');
  const [raw, setRaw] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [ok, setOk] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null); setOk(false);
    const id = datasetId.trim().toLowerCase();
    // En mode simulé les jeux ont des identifiants courts.
    if (!id || (!USE_MOCKS && !UUID.test(id))) return setError('Saisissez l’identifiant du jeu protégé.');
    const parsed = parsePlans(raw);
    if ('error' in parsed) return setError(parsed.error);
    setBusy(true);
    try { await prepareDistribution(id, parsed.plans, user!.id); setRaw(''); setOk(true); onDone(); }
    catch (err) { setError(errorMessage(err)); }
    finally { setBusy(false); }
  }
  return (
    <form className="card" onSubmit={(e) => void submit(e)} noValidate>
      <h2>Préparer une distribution</h2>
      <label>Identifiant du jeu protégé (communiqué par le propriétaire)
        <input value={datasetId} onChange={(e) => setDatasetId(e.target.value)} />
      </label>
      <label>Destinataires : une ligne « identifiant,quota » par destinataire (30 maximum)
        <textarea rows={4} value={raw} onChange={(e) => setRaw(e.target.value)} />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      {ok && <p role="status">Distribution préparée. Un propriétaire doit la valider.</p>}
      <button type="submit" disabled={busy}>{busy ? 'Envoi…' : 'Préparer'}</button>
    </form>
  );
}

function Detail({ id, canValidate, onChange }: { id: string; canValidate: boolean; onChange: () => void }) {
  const { user, isStrong } = useAuth();
  const [d, setD] = useState<DistributionDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [stepUp, setStepUp] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let alive = true;
    getDistribution(id).then((x) => { if (alive) setD(x); }, (e) => { if (alive) setError(errorMessage(e)); });
    return () => { alive = false; };
  }, [id]);

  // Suivi de la validation asynchrone ; s'arrête à la première erreur ou quand elle se termine.
  useEffect(() => {
    if (!d?.validation?.running || error) return;
    let alive = true;
    const timer = setTimeout(() => {
      getDistribution(id).then((x) => { if (!alive) return; setD(x); if (!x.validation?.running) onChange(); },
        (e) => { if (alive) setError(errorMessage(e)); });
    }, POLL_MS);
    return () => { alive = false; clearTimeout(timer); };
  }, [d, error, id, onChange]);

  // Annuler ne demande pas la preuve forte : le serveur contrôle le droit (distributions:prepare ou validate).
  async function cancel() {
    setBusy(true); setError(null);
    try { setD(await cancelDistribution(id)); onChange(); }
    catch (e) { setError(errorMessage(e)); }
    finally { setBusy(false); }
  }

  async function act(action: (x: string) => Promise<DistributionDetail>) {
    if (!isStrong()) return setStepUp(true);
    setBusy(true); setError(null); setConfirmRevoke(false);
    try { setD(await action(id)); onChange(); }
    catch (e) { setError(errorMessage(e)); }
    finally { setBusy(false); }
  }

  const self = d?.preparedBy === user?.id;
  const running = !!d?.validation?.running;
  return (
    <section className="card" aria-labelledby="detail">
      <h2 id="detail">Détail{d ? ` : ${d.datasetName}` : ''}</h2>
      <Status loading={!d && !error} error={error} />
      {d && (
        <>
          <p>État : {STATE[d.state] ?? d.state}</p>
          {d.recipients.length > 0 && <ul>{d.recipients.map((r) => <li key={r.recipientId}>{r.email} (quota {r.quota})</li>)}</ul>}
          {running && <p role="status">Validation en cours…</p>}
          {d.validation?.lastFailure && <p className="error" role="alert">{failureText(d.validation.lastFailure)}</p>}
          {canValidate && d.state === 'PENDING' && !running && (
            <button type="button" disabled={busy || self} onClick={() => void act(validateDistribution)}>Valider</button>
          )}
          {d.state === 'PENDING' && !running && (
            <button type="button" disabled={busy} onClick={() => void cancel()}>Annuler la distribution</button>
          )}
          {d.state === 'PENDING' && self && <small>Vous l’avez préparée : un autre propriétaire doit la valider.</small>}
          {canValidate && d.state === 'VALIDATED' && (confirmRevoke
            ? <>
                <p>La révocation est définitive. Les copies déjà téléchargées ne peuvent pas être reprises.</p>
                <button type="button" disabled={busy} onClick={() => void act(revokeDistribution)}>Confirmer la révocation</button>
                <button type="button" onClick={() => setConfirmRevoke(false)}>Annuler</button>
              </>
            : <button type="button" onClick={() => setConfirmRevoke(true)}>Révoquer</button>)}
        </>
      )}
      {stepUp && <StepUpForm scopes={['distributions:validate']} />}
    </section>
  );
}
