import { useState, type FormEvent } from 'react';
import { errorMessage } from '../api/client';
import { listRecipients, registerRecipient, revokeRecipient } from '../api/services';
import { Status } from '../components/State';
import { UUID } from '../lib/distribution';
import { useAsync } from '../lib/useAsync';

export default function Recipients() {
  const list = useAsync(listRecipients);
  const [userId, setUserId] = useState('');
  const [purpose, setPurpose] = useState('');
  const [until, setUntil] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [revoking, setRevoking] = useState<string | null>(null);
  async function revoke(id: string) {
    setError(null); setBusy(true);
    try { await revokeRecipient(id); setRevoking(null); list.reload(); }
    catch (err) { setError(errorMessage(err)); }
    finally { setBusy(false); }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const id = userId.trim().toLowerCase();
    if (!UUID.test(id)) return setError('Identifiant invalide. Format attendu (UUID) : 0f8c1a2b-1111-4222-8333-944455556666.');
    if (!purpose.trim() || purpose.length > 500) return setError('La finalité doit contenir de 1 à 500 caractères.');
    const end = new Date(`${until}T23:59:59Z`);
    if (!until || Number.isNaN(end.getTime()) || end.getTime() <= Date.now()) return setError('Choisissez une date de fin dans le futur.');
    setBusy(true);
    try { await registerRecipient(id, purpose.trim(), `${until}T23:59:59Z`); setUserId(''); setPurpose(''); setUntil(''); list.reload(); }
    catch (err) { setError(errorMessage(err)); }
    finally { setBusy(false); }
  }
  return (
    <section>
      <h1>Destinataires</h1>
      <form className="card" onSubmit={(e) => void submit(e)} noValidate>
        <h2>Inscrire un destinataire</h2>
        <label>Identifiant du compte (rôle destinataire)<input value={userId} onChange={(e) => setUserId(e.target.value)} /></label>
        <label>Finalité<textarea rows={2} maxLength={500} value={purpose} onChange={(e) => setPurpose(e.target.value)} /></label>
        <label>Valable jusqu’au<input type="date" value={until} onChange={(e) => setUntil(e.target.value)} /></label>
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" disabled={busy}>{busy ? 'Envoi…' : 'Inscrire'}</button>
      </form>
      <Status loading={list.loading} error={list.error} />
      {list.data && list.data.length === 0 && <p>Aucun destinataire.</p>}
      {list.data && list.data.length > 0 && (
        <div className="scroll">
          <table>
            <caption className="sr">Destinataires inscrits</caption>
            <thead><tr><th>E-mail</th><th>Identifiant destinataire</th><th>Finalité</th><th>Fin</th><th>Statut</th><th>Action</th></tr></thead>
            <tbody>{list.data.map((r) => (
              <tr key={r.id}><th scope="row">{r.email}</th><td><code>{r.id}</code></td><td>{r.purpose}</td>
                <td>{new Date(r.validUntil).toLocaleDateString('fr-FR')}</td><td>{r.status === 'ACTIVE' ? 'Actif' : 'Révoqué'}</td>
                <td>{r.status === 'ACTIVE' && (revoking === r.id
                  ? <><button type="button" disabled={busy} onClick={() => void revoke(r.id)}>Confirmer</button>{' '}
                      <button type="button" onClick={() => setRevoking(null)}>Annuler</button></>
                  : <button type="button" onClick={() => setRevoking(r.id)}>Révoquer</button>)}</td></tr>
            ))}</tbody>
          </table>
        </div>
      )}
    </section>
  );
}
