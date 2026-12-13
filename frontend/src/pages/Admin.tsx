import { useState, type FormEvent } from 'react';
import { ApiError, errorMessage } from '../api/client';
import { adminAction } from '../api/services';
import type { AdminAction, ManageableRole } from '../api/types';
import { UUID } from '../lib/distribution';

const ROLES: { value: ManageableRole; label: string }[] = [
  { value: 'GESTIONNAIRE', label: 'Gestionnaire' },
  { value: 'DESTINATAIRE', label: 'Destinataire' },
  { value: 'ENQUETEUR', label: 'Enquêteur' },
];
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DONE: Record<AdminAction, string> = {
  invite: 'Invitation envoyée. Le lien d’activation expire au bout de 24 h.',
  grant: 'Rôle accordé.', remove: 'Rôle retiré.', suspend: 'Compte suspendu.', revoke: 'Accès révoqué.',
};
/** Messages propres à cette API : le serveur ne détaille pas ses refus (403), ni l'indisponibilité de l'envoi (503). */
function adminError(e: unknown): string {
  if (e instanceof ApiError && e.status === 503) return 'L’envoi des invitations est indisponible. Réessayez plus tard.';
  if (e instanceof ApiError && e.status === 403) return 'Opération refusée : compte hors de votre organisation, rôle non gérable ou preuve TOTP expirée.';
  return errorMessage(e);
}

export default function Admin() {
  const [action, setAction] = useState<AdminAction>('invite');
  const [email, setEmail] = useState('');
  const [user, setUser] = useState('');
  const [role, setRole] = useState<ManageableRole>('GESTIONNAIRE');
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);

  const needsRole = action === 'invite' || action === 'grant' || action === 'remove';
  const destructive = action === 'remove' || action === 'suspend' || action === 'revoke';

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null); setMessage(null);
    const mail = email.trim();
    const id = user.trim().toLowerCase();
    if (action === 'invite' && !EMAIL.test(mail)) return setError('Adresse e-mail invalide.');
    if (action !== 'invite' && !UUID.test(id)) return setError('Identifiant invalide. Format attendu (UUID).');
    if (destructive && !confirm) return setConfirm(true);
    setBusy(true);
    try {
      await adminAction(action, { email: mail, user: id, role: needsRole ? role : undefined });
      setMessage(DONE[action]); setEmail(''); setUser(''); setConfirm(false);
    } catch (err) { setError(adminError(err)); setConfirm(false); }
    finally { setBusy(false); }
  }

  return (
    <section>
      <h1>Administration</h1>
      <p>Gestion des comptes de votre organisation : gestionnaires, destinataires et enquêteurs. Les rôles de propriétaire,
        d’auditeur et d’administrateur ne se gèrent pas ici. Vous n’avez accès ni aux jeux de données ni aux clés.</p>
      <form className="card" onSubmit={(e) => void submit(e)} noValidate>
        <label>Opération
          <select value={action} onChange={(e) => { setAction(e.target.value as AdminAction); setConfirm(false); setMessage(null); setError(null); }}>
            <option value="invite">Inviter un compte</option>
            <option value="grant">Accorder un rôle</option>
            <option value="remove">Retirer un rôle</option>
            <option value="suspend">Suspendre un compte</option>
            <option value="revoke">Révoquer un accès</option>
          </select>
        </label>
        {action === 'invite'
          ? <label>E-mail<input type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} /></label>
          : <label>Identifiant du compte (UUID)<input autoComplete="off" value={user} onChange={(e) => setUser(e.target.value)} /></label>}
        {needsRole && (
          <label>Rôle
            <select value={role} onChange={(e) => setRole(e.target.value as ManageableRole)}>
              {ROLES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
            </select>
          </label>
        )}
        {confirm && <p role="alert">Cette opération est sensible. Cliquez de nouveau pour confirmer.</p>}
        {error && <p className="error" role="alert">{error}</p>}
        {message && <p role="status">{message}</p>}
        <button type="submit" disabled={busy}>{busy ? 'Envoi…' : confirm ? 'Confirmer' : 'Valider'}</button>
      </form>
      <p><small>Le serveur ne fournit pas de liste de comptes : conservez l’identifiant communiqué à l’activation.</small></p>
    </section>
  );
}
