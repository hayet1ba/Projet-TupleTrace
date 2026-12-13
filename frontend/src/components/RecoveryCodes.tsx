import { useState, type FormEvent } from 'react';
import { ApiError, errorMessage } from '../api/client';
import { generateRecoveryCodes } from '../api/services';
import { useAuth } from '../auth/AuthContext';
import { PRIVILEGED } from '../auth/roles';
import { ScopePrompt } from './RequireScope';

/** Codes de secours : réservés aux comptes ordinaires, affichés une seule fois, jamais stockés. */
export default function RecoveryCodes() {
  const { user, hasScope } = useAuth();
  const [otp, setOtp] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Confort d'affichage : le serveur reste l'autorité sur l'éligibilité.
  if (!user || user.roles.some((r) => PRIVILEGED.includes(r))) return null;
  if (!codes && !hasScope('iam:recovery')) return <ScopePrompt scope="iam:recovery" returnTo="/account" />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!/^[0-9]{6}$/.test(otp)) return setError('Saisissez le code à 6 chiffres de votre application.');
    setBusy(true);
    try { setCodes(await generateRecoveryCodes(otp)); }
    catch (err) {
      setError(err instanceof ApiError && err.kind === 'forbidden'
        ? 'Demande refusée. Attendez un nouveau code dans votre application et réessayez.'
        : errorMessage(err));
    } finally { setOtp(''); setBusy(false); }
  }

  return (
    <section className="card" aria-labelledby="rc">
      <h2 id="rc">Codes de secours</h2>
      {codes ? (
        <>
          <p role="status">Notez ces codes maintenant : ils ne seront plus affichés. Les anciens codes ne sont plus valables.</p>
          <ul>{codes.map((c) => <li key={c}><code>{c}</code></li>)}</ul>
          <button type="button" onClick={() => setCodes(null)}>J’ai noté mes codes, les masquer</button>
        </>
      ) : (
        <form onSubmit={(e) => void submit(e)} noValidate>
          <p>Générer de nouveaux codes remplace les précédents. Un code de secours ne permet que de consulter son profil et de se déconnecter.</p>
          <label>Nouveau code à 6 chiffres
            <input inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={otp} onChange={(e) => setOtp(e.target.value.trim())} />
          </label>
          {error && <p className="error" role="alert">{error}</p>}
          <button type="submit" disabled={busy}>{busy ? 'Génération…' : 'Générer les codes'}</button>
        </form>
      )}
    </section>
  );
}
