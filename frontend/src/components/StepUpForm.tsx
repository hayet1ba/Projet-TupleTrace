import { useState } from 'react';
import { useLocation } from 'react-router-dom';
import { errorMessage } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import type { OAuthScope } from '../auth/pkce';

/**
 * Ré-authentification (mot de passe + MFA) quand la dernière preuve date de plus de 5 min ou qu'un scope manque.
 * Les identifiants se saisissent sur le serveur d'autorisation (OAuth + PKCE), jamais dans React : on redirige,
 * puis le serveur nous ramène sur cette même page. L'action sensible doit alors être relancée par la personne.
 * `onDone` est conservé pour compatibilité avec les pages existantes mais n'est plus appelé (la page se recharge).
 */
export default function StepUpForm({ scopes = ['profile'] }: { scopes?: OAuthScope[]; onDone?: () => void }) {
  const { startLogin } = useAuth();
  const here = useLocation();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function go() {
    setBusy(true); setError(null);
    try { await startLogin(scopes, here.pathname); }
    catch (err) { setError(errorMessage(err)); setBusy(false); }
  }
  return (
    <section className="card" aria-labelledby="su">
      <h2 id="su">Confirmez votre identité</h2>
      <p>Cette action est sensible : votre dernière vérification date de plus de 5 minutes ou une autorisation supplémentaire est nécessaire.
        Vous serez redirigé vers le serveur d’authentification, puis ramené ici pour relancer l’action.</p>
      {error && <p className="error" role="alert">{error}</p>}
      <button type="button" disabled={busy} onClick={() => void go()}>{busy ? 'Redirection…' : 'Confirmer mon identité'}</button>
    </section>
  );
}
