import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { errorMessage } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { CALLBACK_MESSAGES, CALLBACK_PATH, clearPending, consumeCallback } from '../auth/pkce';

/**
 * Retour du serveur d'autorisation (redirect_uri). Ordre imposé :
 * 1) lire code/state, 2) retirer la query de l'URL (ni code ni state dans l'historique),
 * 3) vérifier le state et consommer verifier/state (usage unique), 4) échanger le code.
 */
export default function AuthCallback() {
  const { completeLogin } = useAuth();
  const nav = useNavigate();
  const [error, setError] = useState<string | null>(null);
  // StrictMode exécute l'effet deux fois en développement : le flux est à usage unique, on n'agit qu'une fois.
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const search = globalThis.location.search;
    globalThis.history.replaceState(null, '', CALLBACK_PATH);
    const result = consumeCallback(search);
    if (result.kind === 'error') { setError(CALLBACK_MESSAGES[result.reason]); return; }
    completeLogin(result.code, result.verifier, result.redirectUri).then(
      () => nav(result.returnTo ?? '/', { replace: true }),
      (e: unknown) => { clearPending(); setError(errorMessage(e)); },
    );
  }, [completeLogin, nav]);

  return (
    <main className="login">
      <div className="login-panel">
        {error ? (
          <div role="alert">
            <h1>Connexion impossible</h1>
            <p className="error">{error}</p>
            <Link to="/login">Retour à la connexion</Link>
          </div>
        ) : (
          <p role="status">Connexion en cours…</p>
        )}
      </div>
    </main>
  );
}
