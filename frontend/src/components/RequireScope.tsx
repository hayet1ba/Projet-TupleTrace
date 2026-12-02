import { useState, type ReactNode } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { errorMessage } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { SCOPE_LABELS, type OAuthScope } from '../auth/pkce';

/**
 * Le serveur ne délivre qu'un scope par jeton et un scope par route métier : lister, importer et protéger demandent
 * chacun leur autorisation (mot de passe + second facteur, saisis sur le serveur). On l'explique et on redirige sur clic,
 * jamais automatiquement (pas de boucle de redirection, la personne sait pourquoi elle quitte la page).
 */
export function ScopePrompt({ scope, returnTo }: { scope: OAuthScope; returnTo?: string }) {
  const { startLogin } = useAuth();
  const here = useLocation();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function go() {
    setBusy(true); setError(null);
    try { await startLogin([scope], returnTo ?? `${here.pathname}${here.search}`); }
    catch (e) { setError(errorMessage(e)); setBusy(false); }
  }
  return (
    <section className="card" aria-labelledby="scope-title">
      <h2 id="scope-title">Autorisation nécessaire</h2>
      <p>Pour {SCOPE_LABELS[scope]}, le serveur demande une autorisation dédiée (« {scope} »).
        Vous serez redirigé vers le serveur d’authentification, puis ramené ici.</p>
      {error && <p className="error" role="alert">{error}</p>}
      <button type="button" disabled={busy} onClick={() => void go()}>{busy ? 'Redirection…' : 'Autoriser'}</button>
    </section>
  );
}

/** Route de mise en page : n'affiche la suite que si le jeton courant porte le scope. */
export default function RequireScope({ scope, children }: { scope: OAuthScope; children?: ReactNode }) {
  const { hasScope } = useAuth();
  if (!hasScope(scope)) return <ScopePrompt scope={scope} />;
  return <>{children ?? <Outlet />}</>;
}
