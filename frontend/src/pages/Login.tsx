import { useState, type FormEvent } from 'react';
import { Link, Navigate, useLocation, useNavigate } from 'react-router-dom';
import { errorMessage } from '../api/client';
import type { Role } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { ROLE_LABELS } from '../auth/roles';
import { useOnline } from '../lib/useOnline';
import { USE_MOCK_AUTH } from '../mocks/data';

export default function Login() {
  const { user, loginMock, startLogin, notice } = useAuth();
  const online = useOnline();
  const nav = useNavigate();
  const loc = useLocation();
  const [mockRole, setMockRole] = useState<Role>('owner');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to="/" replace />;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (USE_MOCK_AUTH) { loginMock(mockRole); nav('/', { replace: true }); return; }
    setBusy(true);
    try {
      // Redirection vers le serveur d'autorisation : identifiants, MFA et consentement s'y saisissent, pas ici.
      await startLogin(['profile'], (loc.state as { from?: string } | null)?.from);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  }

  return (
    <main className="login">
      <div className="login-brand">
        <div className="brand">TupleTrace</div>
        <p>Plateforme sécurisée de partage de jeux de données traçables.</p>
        <p className="sub">Tatouage, stéganographie et empreinte numérique de données tabulaires.</p>
      </div>
      <div className="login-panel">
      <form onSubmit={(e) => void submit(e)} noValidate aria-labelledby="t">
        <h1 id="t">Connexion à TupleTrace</h1>
        {!online && <p className="banner warn" role="status">Vous êtes hors ligne : seule l’interface est disponible.</p>}
        {notice && <p className="banner warn" role="status">{notice}</p>}
        {USE_MOCK_AUTH ? (
          <>
            <p className="banner warn">Mode démonstration : aucune authentification réelle. Choisissez un rôle.</p>
            <label>Rôle simulé
              <select value={mockRole} onChange={(e) => setMockRole(e.target.value as Role)}>
                {(Object.keys(ROLE_LABELS) as Role[]).map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
              </select>
            </label>
          </>
        ) : (
          <p>Vous serez redirigé vers le serveur d’authentification sécurisé de TupleTrace pour saisir vos identifiants et votre code MFA.</p>
        )}
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" disabled={busy || !online}>{busy ? 'Redirection…' : 'Se connecter'}</button>
        {!USE_MOCK_AUTH && <p><Link to="/mot-de-passe-oublie">Mot de passe oublié ?</Link></p>}
      </form>
      </div>
    </main>
  );
}
