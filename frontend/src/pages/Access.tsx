import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { ApiError, errorMessage } from '../api/client';
import { redeemAccess, requestReset } from '../api/services';
import { passwordProblem, readLinkToken } from '../lib/linkToken';
import { useDocumentTitle } from '../lib/routeA11y';

function Shell({ title, children }: { title: string; children: ReactNode }) {
  useDocumentTitle(title);
  return (
    <main className="login">
      <div className="login-panel">
        <div>
          <h1>{title}</h1>
          {children}
        </div>
      </div>
    </main>
  );
}

const COPY = {
  activate: {
    title: 'Activer mon compte',
    intro: 'Choisissez le mot de passe de votre compte TupleTrace (12 caractères au moins).',
    done: 'Votre compte est activé. Vous pouvez maintenant vous connecter ; selon votre rôle, un code de second facteur (TOTP) vous sera demandé.',
    invalid: 'Lien invalide ou expiré (24 h), ou mot de passe refusé. Demandez une nouvelle invitation à votre administrateur.',
  },
  reset: {
    title: 'Nouveau mot de passe',
    intro: 'Choisissez un nouveau mot de passe (12 caractères au moins). Vos sessions en cours seront fermées.',
    done: 'Votre mot de passe est modifié et vos sessions sont fermées. Votre second facteur (TOTP) reste inchangé : reconnectez-vous.',
    invalid: 'Lien invalide ou expiré (15 min), ou mot de passe refusé. Demandez un nouveau lien de réinitialisation.',
  },
} as const;

/** Activation (invitation) et réinitialisation partagent le même formulaire : seul l'endpoint change. */
function SetPassword({ kind }: { kind: 'activate' | 'reset' }) {
  const copy = COPY[kind];
  const [token, setToken] = useState<string | null | undefined>(undefined);
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const read = useRef(false);

  // Lu une seule fois (StrictMode exécute l'effet deux fois) puis retiré de l'adresse.
  useEffect(() => {
    if (read.current) return;
    read.current = true;
    setToken(readLinkToken());
  }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const problem = passwordProblem(password, confirm);
    if (problem) return setError(problem);
    if (!token) return;
    setBusy(true);
    try {
      await redeemAccess(kind, token, password);
      setPassword(''); setConfirm(''); setToken(null); setDone(true);
    } catch (err) {
      // 400 : jeton absent, expiré, déjà utilisé ou mot de passe refusé. Le serveur ne distingue pas ces cas, nous non plus.
      setError(err instanceof ApiError && err.kind === 'invalid' ? copy.invalid : errorMessage(err));
    } finally { setBusy(false); }
  }

  if (done) {
    return <Shell title={copy.title}><p role="status">{copy.done}</p><Link to="/login">Aller à la connexion</Link></Shell>;
  }
  if (token === undefined) return <Shell title={copy.title}><p role="status">Chargement…</p></Shell>;
  if (token === null) {
    return (
      <Shell title={copy.title}>
        <p className="error" role="alert">{copy.invalid}</p>
        <Link to={kind === 'reset' ? '/mot-de-passe-oublie' : '/login'}>{kind === 'reset' ? 'Demander un nouveau lien' : 'Retour à la connexion'}</Link>
      </Shell>
    );
  }
  return (
    <Shell title={copy.title}>
      <form onSubmit={(e) => void submit(e)} noValidate>
        <p>{copy.intro}</p>
        <label>Nouveau mot de passe
          <input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <label>Confirmez le mot de passe
          <input type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" disabled={busy}>{busy ? 'Envoi…' : 'Enregistrer'}</button>
      </form>
    </Shell>
  );
}

export const Activation = () => <SetPassword kind="activate" />;
export const ResetPassword = () => <SetPassword kind="reset" />;

const MAIL_FORM = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** Demande de lien : réponse identique que l'adresse existe ou non (pas d'énumération de comptes). */
export function RequestReset() {
  const [email, setEmail] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const value = email.trim();
    if (!MAIL_FORM.test(value) || value.length > 254) return setError('Saisissez une adresse e-mail valide.');
    setBusy(true);
    try { await requestReset(value); setSent(true); }
    catch (err) { setError(errorMessage(err)); }
    finally { setBusy(false); }
  }

  if (sent) {
    return (
      <Shell title="Mot de passe oublié">
        <p role="status">Si cette adresse correspond à un compte, un lien de réinitialisation vous sera envoyé. Il est valable 15 minutes.</p>
        <Link to="/login">Retour à la connexion</Link>
      </Shell>
    );
  }
  return (
    <Shell title="Mot de passe oublié">
      <form onSubmit={(e) => void submit(e)} noValidate>
        <label>Adresse e-mail
          <input type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" disabled={busy}>{busy ? 'Envoi…' : 'Envoyer le lien'}</button>
        <p><Link to="/login">Retour à la connexion</Link></p>
      </form>
    </Shell>
  );
}
