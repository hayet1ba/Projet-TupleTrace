/**
 * Jeton d'un lien d'activation ou de réinitialisation. Le fragment (#token=…) est préféré : il n'est jamais envoyé
 * au serveur ni dans l'en-tête Referer. La query (?token=…) reste acceptée. Dans tous les cas l'adresse est nettoyée
 * dès la lecture, pour ne laisser le jeton ni dans l'historique ni dans la barre d'adresse.
 */
const TOKEN_FORM = /^[A-Za-z0-9._~+/=-]{16,512}$/;

export function readLinkToken(loc: Pick<Location, 'hash' | 'search' | 'pathname'> = globalThis.location,
  clean: (path: string) => void = (p) => globalThis.history.replaceState(null, '', p)): string | null {
  const fromHash = new URLSearchParams(loc.hash.replace(/^#/, '')).getAll('token');
  const fromQuery = new URLSearchParams(loc.search).getAll('token');
  clean(loc.pathname);
  const all = [...fromHash, ...fromQuery];
  return all.length === 1 && TOKEN_FORM.test(all[0]) ? all[0] : null;
}

/** Profil Argon2id du serveur : 12 points de code Unicode au moins, 1 024 unités UTF-16 au plus, sans transformation. */
export function passwordProblem(password: string, confirm: string): string | null {
  if ([...password].length < 12) return 'Le mot de passe doit contenir au moins 12 caractères.';
  if (password.length > 1024) return 'Le mot de passe est trop long (1 024 caractères au plus).';
  if (password !== confirm) return 'Les deux mots de passe ne correspondent pas.';
  return null;
}
