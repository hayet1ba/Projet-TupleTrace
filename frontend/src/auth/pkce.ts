/**
 * OAuth 2.0 Authorization Code + PKCE (RFC 7636, méthode S256), côté client public.
 * Contrat serveur : ops/accounts/README.md (OAuthServlet / OAuthRequests / Pkce.java).
 *
 * Ce module ne fait AUCUN appel réseau et ne touche jamais au jeton d'accès (gardé en mémoire
 * par api/client.ts). Seules les données éphémères du flux (verifier + state) sont conservées
 * dans sessionStorage, par onglet, le temps de la navigation vers le serveur d'autorisation ;
 * elles sont effacées dès la lecture du callback (consommation unique), succès ou échec.
 */

export const OAUTH_CLIENT_ID = 'tupletrace-pwa';
export const CALLBACK_PATH = '/auth/callback';
/**
 * Scopes connus du serveur (OAuthScopes.java). Chacun est AUTONOME : un jeton = un seul scope, sauf la combinaison
 * historique « mfa:revoke profile ». "profile" ouvre GET /api/auth/me, "mfa:revoke" la révocation du facteur,
 * les scopes datasets:* un par route métier (docs/contrat-protection-datasets.md), audit:read la consultation d'audit.
 */
export type OAuthScope =
  | 'profile' | 'mfa:revoke'
  | 'datasets:read' | 'datasets:import' | 'datasets:protect'
  | 'audit:read' | 'iam:admin' | 'iam:recovery'
  | 'recipients:manage' | 'distributions:prepare' | 'distributions:validate' | 'copies:download'
  | 'investigations:run';

/** Libellés pour expliquer à la personne ce que l'autorisation demandée permet. */
export const SCOPE_LABELS: Record<OAuthScope, string> = {
  profile: 'afficher votre profil',
  'mfa:revoke': 'retirer votre second facteur',
  'datasets:read': 'consulter les jeux de données de votre organisation',
  'datasets:import': 'importer un jeu de données',
  'datasets:protect': 'protéger un jeu de données',
  'audit:read': 'consulter le journal d’audit',
  'iam:admin': 'administrer les comptes de votre organisation',
  'iam:recovery': 'générer vos codes de secours',
  'recipients:manage': 'gérer les destinataires de votre organisation',
  'distributions:prepare': 'préparer une distribution',
  'distributions:validate': 'valider ou révoquer une distribution',
  'copies:download': 'consulter et télécharger vos copies',
  'investigations:run': 'lancer une enquête sur un extrait suspect',
};

const PENDING_KEY = 'tt.oauth.pending';
/** Le serveur expire l'interaction au bout de 5 minutes ; on ne garde pas le verifier plus longtemps. */
export const PENDING_TTL_MS = 5 * 60 * 1000;

// ---------------------------------------------------------------- primitives cryptographiques

/** Base64URL sans remplissage (RFC 4648 §5). */
export function base64Url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function randomToken(byteLength: number): string {
  // CSPRNG du navigateur uniquement : jamais Math.random().
  return base64Url(crypto.getRandomValues(new Uint8Array(byteLength)));
}

/** 32 octets aléatoires -> 43 caractères [A-Za-z0-9_-] (le serveur exige 43 à 128 de [A-Za-z0-9._~-]). */
export const generateVerifier = (): string => randomToken(32);

/** state à usage unique : 43 caractères ASCII imprimables (le serveur accepte 1 à 512). */
export const generateState = (): string => randomToken(32);

/** code_challenge = BASE64URL(SHA-256(ASCII(verifier))). */
export async function challengeFor(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return base64Url(new Uint8Array(digest));
}

/** Comparaison sans court-circuit (le state n'est pas un secret long terme, mais autant éviter le piège). */
export function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// ---------------------------------------------------------------- demande d'autorisation

export interface PendingFlow { state: string; verifier: string; redirectUri: string; createdAt: number; returnTo?: string }

/** Chemin interne sûr pour revenir après connexion : jamais d'URL absolue ni de `//`, ni retour vers la connexion elle-même. */
export function safeReturnTo(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length > 512 || !/^\/(?![/\\])[\x21-\x7e]*$/.test(value)) return undefined;
  return value.startsWith('/login') || value.startsWith(CALLBACK_PATH) ? undefined : value;
}

export const redirectUri = (origin: string = globalThis.location.origin): string => `${origin}${CALLBACK_PATH}`;

/**
 * Prépare une autorisation : génère verifier/challenge/state, mémorise verifier+state pour le retour,
 * et renvoie l'URL vers laquelle naviguer (window.location.assign). Un flux en cours est écrasé.
 */
export async function beginAuthorization(
  scopes: OAuthScope[] = ['profile'],
  origin: string = globalThis.location.origin,
  returnTo?: string,
  apiBase = '',
): Promise<string> {
  const verifier = generateVerifier();
  const state = generateState();
  const challenge = await challengeFor(verifier);
  const uri = redirectUri(origin);
  const pending: PendingFlow = { state, verifier, redirectUri: uri, createdAt: Date.now(), returnTo: safeReturnTo(returnTo) };
  sessionStorage.setItem(PENDING_KEY, JSON.stringify(pending));
  return buildAuthorizeUrl({ redirectUri: uri, state, challenge, scopes, apiBase });
}

/** `apiBase` : origine de l'API si elle diffère de la PWA (vide = même origine). */
export function buildAuthorizeUrl(p: { redirectUri: string; state: string; challenge: string; scopes: OAuthScope[]; apiBase?: string }): string {
  const q = new URLSearchParams({
    response_type: 'code',
    client_id: OAUTH_CLIENT_ID,
    redirect_uri: p.redirectUri,
    state: p.state,
    code_challenge: p.challenge,
    code_challenge_method: 'S256',
  });
  // Le serveur n'accepte que les formes canoniques : "profile", "mfa:revoke", "mfa:revoke profile".
  const scope = [...new Set(p.scopes)].sort().join(' ');
  if (scope) q.set('scope', scope);
  return `${p.apiBase ?? ''}/api/oauth/authorize?${q.toString()}`;
}

// ---------------------------------------------------------------- callback

export type CallbackResult =
  | { kind: 'code'; code: string; verifier: string; redirectUri: string; returnTo?: string }
  | { kind: 'error'; reason: 'denied' | 'invalid_state' | 'expired' | 'no_flow' | 'malformed' | 'server_error' };

function readPending(): PendingFlow | null {
  try {
    const raw = sessionStorage.getItem(PENDING_KEY);
    if (!raw) return null;
    const p = JSON.parse(raw) as Partial<PendingFlow>;
    if (typeof p.state !== 'string' || typeof p.verifier !== 'string' || typeof p.redirectUri !== 'string'
      || typeof p.createdAt !== 'number') return null;
    return p as PendingFlow;
  } catch {
    return null;
  }
}

/** Efface les données éphémères du flux (à appeler aussi après un échange réussi ou raté). */
export function clearPending(): void {
  try { sessionStorage.removeItem(PENDING_KEY); } catch { /* stockage indisponible */ }
}

function single(params: URLSearchParams, name: string): string | null | undefined {
  const all = params.getAll(name);
  if (all.length === 0) return undefined;
  return all.length === 1 && all[0] !== '' ? all[0] : null; // null = dupliqué ou vide
}

/**
 * Interprète la query du callback. Les données du flux sont consommées (lues puis supprimées)
 * AVANT toute vérification : un callback ne peut donc jamais être rejoué. Le state est vérifié
 * avant de rendre le code à l'appelant. L'appelant doit ensuite effacer la query de l'URL
 * (history.replaceState) pour ne laisser ni code ni state dans l'historique.
 */
export function consumeCallback(search: string, now: number = Date.now()): CallbackResult {
  const pending = readPending();
  clearPending();
  if (!pending) return { kind: 'error', reason: 'no_flow' };
  if (now - pending.createdAt > PENDING_TTL_MS || now < pending.createdAt) return { kind: 'error', reason: 'expired' };

  const params = new URLSearchParams(search);
  const state = single(params, 'state');
  if (!state || !safeEqual(state, pending.state)) return { kind: 'error', reason: 'invalid_state' };

  const error = single(params, 'error');
  if (error === null) return { kind: 'error', reason: 'malformed' };
  if (error !== undefined) {
    return { kind: 'error', reason: error === 'access_denied' ? 'denied' : 'server_error' };
  }
  const code = single(params, 'code');
  if (!code) return { kind: 'error', reason: 'malformed' };
  return { kind: 'code', code, verifier: pending.verifier, redirectUri: pending.redirectUri, returnTo: safeReturnTo(pending.returnTo) };
}

// ---------------------------------------------------------------- échange du code

export interface TokenResponse { access_token: string; token_type: string; expires_in: number; scope?: string }

/**
 * Corps application/x-www-form-urlencoded pour POST /api/oauth/token.
 * Client public : ni secret ni en-tête Authorization (le serveur répond 401 invalid_client sinon).
 */
export function tokenRequestBody(code: string, verifier: string, uri: string): string {
  return new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    client_id: OAUTH_CLIENT_ID,
    redirect_uri: uri,
    code_verifier: verifier,
  }).toString();
}

export const CALLBACK_MESSAGES: Record<Extract<CallbackResult, { kind: 'error' }>['reason'], string> = {
  denied: 'Connexion refusée. Vous avez annulé l’autorisation.',
  invalid_state: 'La réponse de connexion est invalide. Recommencez.',
  expired: 'La demande de connexion a expiré. Recommencez.',
  no_flow: 'Aucune connexion en cours. Recommencez depuis la page de connexion.',
  malformed: 'La réponse de connexion est incomplète. Recommencez.',
  server_error: 'Le serveur a refusé la connexion. Réessayez plus tard.',
};
