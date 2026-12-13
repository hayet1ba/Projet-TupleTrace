import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { API_BASE } from '../api/base';
import { ApiError, api, setAccessToken, setUnauthenticatedHandler } from '../api/client';
import type { Role, SessionUser } from '../api/types';
import { MOCK_USERS, USE_MOCK_AUTH } from '../mocks/data';
import { BACKEND_ROLES, PRIVILEGED, parsePermissions } from './roles';
import { beginAuthorization, tokenRequestBody, type OAuthScope } from './pkce';
import { goTo } from './redirect';
import { decodeClaims } from './token';

const STRONG_WINDOW_MS = 5 * 60 * 1000; // ré-authentification ≤ 5 min (triptyque 2)

interface AuthState {
  user: SessionUser | null;
  notice: string | null;
  /** Mode démonstration uniquement (VITE_MOCK_AUTH=true) : aucune authentification réelle. */
  loginMock: (role: Role) => void;
  /** OAuth Authorization Code + PKCE : redirige vers le serveur d'autorisation (connexion, MFA, consentement). */
  startLogin: (scopes?: OAuthScope[], returnTo?: string) => Promise<void>;
  /** Appelé par /auth/callback : échange le code contre le jeton, puis charge les rôles. */
  completeLogin: (code: string, verifier: string, redirectUri: string) => Promise<void>;
  isStrong: () => boolean;
  /** Le jeton courant porte-t-il ce scope ? (le serveur reste l'autorité) */
  hasScope: (scope: OAuthScope) => boolean;
  logout: () => Promise<void>;
}
const AuthContext = createContext<AuthState | null>(null);

async function purgeClientCaches() {
  if ('caches' in globalThis) {
    const keys = await caches.keys();
    await Promise.all(keys.map((k) => caches.delete(k)));
  }
}

const TRACE_HEADER = 'X-Correlation-ID';

/**
 * Le serveur émet un jeton par scope (un scope par route métier) et chaque autorisation recharge la page :
 * le jeton précédent est perdu. On garde donc, par onglet, le seul PROFIL (rôles et nom, jamais de jeton) pour que
 * l'interface reste cohérente après un jeton « datasets:* ». Il n'est repris que pour le même sujet (sub) ;
 * c'est un confort d'affichage, le serveur contrôle tout.
 */
const PROFILE_KEY = 'tt.profile';
interface SavedProfile { sub: string; displayName: string; roles: Role[]; permissions?: string[] }
function saveProfile(p: SavedProfile) { try { sessionStorage.setItem(PROFILE_KEY, JSON.stringify(p)); } catch { /* stockage indisponible */ } }
function dropProfile() { try { sessionStorage.removeItem(PROFILE_KEY); } catch { /* stockage indisponible */ } }
function loadProfile(sub: string): SavedProfile | null {
  try {
    const p: unknown = JSON.parse(sessionStorage.getItem(PROFILE_KEY) ?? 'null');
    if (!p || typeof p !== 'object') return null;
    const { sub: s, displayName, roles } = p as Partial<SavedProfile>;
    const known = Object.values(BACKEND_ROLES);
    if (s !== sub || typeof displayName !== 'string' || !Array.isArray(roles)) return null;
    return { sub: s, displayName, roles: roles.filter((r): r is Role => known.includes(r)), permissions: parsePermissions((p as { permissions?: unknown }).permissions) };
  } catch { return null; }
}

/** POST /api/oauth/token (client public, form-urlencoded, sans secret). Les messages restent génériques (SR-ERR-01). */
async function exchangeCode(code: string, verifier: string, redirectUri: string) {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}/api/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: tokenRequestBody(code, verifier, redirectUri),
      credentials: 'omit',
      cache: 'no-store',
    });
  } catch {
    throw new ApiError('network', 0, 'Serveur injoignable. Vérifiez votre connexion.');
  }
  const trace = res.headers.get(TRACE_HEADER) ?? undefined;
  if (res.status === 400 || res.status === 401) {
    throw new ApiError('unauthenticated', res.status, 'La demande de connexion a expiré ou a été refusée. Recommencez.', trace);
  }
  if (res.status === 429) throw new ApiError('rate_limited', res.status, 'Trop de demandes. Réessayez plus tard.', trace);
  if (res.status === 503) throw new ApiError('unavailable', res.status, 'Service momentanément indisponible. Réessayez plus tard.', trace);
  if (!res.ok) throw new ApiError('server', res.status, 'Erreur du serveur. Réessayez plus tard.', trace);
  let body: { access_token?: unknown; token_type?: unknown; scope?: unknown };
  try { body = await res.json(); } catch { body = {}; }
  if (typeof body.access_token !== 'string' || String(body.token_type).toLowerCase() !== 'bearer') {
    throw new ApiError('server', res.status, 'Réponse de connexion invalide.', trace);
  }
  return { token: body.access_token, scope: typeof body.scope === 'string' ? body.scope : '' };
}

export function AuthProvider({ children, initialUser, initialScope = '' }: { children: ReactNode; initialUser?: SessionUser; initialScope?: string }) {
  // État en mémoire : un rechargement de page déconnecte (voulu, pas de stockage de jeton).
  const [user, setUser] = useState<SessionUser | null>(initialUser ?? null);
  const [notice, setNotice] = useState<string | null>(null);
  const [scope, setScope] = useState(initialScope);

  const clear = useCallback((message?: string) => {
    setAccessToken(null); setUser(null); setScope(''); dropProfile();
    if (message) setNotice(message);
  }, []);
  useEffect(() => { setUnauthenticatedHandler(() => clear('Session expirée. Reconnectez-vous.')); }, [clear]);

  // Pas d'endpoint de refresh : le jeton vit 15 min, puis nouvelle connexion.
  useEffect(() => {
    if (!user?.expiresAt) return;
    const t = setTimeout(() => clear('Votre session de 15 minutes a expiré. Reconnectez-vous.'),
      Math.max(0, user.expiresAt - Date.now()));
    return () => clearTimeout(t);
  }, [user?.expiresAt, clear]);

  const finish = useCallback(async (token: string, granted: string) => {
    const claims = decodeClaims(token);
    if (!claims) throw new ApiError('server', 200, 'Jeton reçu illisible.');
    setAccessToken(token);
    const grantedScopes = granted.split(' ').filter(Boolean);
    let profile: SavedProfile;
    if (grantedScopes.includes('profile')) {
      // GET /api/auth/me -> {id, org, roles:[...]} ; exige le scope "profile".
      let me: { displayName?: string; roles?: string[]; permissions?: unknown } = {};
      try { me = await api('/auth/me'); } catch (e) { if (e instanceof ApiError && e.kind === 'unauthenticated') throw e; }
      const roles = (me.roles ?? []).map((r) => BACKEND_ROLES[r]).filter((r): r is Role => !!r);
      profile = { sub: claims.sub, displayName: me.displayName ?? 'Utilisateur connecté', roles, permissions: parsePermissions(me.permissions) };
      saveProfile(profile);
    } else {
      // Jeton métier (datasets:*, audit:read…) : /auth/me est fermé, on reprend le profil de la connexion « profile ».
      const saved = loadProfile(claims.sub);
      if (!saved) throw new ApiError('unauthenticated', 401, 'Connectez-vous d’abord, puis relancez l’action.');
      profile = saved;
    }
    setScope(granted);
    setNotice(null);
    setUser({ id: claims.sub, displayName: profile.displayName, roles: profile.roles, permissions: profile.permissions, expiresAt: claims.exp, strongAuthAt: claims.authTime });
  }, []);

  const loginMock = useCallback((role: Role) => { if (USE_MOCK_AUTH) setUser(MOCK_USERS[role]); }, []);

  const startLogin = useCallback(async (scopes?: OAuthScope[], returnTo?: string) => {
    goTo(await beginAuthorization(scopes, globalThis.location.origin, returnTo, API_BASE));
  }, []);

  const completeLogin = useCallback(async (code: string, verifier: string, redirectUri: string) => {
    const { token, scope: granted } = await exchangeCode(code, verifier, redirectUri);
    try { await finish(token, granted); } catch (e) { setAccessToken(null); throw e; }
  }, [finish]);

  const hasScope = useCallback((s: OAuthScope) => USE_MOCK_AUTH || scope.split(' ').includes(s), [scope]);

  // Seuls les rôles privilégiés (TOTP) sont soumis à la preuve récente.
  const isStrong = useCallback(() => {
    if (USE_MOCK_AUTH || !user || !user.roles.some((r) => PRIVILEGED.includes(r))) return true;
    return user.strongAuthAt !== undefined && Date.now() - user.strongAuthAt <= STRONG_WINDOW_MS;
  }, [user]);

  // Purge locale TOUJOURS effectuée ; mais on distingue une révocation serveur confirmée d'un simple oubli local.
  const logout = useCallback(async () => {
    let revoked = true;
    try { if (!USE_MOCK_AUTH) await api('/auth/logout', { method: 'POST' }); }
    catch (e) { revoked = e instanceof ApiError && e.kind === 'unauthenticated'; } // 401 : jeton déjà invalide
    clear(revoked ? undefined : 'Déconnecté sur cet appareil, mais le serveur n’a pas confirmé la révocation du jeton. Il expirera de lui-même.');
    await purgeClientCaches();
  }, [clear]);

  const value = useMemo(
    () => ({ user, notice, loginMock, startLogin, completeLogin, isStrong, hasScope, logout }),
    [user, notice, loginMock, startLogin, completeLogin, isStrong, hasScope, logout],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth doit être utilisé dans <AuthProvider>');
  return ctx;
}
