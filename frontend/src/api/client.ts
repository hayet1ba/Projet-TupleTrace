import { API_BASE } from './base';
import type { ProblemDetails } from './types';

export type ApiErrorKind =
  | 'unauthenticated' // 401
  | 'forbidden' // 403
  | 'not_found' // 404 (aussi réponse uniforme anti-IDOR)
  | 'conflict' // 409 (jeu déjà protégé ou en échec, protection concurrente)
  | 'invalid' // 400 / 422
  | 'too_large' // 413
  | 'rate_limited' // 429
  | 'unavailable' // 503
  | 'server' // autres 5xx
  | 'network';

export class ApiError extends Error {
  constructor(
    public kind: ApiErrorKind,
    public status: number,
    message: string,
    /** Identifiant de corrélation (RFC 9457 `traceId` ou en-tête X-Correlation-ID) : pour le diagnostic, jamais un secret. */
    public traceId?: string,
    /** Délai conseillé par le serveur (Retry-After), en secondes. */
    public retryAfter?: number,
  ) {
    super(message);
  }
}

// Jeton d'accès : en mémoire uniquement. Jamais localStorage/sessionStorage.
let accessToken: string | null = null;
let onUnauthenticated: () => void = () => {};
export const setAccessToken = (t: string | null) => { accessToken = t; };
export const setUnauthenticatedHandler = (fn: () => void) => { onUnauthenticated = fn; };

const MESSAGES: Record<ApiErrorKind, string> = {
  unauthenticated: 'Session expirée. Reconnectez-vous.',
  forbidden: "Vous n'avez pas le droit d'effectuer cette action.",
  not_found: 'Ressource introuvable.',
  conflict: 'Cette opération n’est pas possible dans l’état actuel : déjà effectuée, en cours ou devenue impossible.',
  invalid: 'Les données envoyées sont refusées. Vérifiez le fichier ou le formulaire.',
  too_large: 'Le fichier est trop volumineux.',
  rate_limited: 'Trop de demandes. Réessayez dans quelques instants.',
  unavailable: 'Service momentanément indisponible. Réessayez plus tard.',
  server: 'Erreur du serveur. Réessayez plus tard.',
  network: 'Serveur injoignable. Vérifiez votre connexion.',
};

export function kindFromStatus(status: number): ApiErrorKind {
  if (status === 401) return 'unauthenticated';
  if (status === 403) return 'forbidden';
  if (status === 404) return 'not_found';
  if (status === 409) return 'conflict';
  if (status === 413) return 'too_large';
  if (status === 422 || status === 400) return 'invalid';
  if (status === 429) return 'rate_limited';
  if (status === 503) return 'unavailable';
  return 'server';
}

/** Identifiant de corrélation : forme restreinte pour pouvoir l'afficher et le copier sans risque. */
const TRACE_ID = /^[A-Za-z0-9._-]{8,64}$/;
const cleanTrace = (v: unknown): string | undefined => (typeof v === 'string' && TRACE_ID.test(v) ? v : undefined);

/** Lit une réponse d'erreur RFC 9457 (application/problem+json). Tolère tout autre corps (HTML, vide, texte). */
async function readProblem(res: Response): Promise<ProblemDetails> {
  const headerTrace = cleanTrace(res.headers.get('X-Correlation-ID'));
  let body: ProblemDetails = {};
  if (/json/i.test(res.headers.get('Content-Type') ?? '')) {
    try {
      const parsed: unknown = await res.json();
      if (parsed && typeof parsed === 'object') body = parsed as ProblemDetails;
    } catch { /* corps JSON invalide : on ignore */ }
  }
  return { ...body, traceId: cleanTrace(body.traceId) ?? headerTrace };
}

function retryAfterSeconds(res: Response): number | undefined {
  const n = Number(res.headers.get('Retry-After'));
  return Number.isInteger(n) && n > 0 && n <= 3600 ? n : undefined;
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (!headers.has('Accept')) headers.set('Accept', 'application/json, application/problem+json');
  if (accessToken) headers.set('Authorization', `Bearer ${accessToken}`);
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  let res: Response;
  try {
    res = await fetch(`${API_BASE}/api${path}`, { ...init, headers, credentials: 'same-origin', cache: 'no-store' });
  } catch {
    throw new ApiError('network', 0, MESSAGES.network);
  }

  if (res.ok) return res;

  const kind = kindFromStatus(res.status);
  const problem = await readProblem(res);
  if (kind === 'unauthenticated') onUnauthenticated();
  // Le texte affiché vient toujours de MESSAGES : jamais title/detail du serveur (SR-ERR-01, pas de détail interne).
  throw new ApiError(kind, res.status, MESSAGES[kind], problem.traceId, retryAfterSeconds(res));
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await request(path, init);
  return (res.status === 204 ? undefined : await res.json()) as T;
}

export async function apiWithStatus<T>(path: string, init: RequestInit = {}): Promise<{ status: number; body: T }> {
  const res = await request(path, init);
  return { status: res.status, body: (res.status === 204 ? undefined : await res.json()) as T };
}

export const apiBlob = async (path: string, extra: Record<string, string> = {}): Promise<Blob> =>
  (await request(path, { headers: { Accept: '*/*', ...extra } })).blob();

/** Message affichable : texte générique + délai conseillé + référence de corrélation à communiquer au support. */
export function errorMessage(e: unknown): string {
  if (!(e instanceof ApiError)) return 'Une erreur inattendue est survenue.';
  let m = e.message;
  if (e.retryAfter) m += ` Réessayez dans ${e.retryAfter} s.`;
  if (e.traceId) m += ` (Référence : ${e.traceId})`;
  return m;
}
