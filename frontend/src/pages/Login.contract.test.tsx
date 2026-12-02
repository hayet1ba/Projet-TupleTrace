import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthProvider } from '../auth/AuthContext';
import { beginAuthorization } from '../auth/pkce';
import { goTo } from '../auth/redirect';
import AuthCallback from './AuthCallback';
import Login from './Login';

vi.mock('../auth/redirect', () => ({ goTo: vi.fn() }));

// Faux PASETO v4.public : payload JSON + 64 octets de signature factices (seul exp/auth_time/sub sont lus).
function fakeToken(): string {
  const payload = new TextEncoder().encode(JSON.stringify({
    sub: 'user-1', exp: new Date(Date.now() + 15 * 60_000).toISOString(), auth_time: new Date().toISOString(),
  }));
  const bytes = new Uint8Array(payload.length + 64);
  bytes.set(payload);
  const b64 = btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `v4.public.${b64}`;
}

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

beforeEach(() => { sessionStorage.clear(); vi.mocked(goTo).mockClear(); });
afterEach(() => vi.restoreAllMocks());

describe('connexion OAuth Authorization Code + PKCE', () => {
  it('redirige vers /api/oauth/authorize avec un challenge S256, sans aucun appel réseau', async () => {
    const go = vi.mocked(goTo);
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    render(<MemoryRouter><AuthProvider><Login /></AuthProvider></MemoryRouter>);
    await userEvent.click(screen.getByRole('button', { name: /se connecter/i }));
    await waitFor(() => expect(go).toHaveBeenCalledOnce());
    const url = new URL(go.mock.calls[0][0], 'https://dev.tuple-trace.me:8443');
    expect(url.pathname).toBe('/api/oauth/authorize');
    expect(url.searchParams.get('code_challenge_method')).toBe('S256');
    expect(url.searchParams.get('client_id')).toBe('tupletrace-pwa');
    expect(url.searchParams.get('scope')).toBe('profile');
    expect(url.search).not.toMatch(/verifier|password/i);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  async function runCallback(tokenResponse: Response | null, query?: (state: string) => string) {
    const url = await beginAuthorization(['profile'], globalThis.location.origin, '/account');
    const state = new URL(url, globalThis.location.origin).searchParams.get('state')!;
    globalThis.history.replaceState(null, '', `/auth/callback${query ? query(state) : `?code=le-code&state=${state}`}`);
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input).endsWith('/api/oauth/token') && tokenResponse) return tokenResponse;
      if (String(input).endsWith('/api/auth/me')) return json(200, { id: 'user-1', org: 'o', roles: ['PROPRIETAIRE'] });
      throw new Error(`appel inattendu ${String(input)}`);
    });
    render(
      <MemoryRouter initialEntries={['/auth/callback']}>
        <AuthProvider><Routes>
          <Route path="/auth/callback" element={<AuthCallback />} />
          <Route path="/account" element={<p>page compte</p>} />
          <Route path="/login" element={<p>page login</p>} />
        </Routes></AuthProvider>
      </MemoryRouter>,
    );
    return fetchSpy;
  }

  it('échange le code avec le verifier, charge les rôles, puis revient à la page demandée', async () => {
    const fetchSpy = await runCallback(json(200, { access_token: fakeToken(), token_type: 'Bearer', expires_in: 900, scope: 'profile' }));
    expect(await screen.findByText('page compte')).toBeInTheDocument();
    const [, init] = fetchSpy.mock.calls.find(([u]) => String(u).endsWith('/oauth/token'))!;
    const body = new URLSearchParams(init!.body as string);
    expect(body.get('grant_type')).toBe('authorization_code');
    expect(body.get('code')).toBe('le-code');
    expect(body.get('code_verifier')).toMatch(/^[A-Za-z0-9._~-]{43,128}$/);
    expect(new Headers(init!.headers).has('Authorization')).toBe(false);
    // Rien de sensible ne reste : ni flux temporaire, ni code/state dans l'URL, ni jeton dans les stockages.
    // Seul le profil (rôles, nom) est gardé par onglet pour les jetons métier : jamais le jeton lui-même.
    expect(Object.keys(sessionStorage)).toEqual(['tt.profile']);
    expect(sessionStorage.getItem('tt.profile')).not.toMatch(/v4\.public/);
    expect(localStorage.length).toBe(0);
    expect(globalThis.location.search).toBe('');
  });

  it('refuse un state incorrect sans appeler /token', async () => {
    const fetchSpy = await runCallback(null, () => '?code=le-code&state=pirate');
    expect(await screen.findByRole('alert')).toHaveTextContent(/invalide/i);
    expect(fetchSpy.mock.calls.some(([u]) => String(u).endsWith('/oauth/token'))).toBe(false);
    expect(screen.getByRole('link', { name: /retour à la connexion/i })).toBeInTheDocument();
  });

  it('affiche un message générique quand le serveur répond invalid_grant', async () => {
    await runCallback(json(400, { error: 'invalid_grant' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/expiré ou a été refusée/i);
    expect(screen.getByRole('alert')).not.toHaveTextContent(/invalid_grant/);
  });

  it('signale le refus de l’utilisateur (access_denied)', async () => {
    await runCallback(null, (s) => `?error=access_denied&state=${s}`);
    expect(await screen.findByRole('alert')).toHaveTextContent(/refusée/i);
  });
});
