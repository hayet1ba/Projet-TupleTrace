import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import AuthCallback from '../pages/AuthCallback';
import { AuthProvider } from './AuthContext';
import { beginAuthorization } from './pkce';

vi.mock('./redirect', () => ({ goTo: vi.fn() }));

function fakeToken(sub: string): string {
  const payload = new TextEncoder().encode(JSON.stringify({ sub, exp: new Date(Date.now() + 15 * 60_000).toISOString(), auth_time: new Date().toISOString() }));
  const bytes = new Uint8Array(payload.length + 64);
  bytes.set(payload);
  return `v4.public.${btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')}`;
}
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

beforeEach(() => sessionStorage.clear());
afterEach(() => vi.restoreAllMocks());

async function callback(scope: string, sub: string) {
  const url = await beginAuthorization([scope as 'profile'], globalThis.location.origin, '/datasets');
  const state = new URL(url, globalThis.location.origin).searchParams.get('state')!;
  globalThis.history.replaceState(null, '', `/auth/callback?code=c&state=${state}`);
  const calls: string[] = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
    calls.push(String(input));
    if (String(input).endsWith('/api/oauth/token')) return json(200, { access_token: fakeToken(sub), token_type: 'Bearer', expires_in: 900, scope });
    if (String(input).endsWith('/api/auth/me')) return json(200, { id: sub, org: 'o', roles: ['PROPRIETAIRE'] });
    throw new Error(`appel inattendu ${String(input)}`);
  });
  render(
    <MemoryRouter initialEntries={['/auth/callback']}>
      <AuthProvider><Routes>
        <Route path="/auth/callback" element={<AuthCallback />} />
        <Route path="/datasets" element={<p>liste</p>} />
        <Route path="/login" element={<p>login</p>} />
      </Routes></AuthProvider>
    </MemoryRouter>,
  );
  return calls;
}

describe('jetons métier et profil', () => {
  it('un jeton datasets:read ne passe pas par /auth/me et reprend le profil du même sujet', async () => {
    sessionStorage.setItem('tt.profile', JSON.stringify({ sub: 'user-1', displayName: 'Ada', roles: ['owner'] }));
    const calls = await callback('datasets:read', 'user-1');
    expect(await screen.findByText('liste')).toBeInTheDocument();
    expect(calls.some((u) => u.endsWith('/api/auth/me'))).toBe(false);
  });

  it('refuse le profil d’une autre personne (sujet différent)', async () => {
    sessionStorage.setItem('tt.profile', JSON.stringify({ sub: 'autre', displayName: 'Bob', roles: ['admin'] }));
    await callback('datasets:read', 'user-1');
    expect(await screen.findByRole('alert')).toHaveTextContent(/connectez-vous d’abord/i);
  });

  it('refuse un jeton métier sans connexion « profile » préalable', async () => {
    await callback('datasets:import', 'user-1');
    expect(await screen.findByRole('alert')).toHaveTextContent(/connectez-vous d’abord/i);
  });
});
