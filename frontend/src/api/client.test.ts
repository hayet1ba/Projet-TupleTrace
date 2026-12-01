import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError, errorMessage, kindFromStatus, setUnauthenticatedHandler } from './client';

const respond = (status: number, body: unknown = {}) =>
  vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify(body), { status }));

afterEach(() => vi.restoreAllMocks());

describe('client API', () => {
  it('associe chaque statut HTTP à une catégorie', () => {
    expect(kindFromStatus(401)).toBe('unauthenticated');
    expect(kindFromStatus(403)).toBe('forbidden');
    expect(kindFromStatus(422)).toBe('invalid');
    expect(kindFromStatus(413)).toBe('too_large');
    expect(kindFromStatus(429)).toBe('rate_limited');
    expect(kindFromStatus(503)).toBe('unavailable');
    expect(kindFromStatus(500)).toBe('server');
  });

  it('déclenche la déconnexion sur 401', async () => {
    const handler = vi.fn();
    setUnauthenticatedHandler(handler);
    respond(401);
    await expect(api('/datasets')).rejects.toBeInstanceOf(ApiError);
    expect(handler).toHaveBeenCalledOnce();
  });

  it("n'expose pas le détail interne d'une erreur 500", async () => {
    respond(500, { detail: 'java.lang.NullPointerException at ...' });
    await expect(api('/datasets')).rejects.toMatchObject({ kind: 'server' });
  });

  it('désactive le cache navigateur', async () => {
    const spy = respond(200, []);
    await api('/datasets');
    expect(spy.mock.calls[0][1]).toMatchObject({ cache: 'no-store' });
  });

  const problem = (status: number, body: unknown, headers: Record<string, string> = {}) =>
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify(body), {
      status, headers: { 'Content-Type': 'application/problem+json', ...headers } }));

  it('lit le traceId d’une réponse RFC 9457 sans afficher title/detail du serveur', async () => {
    problem(422, { type: 'about:blank', title: 'org.postgresql.util.PSQLException', detail: 'SELECT * FROM tt.secret', status: 422,
      traceId: '3f2b8c1e-9a4d-4e7b-8d21-0c5a6b7e9f10' });
    const err = await api('/datasets').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).traceId).toBe('3f2b8c1e-9a4d-4e7b-8d21-0c5a6b7e9f10');
    expect(errorMessage(err)).toContain('Référence : 3f2b8c1e-9a4d-4e7b-8d21-0c5a6b7e9f10');
    expect(errorMessage(err)).not.toMatch(/postgresql|SELECT/i);
  });

  it('retombe sur l’en-tête X-Correlation-ID et rejette un identifiant suspect', async () => {
    problem(403, {}, { 'X-Correlation-ID': 'abcdef12-0000-4000-8000-000000000001' });
    expect(await api('/x').catch((e: unknown) => (e as ApiError).traceId)).toBe('abcdef12-0000-4000-8000-000000000001');
    problem(500, { traceId: '<script>alert(1)</script>' });
    expect(await api('/x').catch((e: unknown) => (e as ApiError).traceId)).toBeUndefined();
  });

  it('distingue 413, 429 (avec Retry-After) et 503', async () => {
    problem(413, {});
    await expect(api('/x')).rejects.toMatchObject({ kind: 'too_large' });
    problem(429, {}, { 'Retry-After': '30' });
    expect(errorMessage(await api('/x').catch((e: unknown) => e))).toMatch(/Réessayez dans 30 s/);
    problem(503, {});
    await expect(api('/x')).rejects.toMatchObject({ kind: 'unavailable' });
  });

  it('tolère un corps non JSON (page HTML d’un proxy)', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('<html>502</html>', { status: 502, headers: { 'Content-Type': 'text/html' } }));
    await expect(api('/x')).rejects.toMatchObject({ kind: 'server', status: 502 });
  });
});
