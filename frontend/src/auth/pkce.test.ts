import { beforeEach, describe, expect, it } from 'vitest';
import {
  CALLBACK_PATH, OAUTH_CLIENT_ID, PENDING_TTL_MS, base64Url, beginAuthorization, buildAuthorizeUrl, challengeFor,
  clearPending, consumeCallback, safeReturnTo, generateState, generateVerifier, safeEqual, tokenRequestBody,
} from './pkce';

const ORIGIN = 'https://dev.tuple-trace.me:8443';
const VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/; // même règle que Pkce.java
const CHALLENGE_RE = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/; // même règle que Pkce.java

beforeEach(() => sessionStorage.clear());

describe('primitives PKCE', () => {
  it('reproduit le vecteur de test RFC 7636 (annexe B)', async () => {
    expect(await challengeFor('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'))
      .toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });

  it('encode en Base64URL sans remplissage ni "+" "/"', () => {
    expect(base64Url(new Uint8Array([251, 255, 254]))).toBe('-__-');
    expect(base64Url(new Uint8Array([1]))).toBe('AQ');
  });

  it('génère des verifiers conformes au serveur et jamais répétés', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const v = generateVerifier();
      expect(v).toMatch(VERIFIER_RE);
      seen.add(v);
    }
    expect(seen.size).toBe(50);
  });

  it('produit un challenge accepté par la regex du serveur', async () => {
    for (let i = 0; i < 20; i++) expect(await challengeFor(generateVerifier())).toMatch(CHALLENGE_RE);
  });

  it('génère un state ASCII imprimable de longueur valide', () => {
    const s = generateState();
    expect(s).toMatch(/^[\x20-\x7e]{1,512}$/);
    expect(s).not.toBe(generateState());
  });

  it('safeEqual compare strictement', () => {
    expect(safeEqual('abc', 'abc')).toBe(true);
    expect(safeEqual('abc', 'abd')).toBe(false);
    expect(safeEqual('abc', 'abcd')).toBe(false);
  });
});

describe('demande d’autorisation', () => {
  it('construit une URL /api/oauth/authorize complète et canonique', () => {
    const url = new URL(buildAuthorizeUrl({
      redirectUri: `${ORIGIN}${CALLBACK_PATH}`, state: 's', challenge: 'c', scopes: ['profile', 'mfa:revoke'],
    }), ORIGIN);
    expect(url.pathname).toBe('/api/oauth/authorize');
    expect(Object.fromEntries(url.searchParams)).toEqual({
      response_type: 'code', client_id: OAUTH_CLIENT_ID, redirect_uri: `${ORIGIN}/auth/callback`,
      state: 's', code_challenge: 'c', code_challenge_method: 'S256', scope: 'mfa:revoke profile',
    });
  });

  it('cible l’hôte de l’API quand il est distinct de la PWA', () => {
    const u = buildAuthorizeUrl({ redirectUri: `${ORIGIN}/auth/callback`, state: 's', challenge: 'c', scopes: ['profile'],
      apiBase: 'https://api.dev.tuple-trace.me:8443' });
    expect(u.startsWith('https://api.dev.tuple-trace.me:8443/api/oauth/authorize?')).toBe(true);
    expect(new URL(u).searchParams.get('redirect_uri')).toBe(`${ORIGIN}/auth/callback`);
  });

  it('omet scope lorsqu’aucun scope n’est demandé', () => {
    expect(buildAuthorizeUrl({ redirectUri: 'https://x/cb', state: 's', challenge: 'c', scopes: [] })).not.toContain('scope=');
  });

  it('mémorise verifier et state, sans les mettre dans l’URL', async () => {
    const url = await beginAuthorization(['profile'], ORIGIN);
    const stored = JSON.parse(sessionStorage.getItem('tt.oauth.pending')!);
    const params = new URL(url, ORIGIN).searchParams;
    expect(params.get('state')).toBe(stored.state);
    expect(params.get('code_challenge')).toBe(await challengeFor(stored.verifier));
    expect(url).not.toContain(stored.verifier);
  });
});

describe('callback', () => {
  async function started() {
    const url = await beginAuthorization(['profile'], ORIGIN);
    return new URL(url, ORIGIN).searchParams.get('state')!;
  }

  it('rend le code et le verifier quand le state correspond, puis efface les données du flux', async () => {
    const state = await started();
    const r = consumeCallback(`?code=abc&state=${state}`);
    expect(r).toMatchObject({ kind: 'code', code: 'abc', redirectUri: `${ORIGIN}/auth/callback` });
    expect(sessionStorage.getItem('tt.oauth.pending')).toBeNull();
  });

  it('refuse un state différent et détruit quand même le flux', async () => {
    await started();
    expect(consumeCallback('?code=abc&state=autre')).toEqual({ kind: 'error', reason: 'invalid_state' });
    expect(sessionStorage.getItem('tt.oauth.pending')).toBeNull();
  });

  it('refuse un state absent ou dupliqué', async () => {
    const state = await started();
    expect(consumeCallback('?code=abc')).toMatchObject({ reason: 'invalid_state' });
    const again = await started();
    expect(consumeCallback(`?code=abc&state=${again}&state=${state}`)).toMatchObject({ reason: 'invalid_state' });
  });

  it('interdit le rejeu : un second callback n’a plus de flux', async () => {
    const state = await started();
    expect(consumeCallback(`?code=abc&state=${state}`).kind).toBe('code');
    expect(consumeCallback(`?code=abc&state=${state}`)).toEqual({ kind: 'error', reason: 'no_flow' });
  });

  it('signale un refus utilisateur (access_denied) avec le state valide', async () => {
    const state = await started();
    expect(consumeCallback(`?error=access_denied&state=${state}`)).toEqual({ kind: 'error', reason: 'denied' });
  });

  it('traite les autres erreurs serveur sans les afficher telles quelles', async () => {
    const state = await started();
    expect(consumeCallback(`?error=temporarily_unavailable&state=${state}`)).toEqual({ kind: 'error', reason: 'server_error' });
  });

  it('refuse un callback sans code ni erreur, ou avec un code dupliqué', async () => {
    let state = await started();
    expect(consumeCallback(`?state=${state}`)).toEqual({ kind: 'error', reason: 'malformed' });
    state = await started();
    expect(consumeCallback(`?code=a&code=b&state=${state}`)).toEqual({ kind: 'error', reason: 'malformed' });
  });

  it('refuse un flux expiré', async () => {
    const state = await started();
    expect(consumeCallback(`?code=abc&state=${state}`, Date.now() + PENDING_TTL_MS + 1000))
      .toEqual({ kind: 'error', reason: 'expired' });
  });

  it('refuse un callback sans flux ou avec des données corrompues', () => {
    expect(consumeCallback('?code=abc&state=x')).toEqual({ kind: 'error', reason: 'no_flow' });
    sessionStorage.setItem('tt.oauth.pending', '{pas du json');
    expect(consumeCallback('?code=abc&state=x')).toEqual({ kind: 'error', reason: 'no_flow' });
  });

  it('restitue le chemin de retour mémorisé, sinon rien', async () => {
    const url = await beginAuthorization(['profile'], ORIGIN, '/account');
    const state = new URL(url, ORIGIN).searchParams.get('state')!;
    expect(consumeCallback(`?code=abc&state=${state}`)).toMatchObject({ kind: 'code', returnTo: '/account' });
    const sans = new URL(await beginAuthorization(['profile'], ORIGIN), ORIGIN).searchParams.get('state')!;
    expect(consumeCallback(`?code=abc&state=${sans}`)).toMatchObject({ kind: 'code', returnTo: undefined });
  });

  it('clearPending est idempotent', () => {
    clearPending();
    clearPending();
    expect(sessionStorage.getItem('tt.oauth.pending')).toBeNull();
  });
});

describe('échange du code', () => {
  it('encode le corps form-urlencoded attendu par /api/oauth/token, sans secret', () => {
    const body = new URLSearchParams(tokenRequestBody('c0de', 'v'.repeat(43), `${ORIGIN}/auth/callback`));
    expect(Object.fromEntries(body)).toEqual({
      grant_type: 'authorization_code', code: 'c0de', client_id: OAUTH_CLIENT_ID,
      redirect_uri: `${ORIGIN}/auth/callback`, code_verifier: 'v'.repeat(43),
    });
    expect(body.has('client_secret')).toBe(false);
  });
});

describe('chemin de retour', () => {
  it('accepte uniquement un chemin interne', () => {
    expect(safeReturnTo('/datasets/12')).toBe('/datasets/12');
    expect(safeReturnTo('/account?x=1')).toBe('/account?x=1');
    for (const bad of ['https://evil.example', '//evil.example', '/\\evil', 'account', '', undefined, 42, '/login', '/auth/callback?x'])
      expect(safeReturnTo(bad)).toBeUndefined();
  });
});
