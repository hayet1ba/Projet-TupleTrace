import { describe, expect, it } from 'vitest';

const sources = import.meta.glob<string>(['./**/*.{ts,tsx}', '!./**/*.test.{ts,tsx}', '!./test/**'],
  { query: '?raw', import: 'default', eager: true });
const using = (pattern: RegExp) => Object.keys(sources).filter((f) => pattern.test(sources[f])).sort();

describe('règles de sécurité du code source', () => {
  it('analyse bien les sources', () => expect(Object.keys(sources).length).toBeGreaterThan(20));
  it('aucune écriture dans localStorage ni IndexedDB', () => expect(using(/localStorage\.setItem|localStorage\[|indexedDB\./)).toEqual([]));
  it('sessionStorage réservé au flux PKCE et au profil', () =>
    expect(using(/sessionStorage\.setItem/)).toEqual(['./auth/AuthContext.tsx', './auth/pkce.ts']));
  it('rien n’est écrit dans la console', () => expect(using(/console\.[a-z]+\(/)).toEqual([]));
  it('aucun HTML injecté', () => expect(using(/dangerouslySetInnerHTML|innerHTML\s*=/)).toEqual([]));
  it('aucun style en ligne (CSP style-src self)', () => expect(using(/style=\{/)).toEqual([]));
});
