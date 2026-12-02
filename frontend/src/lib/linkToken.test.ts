import { describe, expect, it, vi } from 'vitest';
import { passwordProblem, readLinkToken } from './linkToken';

const TOKEN = 'a'.repeat(40); // valeur factice répétitive (pas un secret)
const loc = (hash = '', search = '') => ({ hash, search, pathname: '/activation' });

describe('jeton de lien', () => {
  it('lit le fragment et nettoie l’adresse', () => {
    const clean = vi.fn();
    expect(readLinkToken(loc(`#token=${TOKEN}`), clean)).toBe(TOKEN);
    expect(clean).toHaveBeenCalledWith('/activation');
  });
  it('accepte aussi la query, nettoyée de la même façon', () => {
    const clean = vi.fn();
    expect(readLinkToken(loc('', `?token=${TOKEN}`), clean)).toBe(TOKEN);
    expect(clean).toHaveBeenCalledWith('/activation');
  });
  it('refuse l’absence, le doublon et une forme invalide, mais nettoie quand même', () => {
    const clean = vi.fn();
    expect(readLinkToken(loc(), clean)).toBeNull();
    expect(readLinkToken(loc(`#token=${TOKEN}&token=${TOKEN}`), clean)).toBeNull();
    expect(readLinkToken(loc('', '?token=court'), clean)).toBeNull();
    expect(readLinkToken(loc('', '?token=<script>alert(1)</script>aaaaaaaaaaaa'), clean)).toBeNull();
    expect(clean).toHaveBeenCalledTimes(4);
  });
});

describe('profil de mot de passe', () => {
  it('exige 12 points de code, une limite haute et la confirmation', () => {
    expect(passwordProblem('court', 'court')).toMatch(/12/);
    expect(passwordProblem('a'.repeat(1025), 'a'.repeat(1025))).toMatch(/trop long/);
    expect(passwordProblem('un mot de passe long', 'autre chose long')).toMatch(/ne correspondent pas/);
    expect(passwordProblem('un mot de passe long', 'un mot de passe long')).toBeNull();
  });
  it('compte les points de code, pas les unités UTF-16', () => {
    const emoji = '😀'.repeat(12); // 12 points de code, 24 unités UTF-16
    expect(passwordProblem(emoji, emoji)).toBeNull();
    expect(passwordProblem('😀'.repeat(11), '😀'.repeat(11))).toMatch(/12/);
  });
  it('ne transforme pas les espaces', () => {
    const spaced = ' '.repeat(12);
    expect(passwordProblem(spaced, spaced)).toBeNull();
  });
});
