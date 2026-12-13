import { describe, expect, it } from 'vitest';
import { NAV, canSee, hasPermission, parsePermissions } from './roles';

describe('navigation par rôle', () => {
  const visible = (role: Parameters<(typeof NAV)[number]['roles']['includes']>[0]) =>
    NAV.filter((n) => n.roles.includes(role)).map((n) => n.to);

  it("l'administrateur n'a aucun accès aux jeux de données (SR-AUZ-06)", () => {
    expect(visible('admin')).not.toContain('/datasets');
  });
  it('le destinataire ne voit que sa copie', () => {
    expect(visible('recipient')).toEqual(['/', '/copies', '/account']);
  });
});

describe('permissions dynamiques (GET /api/auth/me)', () => {
  it('ne garde que les identifiants ressource:action, sans doublon', () => {
    expect(parsePermissions(['datasets:read', 'datasets:read', 'X:y', 'a b:c', 42, 'iam:admin']))
      .toEqual(['datasets:read', 'iam:admin']);
    expect(parsePermissions(undefined)).toBeUndefined();
    expect(parsePermissions('datasets:read')).toBeUndefined();
  });
  it("sans permissions exposées, seuls les rôles décident (serveur plus ancien)", () => {
    expect(hasPermission({}, ['datasets:read'])).toBe(true);
    expect(hasPermission(null, ['datasets:read'])).toBe(true);
  });
  it('une permission retirée masque le menu, même si le rôle reste', () => {
    const owner = { roles: ['owner' as const], permissions: ['datasets:read'] };
    const item = (to: string) => NAV.find((n) => n.to === to)!;
    expect(canSee(owner, item('/datasets'))).toBe(true);
    expect(canSee(owner, item('/datasets/import'))).toBe(false);
    expect(canSee({ ...owner, permissions: [] }, item('/datasets'))).toBe(false);
  });
});
