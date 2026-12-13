import type { Role } from '../api/types';

export const ROLE_LABELS: Record<Role, string> = {
  owner: 'Propriétaire',
  manager: 'Gestionnaire de distribution',
  recipient: 'Destinataire',
  investigator: 'Enquêteur',
  admin: 'Administrateur technique',
  auditor: 'Auditeur',
};

/** Noms de rôles du backend (table role_assignment) -> rôles de l'interface. */
export const BACKEND_ROLES: Record<string, Role> = {
  PROPRIETAIRE: 'owner', GESTIONNAIRE: 'manager', DESTINATAIRE: 'recipient',
  ENQUETEUR: 'investigator', ADMINISTRATEUR: 'admin', AUDITEUR: 'auditor',
};
/** Rôles soumis au TOTP (SR-AUT-02, privileged_role en V7). */
export const PRIVILEGED: Role[] = ['owner', 'admin', 'auditor'];
const ALL: Role[] = ['owner', 'manager', 'recipient', 'investigator', 'admin', 'auditor'];

export const hasAny = (user: { roles: Role[] } | null, roles?: Role[]) =>
  !roles || !!user?.roles.some((r) => roles.includes(r));
export const roleText = (user: { roles: Role[] }) =>
  user.roles.map((r) => ROLE_LABELS[r]).join(', ') || 'Rôle non communiqué';

/** Identifiants de permissions : « ressource:action », en minuscules (catalogue IAM). Tout autre texte est ignoré. */
const PERMISSION = /^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$/;
/** Lit `permissions` de GET /api/auth/me. Absent ou invalide : undefined (on retombe sur les rôles seuls). */
export function parsePermissions(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  return [...new Set(raw.filter((p): p is string => typeof p === 'string' && p.length <= 64 && PERMISSION.test(p)))].slice(0, 64);
}
/**
 * Confort d'affichage : sans exigence, ou si le profil n'expose pas de permissions, on ne masque rien ;
 * sinon une seule des permissions demandées suffit. Le serveur contrôle toujours (F1).
 */
export const hasPermission = (user: { permissions?: string[] } | null, any?: string[]) =>
  !any || !user?.permissions || any.some((p) => user.permissions!.includes(p));
export const canSee = (user: { roles: Role[]; permissions?: string[] } | null, item: { roles?: Role[]; permissions?: string[] }) =>
  hasAny(user, item.roles) && hasPermission(user, item.permissions);

export interface NavItem { to: string; label: string; roles: Role[]; permissions?: string[] }

// Reflète la matrice des droits (CdC §5). Le serveur reste l'autorité (F1).
export const NAV: NavItem[] = [
  { to: '/', label: 'Tableau de bord', roles: ['owner', 'manager', 'recipient', 'investigator', 'admin', 'auditor'] },
  { to: '/datasets', label: 'Jeux de données', roles: ['owner'], permissions: ['datasets:read'] },
  { to: '/datasets/import', label: 'Importer un CSV', roles: ['owner'], permissions: ['datasets:import'] },
  { to: '/distributions', label: 'Distributions', roles: ['owner', 'manager'], permissions: ['distributions:prepare', 'distributions:validate'] },
  { to: '/copies', label: 'Mes copies', roles: ['recipient'], permissions: ['copies:download'] },
  { to: '/investigations', label: 'Investigations', roles: ['investigator'], permissions: ['investigations:run'] },
  { to: '/admin', label: 'Administration', roles: ['admin'], permissions: ['iam:admin'] },
  { to: '/audit', label: "Journal d'audit", roles: ['auditor'], permissions: ['audit:read'] },
  { to: '/account', label: 'Mon compte', roles: ALL },
];
