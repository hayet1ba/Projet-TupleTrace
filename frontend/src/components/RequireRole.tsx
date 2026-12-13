import { Navigate, Outlet, useLocation } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';
import type { Role } from '../api/types';
import { hasAny, hasPermission } from '../auth/roles';

/**
 * Confort d'affichage uniquement : le serveur applique les vraies règles (CdC §9.5, F1).
 * `permissions` : une seule suffit ; ignorées si le profil n'en expose pas (serveur plus ancien).
 */
export default function RequireRole({ roles, permissions }: { roles?: Role[]; permissions?: string[] }) {
  const { user } = useAuth();
  const loc = useLocation();
  if (!user) return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
  if (!hasAny(user, roles) || !hasPermission(user, permissions)) return <Navigate to="/" replace />;
  return <Outlet />;
}
