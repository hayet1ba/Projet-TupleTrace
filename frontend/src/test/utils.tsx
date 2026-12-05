import { render } from '@testing-library/react';
import type { ReactElement } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect } from 'vitest';
import { axe } from 'vitest-axe';
import * as matchers from 'vitest-axe/matchers';
import type { Role } from '../api/types';
import { AuthProvider } from '../auth/AuthContext';
import { MOCK_USERS } from '../mocks/data';

expect.extend(matchers);

/** Par défaut le jeton de test porte tous les scopes métier ; passer '' pour tester l'écran d'autorisation. */
export const ALL_SCOPES = 'profile datasets:read datasets:import datasets:protect audit:read copies:download distributions:validate';

export function renderAs(role: Role, ui: ReactElement, path = '/', scope = ALL_SCOPES) {
  return render(
    <MemoryRouter initialEntries={[path]}><AuthProvider initialUser={MOCK_USERS[role]} initialScope={scope}>{ui}</AuthProvider></MemoryRouter>,
  );
}
export { axe };
