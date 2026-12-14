import { screen } from '@testing-library/react';
import type { ReactElement } from 'react';
import { describe, expect, it } from 'vitest';
import type { Role } from '../api/types';
import { axe, renderAs } from '../test/utils';
import Account from './Account';
import Admin from './Admin';
import Audit from './Audit';
import Dashboard from './Dashboard';
import Datasets from './Datasets';
import Distributions from './Distributions';
import Investigations from './Investigations';
import MyCopy from './MyCopy';
import Recipients from './Recipients';

/**
 * Contrôle automatique axe de chaque écran (règles WCAG applicables dans jsdom). Les contrastes et le focus réels
 * ne se mesurent pas dans jsdom : voir docs/ACCESSIBILITE.md pour la vérification manuelle.
 */
const SCREENS: { name: string; role: Role; ui: ReactElement; ready: () => Promise<unknown> }[] = [
  { name: 'tableau de bord', role: 'owner', ui: <Dashboard />, ready: () => screen.findByRole('heading', { level: 1 }) },
  { name: 'jeux de données', role: 'owner', ui: <Datasets />, ready: () => screen.findByText('mesures_capteurs_demo.csv') },
  { name: 'distributions', role: 'owner', ui: <Distributions />, ready: () => screen.findByRole('heading', { level: 1, name: 'Distributions' }) },
  { name: 'destinataires', role: 'manager', ui: <Recipients />, ready: () => screen.findByText('Aucun destinataire.') },
  { name: 'ma copie', role: 'recipient', ui: <MyCopy />, ready: () => screen.findByRole('button', { name: /télécharger la copie/i }) },
  { name: 'investigations', role: 'investigator', ui: <Investigations />, ready: () => screen.findByRole('heading', { level: 1, name: 'Investigations' }) },
  { name: 'administration', role: 'admin', ui: <Admin />, ready: () => screen.findByRole('heading', { level: 1, name: 'Administration' }) },
  { name: 'journal d’audit', role: 'auditor', ui: <Audit />, ready: () => screen.findByText('DATASET_IMPORTED') },
  { name: 'mon compte', role: 'owner', ui: <Account />, ready: () => screen.findByRole('heading', { level: 1, name: 'Mon compte' }) },
];

describe('accessibilité automatique par écran', () => {
  for (const s of SCREENS) {
    it(s.name, async () => {
      const { container } = renderAs(s.role, s.ui);
      await s.ready();
      expect(await axe(container)).toHaveNoViolations();
    });
  }

  it('chaque tableau a une légende', async () => {
    const { container } = renderAs('owner', <Datasets />);
    await screen.findByText('mesures_capteurs_demo.csv');
    for (const table of container.querySelectorAll('table')) expect(table.querySelector('caption')).not.toBeNull();
  });
});
