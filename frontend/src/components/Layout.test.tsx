import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import Dashboard from '../pages/Dashboard';
import Datasets from '../pages/Datasets';
import { axe, renderAs } from '../test/utils';
import Layout from './Layout';

const app = (
  <Routes>
    <Route element={<Layout />}>
      <Route index element={<Dashboard />} />
      <Route path="datasets" element={<Datasets />} />
    </Route>
  </Routes>
);

describe('structure et navigation accessibles', () => {
  it('a un lien d’évitement, un menu nommé et un seul contenu principal', async () => {
    const { container } = renderAs('owner', app);
    expect(screen.getByRole('link', { name: /aller au contenu/i })).toHaveAttribute('href', '#main');
    expect(screen.getByRole('navigation', { name: 'Navigation principale' })).toBeInTheDocument();
    expect(screen.getAllByRole('main')).toHaveLength(1);
    expect(await axe(container)).toHaveNoViolations();
  });

  it('fixe le titre du document, puis le titre et le focus à chaque changement de page', async () => {
    renderAs('owner', app);
    expect(document.title).toBe('Tableau de bord · TupleTrace');
    expect(document.getElementById('main')).not.toHaveFocus(); // pas de vol de focus au premier affichage
    const nav = within(screen.getByRole('navigation', { name: 'Navigation principale' }));
    await userEvent.click(nav.getByRole('link', { name: 'Jeux de données' }));
    await waitFor(() => expect(document.title).toBe('Jeux de données · TupleTrace'));
    expect(document.getElementById('main')).toHaveFocus();
  });

  it('marque la page courante dans le menu', async () => {
    renderAs('owner', app);
    const nav = within(screen.getByRole('navigation', { name: 'Navigation principale' }));
    expect(nav.getByRole('link', { name: 'Tableau de bord' })).toHaveAttribute('aria-current', 'page');
    await userEvent.click(nav.getByRole('link', { name: 'Jeux de données' }));
    await waitFor(() => expect(nav.getByRole('link', { name: 'Jeux de données' })).toHaveAttribute('aria-current', 'page'));
  });
});
