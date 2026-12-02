import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { goTo } from '../auth/redirect';
import DatasetDetail from '../pages/DatasetDetail';
import { renderAs } from '../test/utils';
import RequireScope from './RequireScope';

vi.mock('../auth/redirect', () => ({ goTo: vi.fn() }));
beforeEach(() => { sessionStorage.clear(); vi.mocked(goTo).mockClear(); });

const scopeOf = () => new URL(vi.mocked(goTo).mock.calls[0][0], 'https://dev.tuple-trace.me:8443').searchParams.get('scope');

describe('un scope par opération métier', () => {
  it('sans le scope : explication puis redirection avec CE scope seulement', async () => {
    renderAs('owner', <Routes><Route element={<RequireScope scope="datasets:import" />}><Route path="/i" element={<p>import ok</p>} /></Route></Routes>, '/i', 'profile');
    expect(screen.queryByText('import ok')).toBeNull();
    expect(screen.getByRole('heading', { name: /autorisation nécessaire/i })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /autoriser/i }));
    await waitFor(() => expect(goTo).toHaveBeenCalledOnce());
    expect(scopeOf()).toBe('datasets:import');
  });

  it('avec le scope : affiche la page', () => {
    renderAs('owner', <Routes><Route element={<RequireScope scope="datasets:import" />}><Route path="/i" element={<p>import ok</p>} /></Route></Routes>, '/i', 'datasets:import');
    expect(screen.getByText('import ok')).toBeInTheDocument();
  });

  it('détail sans aucun scope métier : demande datasets:read', async () => {
    renderAs('owner', <Routes><Route path="/datasets/:id" element={<DatasetDetail />} /></Routes>, '/datasets/mock-2', 'profile');
    await userEvent.click(screen.getByRole('button', { name: /autoriser/i }));
    await waitFor(() => expect(goTo).toHaveBeenCalledOnce());
    expect(scopeOf()).toBe('datasets:read');
  });

  it('détail avec datasets:read seul : « Protéger » redirige vers datasets:protect', async () => {
    renderAs('owner', <Routes><Route path="/datasets/:id" element={<DatasetDetail />} /></Routes>, '/datasets/mock-2', 'datasets:read');
    await userEvent.click(await screen.findByRole('button', { name: 'Protéger' }));
    await waitFor(() => expect(goTo).toHaveBeenCalledOnce());
    expect(scopeOf()).toBe('datasets:protect');
  });

  it('détail avec datasets:protect seul : écran de confirmation, sans lecture', async () => {
    renderAs('owner', <Routes><Route path="/datasets/:id" element={<DatasetDetail />} /></Routes>, '/datasets/mock-2', 'datasets:protect');
    await userEvent.click(screen.getByRole('button', { name: /confirmer la protection/i }));
    expect(await screen.findByRole('status')).toHaveTextContent(/jeu protégé/i);
  });
});
