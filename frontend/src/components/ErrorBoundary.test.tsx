import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ErrorBoundary from './ErrorBoundary';
import { Status } from './State';

afterEach(() => vi.restoreAllMocks());

function Boom(): never { throw new Error('detail-interne'); }

describe('affichage des erreurs', () => {
  it('remplace l’écran blanc sans montrer le détail', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    render(<ErrorBoundary><Boom /></ErrorBoundary>);
    expect(screen.getByRole('alert')).toHaveTextContent(/une erreur est survenue/i);
    expect(screen.queryByText(/detail-interne/)).not.toBeInTheDocument();
  });

  it('propose de réessayer', async () => {
    const retry = vi.fn();
    render(<Status loading={false} error="Service momentanément indisponible." onRetry={retry} />);
    await userEvent.click(screen.getByRole('button', { name: 'Réessayer' }));
    expect(retry).toHaveBeenCalledOnce();
  });
});
