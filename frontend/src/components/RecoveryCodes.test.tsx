import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderAs, axe } from '../test/utils';
import RecoveryCodes from './RecoveryCodes';

afterEach(() => vi.restoreAllMocks());
const SCOPE = 'iam:recovery';

describe('codes de secours', () => {
  it('demande l’autorisation dédiée sans le scope', () => {
    renderAs('recipient', <RecoveryCodes />, '/account', 'profile');
    expect(screen.getByRole('button', { name: 'Autoriser' })).toBeInTheDocument();
  });

  it('n’est pas proposé à un compte privilégié', () => {
    const { container } = renderAs('owner', <RecoveryCodes />, '/account', SCOPE);
    expect(container).toBeEmptyDOMElement();
  });

  it('refuse un code mal formé sans appeler le serveur', async () => {
    const spy = vi.spyOn(globalThis, 'fetch');
    const { container } = renderAs('recipient', <RecoveryCodes />, '/account', SCOPE);
    await userEvent.type(screen.getByLabelText(/6 chiffres/i), '12');
    await userEvent.click(screen.getByRole('button', { name: /générer/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/6 chiffres/);
    expect(spy).not.toHaveBeenCalled();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('affiche les codes sans les stocker, puis les masque', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({ codes: ['code-secret'] }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }));
    sessionStorage.clear();
    renderAs('recipient', <RecoveryCodes />, '/account', SCOPE);
    await userEvent.type(screen.getByLabelText(/6 chiffres/i), '123456');
    await userEvent.click(screen.getByRole('button', { name: /générer/i }));
    expect(await screen.findByText('code-secret')).toBeInTheDocument();
    expect(JSON.stringify({ ...sessionStorage, ...localStorage })).not.toContain('code-secret');
    await userEvent.click(screen.getByRole('button', { name: /masquer/i }));
    expect(screen.queryByText('code-secret')).not.toBeInTheDocument();
  });
});
