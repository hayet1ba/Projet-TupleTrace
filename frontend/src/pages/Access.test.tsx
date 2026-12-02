import { render, screen } from '@testing-library/react';
import type { ReactElement } from 'react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it } from 'vitest';
import { axe } from '../test/utils';
import { Activation, RequestReset, ResetPassword } from './Access';

const TOKEN = 'a'.repeat(40); // valeur factice répétitive (pas un secret)
const at = (path: string) => globalThis.history.replaceState(null, '', path);
const show = (ui: ReactElement) => render(<MemoryRouter>{ui}</MemoryRouter>);
afterEach(() => at('/'));

describe('activation et réinitialisation du mot de passe', () => {
  it('lien sans jeton : message d’erreur et aucun formulaire', async () => {
    at('/activation');
    show(<Activation />);
    expect(await screen.findByRole('alert')).toHaveTextContent(/invalide ou expiré/i);
    expect(screen.queryByLabelText(/nouveau mot de passe/i)).toBeNull();
  });

  it('retire le jeton de l’adresse dès la lecture', async () => {
    at(`/activation#token=${TOKEN}`);
    show(<Activation />);
    expect(await screen.findByLabelText(/nouveau mot de passe/i)).toBeInTheDocument();
    expect(globalThis.location.hash).toBe('');
    expect(globalThis.location.search).toBe('');
  });

  it('refuse un mot de passe court ou différent de sa confirmation', async () => {
    at(`/reinitialisation?token=${TOKEN}`);
    show(<ResetPassword />);
    await userEvent.type(await screen.findByLabelText('Nouveau mot de passe'), 'court');
    await userEvent.type(screen.getByLabelText(/confirmez/i), 'court');
    await userEvent.click(screen.getByRole('button', { name: /enregistrer/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/12 caractères/);
    await userEvent.clear(screen.getByLabelText('Nouveau mot de passe'));
    await userEvent.type(screen.getByLabelText('Nouveau mot de passe'), 'un mot de passe long');
    await userEvent.click(screen.getByRole('button', { name: /enregistrer/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/ne correspondent pas/);
  });

  it('succès : confirme, vide les champs et propose la connexion', async () => {
    at(`/activation#token=${TOKEN}`);
    const { container } = show(<Activation />);
    await userEvent.type(await screen.findByLabelText('Nouveau mot de passe'), 'un mot de passe long');
    await userEvent.type(screen.getByLabelText(/confirmez/i), 'un mot de passe long');
    expect(await axe(container)).toHaveNoViolations();
    await userEvent.click(screen.getByRole('button', { name: /enregistrer/i }));
    expect(await screen.findByRole('status')).toHaveTextContent(/compte est activé/i);
    expect(screen.getByRole('link', { name: /connexion/i })).toBeInTheDocument();
  });

  it('demande de lien : adresse invalide refusée, réponse uniforme sinon', async () => {
    show(<RequestReset />);
    await userEvent.type(screen.getByLabelText(/adresse e-mail/i), 'pas-une-adresse');
    await userEvent.click(screen.getByRole('button', { name: /envoyer/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/adresse e-mail valide/i);
    await userEvent.clear(screen.getByLabelText(/adresse e-mail/i));
    await userEvent.type(screen.getByLabelText(/adresse e-mail/i), 'inconnu@exemple.org');
    await userEvent.click(screen.getByRole('button', { name: /envoyer/i }));
    expect(await screen.findByRole('status')).toHaveTextContent(/si cette adresse correspond à un compte/i);
  });
});
