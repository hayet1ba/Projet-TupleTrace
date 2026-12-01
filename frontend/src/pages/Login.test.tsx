import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { AuthProvider } from '../auth/AuthContext';
import Login from './Login';

describe('Login', () => {
  it('affiche le titre et le bouton de connexion, sans champ de mot de passe', () => {
    render(<MemoryRouter><AuthProvider><Login /></AuthProvider></MemoryRouter>);
    expect(screen.getByRole('heading', { name: /connexion/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /se connecter/i })).toBeEnabled();
    // Les identifiants sont saisis sur le serveur d'autorisation, jamais dans React (pas de hachage ni de stockage client).
    expect(screen.queryByLabelText(/mot de passe/i)).not.toBeInTheDocument();
  });
});
