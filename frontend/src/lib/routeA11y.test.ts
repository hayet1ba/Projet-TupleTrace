import { describe, expect, it } from 'vitest';
import { pageTitle } from './routeA11y';

describe('titre de page', () => {
  it('ajoute le nom du site et normalise les espaces', () => {
    expect(pageTitle('Jeux de données')).toBe('Jeux de données · TupleTrace');
    expect(pageTitle('  Journal \n  d’audit ')).toBe('Journal d’audit · TupleTrace');
  });
  it('retombe sur le nom du site sans titre', () => {
    expect(pageTitle(null)).toBe('TupleTrace');
    expect(pageTitle('   ')).toBe('TupleTrace');
  });
});
