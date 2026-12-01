import { describe, expect, it } from 'vitest';
import { analyseCsv } from './csv';
import { buildImportConfig, resolutionFor, toleranceError } from './importConfig';

const file = new File(['x'], 'mesures.csv');

describe('config d’import (contrat Yosr)', () => {
  const { draft } = analyseCsv('record_id,sensor,temperature,humidity\n1,S1,21.37,40\n2,S2,22.5,41\n3,S1,-5.125,39\n', file);

  it('décrit toutes les colonnes avec type et rôle, sans pk ni delimiter', () => {
    const cfg = buildImportConfig(draft!, 'record_id', [{ name: 'temperature', tolerance: 0.05 }]);
    expect(cfg).toEqual({
      format: 'COMMA_DOT',
      columns: [
        { name: 'record_id', type: 'INTEGER', role: 'CLE' },
        { name: 'sensor', type: 'TEXT', role: 'INTERDIT' },
        { name: 'temperature', type: 'DECIMAL', role: 'ELIGIBLE', precision: 5, scale: 3, tolerance: 0.05 },
        { name: 'humidity', type: 'INTEGER', role: 'INTERDIT' },
      ],
    });
    expect('pk' in cfg).toBe(false);
  });

  it('tolerance seulement sur ELIGIBLE, jamais de step par défaut', () => {
    const cfg = buildImportConfig(draft!, 'record_id', [{ name: 'humidity', tolerance: 2 }]);
    expect(cfg.columns.filter((c) => c.tolerance !== undefined).map((c) => c.name)).toEqual(['humidity']);
    expect(cfg.columns.some((c) => 'step' in c)).toBe(false);
    expect(cfg.columns.find((c) => c.name === 'humidity')!.role).toBe('ELIGIBLE');
  });

  it('n’envoie name que s’il est fourni', () => {
    expect('name' in buildImportConfig(draft!, 'record_id', [])).toBe(false);
    expect(buildImportConfig(draft!, 'record_id', [], 'Mesures').name).toBe('Mesures');
  });

  it('format SEMICOLON_COMMA pour « ; » et décimales « , », même avec des entiers seuls', () => {
    expect(analyseCsv('id;t\n1;21,37\n2;22,5\n', file).draft!.format).toBe('SEMICOLON_COMMA');
    expect(analyseCsv('id;n\n1;5\n2;6\n', file).draft!.format).toBe('SEMICOLON_COMMA');
  });

  it('refuse les combinaisons non prises en charge', () => {
    expect(analyseCsv('id;t\n1;21.37\n2;22.5\n', file).errors[0]).toMatch(/Format non pris en charge/);
    expect(analyseCsv('id\tt\n1\t2\n2\t3\n', file).errors[0]).toMatch(/Format non pris en charge/);
  });

  it('résolution et tolérance minimale', () => {
    expect([0, 1, 2, 5].map(resolutionFor)).toEqual([1, 0.1, 0.01, 0.00001]);
    expect(toleranceError('t', 0, 2)).toMatch(/supérieure à 0/);
    expect(toleranceError('t', 0.005, 2)).toMatch(/au moins 0.01/);
    expect(toleranceError('t', 0.01, 2)).toBeNull();
    expect(toleranceError('h', 0.5, 0)).toMatch(/au moins 1/);
    expect(toleranceError('h', 2, 0)).toBeNull();
  });
});
