import { describe, expect, it } from 'vitest';
import { analyseCsv, checkFile, decimalShape, toNumber } from './csv';

const f = new File(['x'], 'a.csv');
describe('contrôles CSV', () => {
  it('refuse extension, fichier vide et > 50 Mo', () => {
    expect(checkFile({ name: 'a.txt', size: 10 })).toMatch(/\.csv/);
    expect(checkFile({ name: 'a.csv', size: 0 })).toMatch(/vide/);
    expect(checkFile({ name: 'a.csv', size: 51 * 1024 * 1024 })).toMatch(/50 Mo/);
    expect(checkFile({ name: 'a.csv', size: 10 })).toBeNull();
  });
  it('refuse les en-têtes dupliqués', () => {
    expect(analyseCsv('id,temp,Temp\n1,2,3', f).errors[0]).toMatch(/dupliqué/);
  });
  it('refuse un fichier sans clé stable', () => {
    expect(analyseCsv('a,b\n1,2\n1,2', f).errors[0]).toMatch(/clé stable/);
  });
  it('marque la colonne numérique et grise le reste', () => {
    const { draft } = analyseCsv('record_id;sensor;temperature\n1;S1;21,37\n2;S2;22,5\n', f);
    const by = Object.fromEntries(draft!.columns.map((c) => [c.name, c]));
    expect(by.record_id.forbidden).toBe(true);
    expect(by.sensor.forbidden).toBe(true);
    expect(by.temperature.forbidden).toBe(false);
    expect(draft!.pkCandidates).toContain('record_id');
  });
  it('lit 21,37 et 21.37 comme la même valeur', () => {
    expect(toNumber('21,37')).toBe(toNumber('21.37'));
  });
  it('mesure décimales et chiffres significatifs par colonne', () => {
    const { draft } = analyseCsv('record_id,temp,count\n1,21.37,5\n2,-102.5,12\n3,0.05,7\n', f);
    const by = Object.fromEntries(draft!.columns.map((c) => [c.name, c]));
    expect(by.temp).toMatchObject({ scale: 2, precision: 5 }); // 102 → 3 chiffres + 2 décimales
    expect(by.count).toMatchObject({ scale: 0, precision: 2 });
    expect(draft!.decimalSeparator).toBe('.');
  });
  it('détecte la virgule décimale et refuse le mélange', () => {
    expect(analyseCsv('id;t\n1;21,37\n2;22,5\n', f).draft!.decimalSeparator).toBe(',');
    expect(analyseCsv('id;t\n1;21,37\n2;22.5\n', f).errors[0]).toMatch(/séparateur décimal/);
  });
  it('prend « . » par défaut quand il n’y a que des entiers', () => {
    expect(analyseCsv('id,n\n1,5\n2,6\n', f).draft!.decimalSeparator).toBe('.');
  });
  it('analyse la forme d’un nombre sans accepter les milliers', () => {
    expect(decimalShape('-0.50')).toEqual({ intDigits: 0, scale: 2, sep: '.' });
    expect(decimalShape('1 234,5')).toBeNull();
    expect(decimalShape('1e5')).toBeNull();
  });
});
