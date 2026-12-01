import type { ColumnConfig } from '../api/types';
import type { CsvDraft, ImportFormat } from './csv';

/**
 * Contrat d'import (Yosr, docs/contrat-import-datasets.md, PR #20) : POST /api/datasets, multipart, `config` PUIS `file`.
 * - `format` remplace delimiter/decimalSeparator ; pas de `pk` (400 si envoyé) : la clé est la colonne de rôle CLE.
 * - `columns` contient TOUTES les colonnes du CSV, dans l'ordre de l'en-tête.
 * - `tolerance` seulement pour ELIGIBLE ; `step` omis (résolution par défaut : 1 pour INTEGER, 10^-scale pour DECIMAL).
 * Tout changement de contrat se fait ici, à un seul endroit.
 */
export type ImportRole = 'CLE' | 'INTERDIT' | 'ELIGIBLE';
export type ImportType = 'INTEGER' | 'DECIMAL' | 'TEXT' | 'DATE' | 'CATEGORY';
export interface ImportColumn {
  name: string;
  type: ImportType;
  role: ImportRole;
  precision?: number;
  scale?: number;
  tolerance?: number;
  step?: number;
}
export interface ImportConfig {
  name?: string;
  format: ImportFormat;
  columns: ImportColumn[];
}

/** Résolution par défaut d'une colonne numérique : 1 pour un entier, 10^-scale pour un décimal. */
export const resolutionFor = (scale: number): number => Number(`1e-${scale}`);

/** Message d'erreur si la tolérance est inférieure à la résolution (0 < step ≤ tolerance), sinon null. */
export function toleranceError(name: string, tolerance: number, scale: number): string | null {
  if (!(tolerance > 0)) return `Indiquez une tolérance supérieure à 0 pour « ${name} ».`;
  const res = resolutionFor(scale);
  // marge relative pour les flottants (0.1 + 0.2 etc.)
  if (tolerance < res * (1 - 1e-9)) return `La tolérance de « ${name} » doit être au moins ${res} (résolution des valeurs).`;
  return null;
}

/**
 * Types estimés sur l'échantillon lu (256 Kio) : le serveur revalide tout le fichier (422 si incohérent).
 * DATE et CATEGORY ne sont pas détectés : ces colonnes partent en TEXT/INTERDIT.
 */
export function buildImportConfig(draft: CsvDraft, pk: string, protectedColumns: ColumnConfig[], name?: string): ImportConfig {
  const protect = new Map(protectedColumns.map((c) => [c.name, c.tolerance]));
  const columns = draft.columns.map((c): ImportColumn => {
    const role: ImportRole = c.name === pk ? 'CLE' : protect.has(c.name) ? 'ELIGIBLE' : 'INTERDIT';
    let col: ImportColumn;
    if (c.type !== 'number') col = { name: c.name, type: 'TEXT', role };
    else if ((c.scale ?? 0) === 0) col = { name: c.name, type: 'INTEGER', role };
    else col = { name: c.name, type: 'DECIMAL', role, precision: c.precision ?? c.scale!, scale: c.scale };
    if (role === 'ELIGIBLE') col.tolerance = protect.get(c.name);
    return col;
  });
  const cfg: ImportConfig = { format: draft.format, columns };
  if (name) cfg.name = name;
  return cfg;
}
