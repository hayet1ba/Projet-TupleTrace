import { useState, type ChangeEvent } from 'react';
import { ApiError, errorMessage } from '../api/client';
import { submitInvestigation } from '../api/services';
import type { InvestigationResult } from '../api/types';
import VerdictCard from '../components/Verdict';
import { checkFile } from '../lib/csv';
import { UUID } from '../lib/distribution';
import { saveBlob } from '../lib/download';
import { reportFileName, reportJson } from '../lib/investigation';
import { USE_MOCKS } from '../mocks/data';

/** Messages propres à l'enquête (docs/contrat-enquete.md) ; les autres statuts gardent le texte générique. */
function investigationError(e: unknown): string {
  if (e instanceof ApiError) {
    const ref = e.traceId ? ` (Référence : ${e.traceId})` : '';
    if (e.status === 404) return `Jeu introuvable : vérifiez l’identifiant (un jeu d’une autre organisation est aussi introuvable).${ref}`;
    if (e.status === 409) return `Ce jeu n’a jamais été protégé : il ne contient aucune marque à rechercher.${ref}`;
    if (e.status === 413) return `Extrait trop volumineux (50 Mio au plus).${ref}`;
    if (e.status === 415) return `Le fichier doit être un CSV.${ref}`;
    if (e.status === 422) return `Extrait refusé : ligne trop longue, trop de colonnes ou trop de lignes.${ref}`;
    if (e.status === 429) return `Une enquête est déjà en cours. Réessayez dans quelques instants.${ref}`;
    if (e.status === 403) return `Accès refusé : votre permission d’enquête est absente ou a été retirée.${ref}`;
  }
  return errorMessage(e);
}

export default function Investigations() {
  const [datasetId, setDatasetId] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<InvestigationResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const id = datasetId.trim().toLowerCase();
  const idValid = UUID.test(id);

  function pick(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0] ?? null;
    const bad = f ? checkFile(f) : null;
    setError(bad); setFile(bad ? null : f); setResult(null);
  }
  function download() {
    if (!result) return;
    saveBlob(new Blob([reportJson(result)], { type: 'application/json' }), reportFileName(result.id));
  }
  async function run() {
    if (!file || !idValid) return;
    setBusy(true); setError(null); setResult(null);
    try { setResult(await submitInvestigation(id, file)); } catch (e) { setError(investigationError(e)); } finally { setBusy(false); }
  }
  return (
    <section>
      <h1>Investigations</h1>
      <p>Indiquez le jeu de données concerné et déposez l’extrait suspect. Le serveur recalcule tous les résultats : le client n’envoie que le fichier.</p>
      <label>Identifiant du jeu de données (UUID)
        <input value={datasetId} onChange={(e) => { setDatasetId(e.target.value); setResult(null); }} spellCheck={false} autoComplete="off"
          placeholder="0f8c1a2b-1111-4222-8333-944455556666" aria-invalid={datasetId !== '' && !idValid} />
      </label>
      {datasetId !== '' && !idValid && <p className="error" role="alert">Identifiant invalide. Format attendu (UUID) : 0f8c1a2b-1111-4222-8333-944455556666.</p>}
      <label>Extrait suspect (CSV)
        <input type="file" accept=".csv,text/csv" onChange={pick} />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <button disabled={!file || !idValid || busy} onClick={() => void run()}>{busy ? 'Analyse en cours…' : 'Lancer l’investigation'}</button>
      {busy && <p className="hint" role="status">L’analyse peut durer un moment. Ne fermez pas la page.</p>}
      {result && <VerdictCard r={result} />}
      {result && (USE_MOCKS
        ? <p className="hint">Le rapport signé n’existe pas en mode simulé.</p>
        : <>
            <button onClick={download}>Enregistrer le rapport signé (JSON)</button>
            <p className="hint">Le serveur ne conserve pas le rapport : enregistrez-le maintenant. Il se vérifie hors de TupleTrace avec le certificat de votre organisation.</p>
          </>)}
    </section>
  );
}
