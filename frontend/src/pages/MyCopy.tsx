import { useRef, useState } from 'react';
import { ApiError, errorMessage } from '../api/client';
import { createDownloadLink, downloadCopy, listCopies } from '../api/services';
import type { DownloadLink, MyCopy as Copy } from '../api/types';
import { Status } from '../components/State';
import { saveBlob } from '../lib/download';
import { useAsync } from '../lib/useAsync';

export default function MyCopy() {
  const { data, error, loading, reload } = useAsync(listCopies);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  // Liens en mémoire seulement. Un lien non utilisé réserve du quota : on le réessaie au lieu d'en créer un autre.
  const links = useRef(new Map<string, DownloadLink>());

  async function download(copy: Copy) {
    setBusy(copy.id); setMsg(null);
    try {
      let link = links.current.get(copy.id);
      if (!link || Date.parse(link.expiresAt) <= Date.now()) {
        link = await createDownloadLink(copy.id);
        links.current.set(copy.id, link);
      }
      saveBlob(await downloadCopy(copy.id, link.token), 'copie-tupletrace.csv');
      links.current.delete(copy.id);
      reload();
    } catch (e) {
      // 404 au téléchargement : refus uniforme, le lien n'est plus utilisable.
      if (e instanceof ApiError && e.kind === 'not_found') links.current.delete(copy.id);
      setMsg(errorMessage(e));
    } finally { setBusy(null); }
  }

  return (
    <section>
      <h1>Mes copies</h1>
      <Status loading={loading} error={error} />
      {msg && <p className="error" role="alert">{msg}</p>}
      {data && data.length === 0 && <p>Aucune copie n’est disponible.</p>}
      {data?.map((c) => (
        <div className="card" key={c.id}>
          <h2>{c.datasetName}</h2>
          <p>{c.rowCount} lignes · téléchargements restants : {c.remainingDownloads}</p>
          <button type="button" disabled={busy !== null || c.remainingDownloads === 0} onClick={() => void download(c)}
            aria-label={`Télécharger la copie de ${c.datasetName}`}>
            {busy === c.id ? 'Téléchargement…' : 'Télécharger'}
          </button>
        </div>
      ))}
    </section>
  );
}
