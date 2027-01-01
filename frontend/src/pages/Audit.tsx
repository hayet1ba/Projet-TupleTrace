import { useState } from 'react';
import { AUDIT_PAGE, listAudit } from '../api/services';
import { Status } from '../components/State';
import { useAsync } from '../lib/useAsync';

function AuditPage({ after, onNext }: { after: number; onNext: (position: number) => void }) {
  const { data, error, loading } = useAsync(() => listAudit(after));
  const [filter, setFilter] = useState('');
  const shown = data?.filter((e) => e.event.toLowerCase().includes(filter.trim().toLowerCase()));
  return (
    <>
      <label>Filtrer cette page par événement
        <input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} />
      </label>
      <Status loading={loading} error={error} />
      {data && data.length === 0 && <p>Aucun événement à afficher.</p>}
      {data && data.length > 0 && (
        <div className="scroll">
          <table>
            <thead><tr><th>Position</th><th>Date</th><th>Événement</th><th>Référence</th></tr></thead>
            <tbody>{shown!.map((e) => (
              <tr key={e.position}><th scope="row">{e.position}</th><td>{new Date(e.occurredAt).toLocaleString('fr-FR')}</td><td>{e.event}</td><td><code>{e.traceId}</code></td></tr>
            ))}</tbody>
          </table>
        </div>
      )}
      {data && data.length === AUDIT_PAGE && <button type="button" onClick={() => onNext(data[data.length - 1].position)}>Page suivante</button>}
    </>
  );
}

export default function Audit() {
  const [after, setAfter] = useState(0);
  return (
    <section>
      <h1>Journal d’audit</h1>
      <p>Lecture seule. Le journal est chaîné : le serveur recalcule l’empreinte de chaque événement renvoyé. Ce n’est pas une vérification indépendante.</p>
      {after > 0 && <button type="button" onClick={() => setAfter(0)}>Revenir au début</button>}
      <AuditPage key={after} after={after} onNext={setAfter} />
    </section>
  );
}
