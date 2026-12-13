export function Status({ loading, error, onRetry }: { loading: boolean; error: string | null; onRetry?: () => void }) {
  if (loading && onRetry) return <p role="status">Chargement…</p>;
  if (error) {
    return (
      <div>
        <p className="error" role="alert">{error}</p>
        {onRetry && <button type="button" onClick={onRetry}>Réessayer</button>}
      </div>
    );
  }
  if (loading) return <p role="status">Chargement…</p>;
  return null;
}
