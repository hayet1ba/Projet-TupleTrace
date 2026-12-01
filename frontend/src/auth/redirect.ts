/** Navigation complète du navigateur (hors React Router). Isolée pour pouvoir être simulée dans les tests. */
export const goTo = (url: string): void => { globalThis.location.assign(url); };
