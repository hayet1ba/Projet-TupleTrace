import { useEffect, useRef } from 'react';

const SITE = 'TupleTrace';

/** Titre de page (WCAG 2.4.2) : « Page · TupleTrace ». Sans titre de page, le nom du site seul. */
export function pageTitle(heading: string | null | undefined): string {
  const t = heading?.replace(/\s+/g, ' ').trim();
  return t ? `${t} · ${SITE}` : SITE;
}

/** Pour les pages hors de l'interface connectée (connexion, activation) : fixe le titre une fois. */
export function useDocumentTitle(title: string): void {
  useEffect(() => { document.title = pageTitle(title); }, [title]);
}

/**
 * Application monopage : à chaque changement de page, le titre du document suit le <h1> et le focus passe au contenu
 * principal (WCAG 2.4.2, 2.4.3). Sans cela, un lecteur d'écran n'annonce rien et le clavier reste dans le menu.
 * Le focus n'est pas déplacé au premier affichage, pour ne pas masquer le lien d'évitement.
 */
export function useRouteA11y(pathname: string): void {
  const first = useRef(true);
  useEffect(() => {
    document.title = pageTitle(pathname === '/' ? 'Tableau de bord' : document.querySelector('main h1')?.textContent);
    if (first.current) { first.current = false; return; }
    document.getElementById('main')?.focus({ preventScroll: true });
  }, [pathname]);
}
