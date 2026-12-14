# Accessibilité de la PWA

Objectif : WCAG 2.2 niveau AA (équivalent RGAA 4). Ce document décrit la méthode, les écarts relevés, les corrections et ce qui reste à vérifier à la main.

## Méthode

1. **Revue du code** de la coquille (`Layout`, navigation, formulaires, tableaux, messages d'état) et des styles.
2. **Calcul des contrastes** de la palette (formule WCAG 2.x, luminance relative) en thème clair et sombre.
3. **Tests automatiques axe** (`vitest-axe`) sur chaque écran : `src/pages/a11y.test.tsx`, `src/components/Layout.test.tsx` et les tests d'écrans existants.
   axe ne mesure ni les contrastes ni le focus réel dans jsdom : ils sont couverts par les points 2 et 5.
4. **Tests de bout en bout** (Playwright) : lien d'évitement et navigation au clavier (`frontend/e2e/navigation.e2e.ts`).
5. **Vérification manuelle** (liste en fin de document).

## Contrastes (texte : 4,5:1 ; composants et focus : 3:1)

| Élément | Avant | Après | Verdict |
|---|---|---|---|
| Texte courant et secondaire, clair / sombre | 6,5 à 16,3 | inchangé | conforme |
| Liens, boutons, libellés d'en-têtes, badges, erreurs, bandeaux | 6,6 à 9,7 | inchangé | conforme |
| Menu latéral (texte, lien actif, nom d'utilisateur) | 8,0 à 12,6 | inchangé | conforme |
| **Bordure des champs** (clair) | 1,5 | 3,5 à 4,0 | **corrigé** (WCAG 1.4.11) |
| **Bordure des champs** (sombre) | 1,8 | 4,1 à 5,8 | **corrigé** |
| **Contour de focus** (clair, sur fond teinté) | 3,0 (limite) | 6,6 et plus | **corrigé** |
| **Focus des champs** (sombre) | environ 2,4 | 7,5 et plus | **corrigé** |

## Écarts relevés et corrections

| Critère | Constat | Correction |
|---|---|---|
| 2.4.2 Titre de page | `<title>` fixe « TupleTrace » pour toutes les pages | `useRouteA11y` : « Page · TupleTrace » à chaque changement de route ; `useDocumentTitle` pour connexion et activation |
| 2.4.3 Ordre du focus / 4.1.3 | Après un clic dans le menu, le focus restait dans le menu, sans annonce | Le focus passe au contenu principal (`#main`) à chaque changement de page, sauf au premier affichage |
| 1.4.11 Contraste des composants | Bordures des champs trop pâles ; focus de champ peu visible en thème sombre | Variable `--control`, focus des champs et `:focus-visible` basés sur `--accent` |
| 1.3.1 Tableaux | Quatre tableaux sans légende (audit, jeux, distributions, destinataires) | `<caption class="sr">` ; classe `.sr` remplacée par le motif standard « masqué visuellement » |
| 1.4.3 / thème | Contrôles natifs (listes, cases) toujours clairs en thème sombre | `color-scheme: light dark` |
| Contraste élevé Windows | Aucun traitement | `@media (forced-colors: active)` : contours conservés |

Déjà conforme avant ce lot : langue `fr`, lien d'évitement, un seul `<main>`, menu nommé, `aria-current` géré par `NavLink`, libellés associés aux champs, messages d'erreur en `role="alert"`, états de chargement en `role="status"`, statut jamais donné par la couleur seule (badges avec texte), `prefers-reduced-motion`, aucune mise à l'échelle bloquée.

## Limites connues

- Les messages d'erreur de formulaire sont annoncés (`role="alert"`) mais pas reliés champ par champ (`aria-describedby`) : une erreur concerne le formulaire entier.
- Le titre du jeu (`DatasetDetail`) apparaît dans le `<h1>` après chargement, pas dans le titre de page, qui garde « Jeu de données ».
- Les tableaux larges défilent horizontalement (`.scroll`) : zone focalisable au clavier à vérifier sur chaque navigateur.
- Aucune vérification avec un lecteur d'écran n'a été faite par ce lot : voir la liste ci-dessous.

## Vérification manuelle (à cocher, avec le navigateur et la date)

- [ ] **Clavier seul** : Tab / Maj+Tab parcourent connexion, menu, formulaires, tableaux, boutons « Détail » ; aucune piège de focus ; le contour est toujours visible.
- [ ] **Lien d'évitement** : premier Tab sur une page connectée, Entrée, le focus arrive sur le contenu.
- [ ] **Lecteur d'écran** (NVDA sous Windows, ou Narrateur) : titre de page annoncé à chaque navigation, tableaux lus avec leur légende, erreurs annoncées.
- [ ] **Zoom 200 %** puis **400 % (320 px de large)** : pas de perte de contenu ni de défilement horizontal de la page (hors tableaux).
- [ ] **Thème sombre** (réglage du système) : bordures des champs et focus visibles.
- [ ] **Contraste élevé Windows** (Alt gauche + Maj gauche + Impr. écran) : boutons et champs reconnaissables.
- [ ] **Réduction des animations** (réglage du système) : aucune animation résiduelle.
- [ ] **Mobile** (Chrome DevTools, 375 px) : cibles tactiles d'au moins 24 px (WCAG 2.2, 2.5.8), menu utilisable.

Indiquer pour chaque point : navigateur, version, date et résultat. Les écarts retrouvés vont dans le tableau des écarts ci-dessus.
