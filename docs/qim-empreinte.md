# Moteur QIM : copie individualisée (empreinte) et identification d'une copie

Ce document décrit la couche FINGERPRINT du moteur (`tupletrace-qim`), utilisée pour la distribution (lot 3b-2). Il couvre BF-FP-01 à 06 côté moteur, SR-CON-05, SR-INT-03, SR-INT-04, SR-INT-14 et les cas d'abus CA-03, CA-04 et CA-16. La méthode suit le cahier des charges, §6.2.

## En bref (pour l'oral)

> Toutes les copies partagent le même filigrane, qui prouve que les données viennent de nous. En plus, un tiers des lignes marquées est réservé à une empreinte : chaque copie y reçoit un code de 64 bits, dérivé de son identifiant et de notre clé secrète. Comme ces lignes ne sont jamais celles du filigrane, chaque valeur n'est modifiée qu'une fois, et toujours de moins que la tolérance. Face à une fuite, on relit le code par vote, puis on le compare aux 30 destinataires au plus. On ne nomme une copie que si la ressemblance ne peut presque pas être due au hasard ; sinon, on répond « Indéterminé ».

## 1. Algorithme

### Clés

| Sous-clé | Dérivation (HKDF-SHA-256 depuis Km) | Usage |
|---|---|---|
| K_sel, K_layer, K_col, K_wm | `"sel"`, `"layer"`, `"col"`, `"wm"` ‖ id_jeu ‖ schema_version | inchangées |
| K_fppos | `"fppos"` ‖ id_jeu ‖ schema_version | position du bit dans le code, la même pour toutes les copies |
| Ki | `"fp"` ‖ id_jeu ‖ schema_version ‖ **id_copie** | code de la copie i |

- Ki n'est jamais stockée : elle est dérivée, chargée dans HMAC, puis effacée.
- Le code fait 64 bits : ce sont les 64 premiers bits de HMAC(Ki, `"fp"`). Il n'est ni stocké ni affiché (`FingerprintCode[****]`).
- Km est **la même** que celle de la protection. Côté api, on lit `marking_key_version` et `scheme_version` dans `tt.dataset_protection`.

### Lignes et cellules qui reçoivent le code

La sélection, la couche et la colonne sont exactement celles de la protection :
- une ligne est sélectionnée si HMAC(K_sel) mod γ = 0 ;
- sa couche vient de HMAC(K_layer) mod 3 ;
- sa colonne vient de HMAC(K_col) mod ν.

Seules les lignes de la couche **FINGERPRINT** reçoivent un bit, dans la colonne choisie. Ce bit est le bit j du code, avec j = HMAC(K_fppos, ser_tuple) mod 64 (le bit 0 est le bit de poids fort). Il est inséré par la même quantification QIM et le même pas δ que le filigrane. Une cellule vide ne reçoit rien.

**Capacité mesurée (γ = 5)** : sur 100 000 lignes, on compte 6 629 cellules d'empreinte, soit environ 104 par bit du code. Un extrait de 20 % en garde environ 21 par bit.

### Individualisation : `TupleTraceEngine.individualize(source PROTECTED, Km, id_copie, sortie)`

La copie part de la version PROTECTED, en deux passes, en échec fermé, comme `protect`.

1. **Passe 1**, sans rien écrire :
   - lecture stricte et validation ;
   - vérification du filigrane de la source : chaque cellule WATERMARK non vide doit avoir la parité attendue. Sinon, refus `SOURCE_NOT_PROTECTED` ;
   - marquage à blanc.
2. **Passe 2** : le même calcul, écrit avec les formules neutralisées. Le SHA-256 de la source est comparé entre les deux passes ; s'il diffère, refus `SOURCE_CHANGED`.

Le résultat contient :
- `quality` : `markedCells` = cellules d'empreinte ; les écarts sont mesurés par rapport à la version PROTECTED ;
- `sourceSha256` ;
- `copySha256` : le SHA-256 des octets réellement écrits (SR-INT-04).

**Sur `SOURCE_NOT_PROTECTED`** :
- **Pourquoi ce contrôle ne refuse jamais une source valide** : une cellule du filigrane est écrite à un point m·δ exact, de la bonne parité, dans l'unité de la colonne (10⁻ˢ). L'écriture canonique et la relecture redonnent le même entier, donc la même parité. C'est vrai à toute échelle DECIMAL, pour les valeurs négatives et jusqu'aux bornes des types. C'est vérifié sur 100 % des cellules (`NeutralizedCopyTest`).
- **Côté api (lot 3b-2)** : ce code sera traité comme une **erreur d'intégrité**. Il ne fait pas passer la distribution à FAILED, car il ne fait pas partie des codes déterministes.

### Preuves

| Propriété | Raison |
|---|---|
| Une ligne n'est que dans une seule couche | La couche est une fonction de l'identité (HMAC mod 3). |
| Une cellule est modifiée au plus une fois | La protection ne modifie qu'une cellule par ligne WATERMARK. L'individualisation ne modifie qu'une cellule par ligne FINGERPRINT. Les deux ensembles de lignes sont disjoints. |
| Les décisions sont les mêmes sur la copie | Les colonnes CLE ne sont jamais modifiées : `ser_tuple` ne change pas, donc la sélection, la couche, la colonne et la position non plus. |
| Écart ≤ δ ≤ T par rapport à l'**original** | Une cellule FINGERPRINT de la version PROTECTED vaut encore l'original. Elle est déplacée une seule fois, d'au plus δ. Les refus PRECISION_EXCEEDED et TOLERANCE_EXCEEDED restent actifs. |
| Filigrane commun détecté **à l'identique** | Le détecteur ne lit que les lignes WATERMARK. Leurs cellules sont identiques sur toutes les copies, et la neutralisation ne touche aucun nombre. Il trouve donc les mêmes n, k et p que sur la version PROTECTED. |

Ces propriétés sont toutes vérifiées cellule par cellule par `IndividualizationTest`.

## 2. Identification : `TupleTraceEngine.identify(extrait, Km, candidats)`

**Entrée** : les ids des copies du registre pour ce jeu, distincts et au plus 30. Une liste avec un id nul, un doublon ou plus de 30 ids lève `IllegalArgumentException`.

**Méthode** :

1. Pour chaque ligne FINGERPRINT de l'extrait, on lit la parité de round(x/δ) : c'est un vote pour la position j. Les pk répétées sont écartées, comme pour le filigrane.
2. Une position est **décidée** si une majorité stricte s'y dégage. On obtient un code relu sur m positions.
3. Pour chaque candidat, k est le nombre de positions décidées où son code concorde. Sous H0, son code est indépendant du code relu : k suit Binomiale(m, ½). Le test se fait **par position** et non par cellule, car les cellules d'une même position portent le même bit.
4. On applique un seuil α/N avec α = 10⁻³ (correction de Bonferroni). Pour N = 30, il faut k ≥ 49 sur m = 64, ou k ≥ 28 sur m = 32.

| Verdict | Raison | Quand |
|---|---|---|
| IDENTIFIEE | NONE | Exactement un candidat passe le seuil. |
| NON_IDENTIFIEE | NONE | Lecture concluante, mais aucun candidat ne passe le seuil. |
| INDETERMINE | MISSING_KEY_COLUMN | Une colonne CLE est absente de l'extrait. |
| INDETERMINE | AMBIGUOUS_HEADER | Un nom de colonne est en double. |
| INDETERMINE | NO_CANDIDATE | La liste des candidats est vide. |
| INDETERMINE | INSUFFICIENT_POSITIONS | m < 16 : 2⁻¹⁶ ≈ 1,5·10⁻⁵ est tout juste sous α/30. |
| INDETERMINE | CONFLICTING_VOTES | Part des votes contraires > 0,15. |
| INDETERMINE | SEVERAL_PLAUSIBLE | Plus d'un candidat passe le seuil (SR-INT-14). |

Le résultat ne contient ni valeur de tuple ni code. Il donne m, la part contraire, et le k et la p-valeur de chaque candidat.

### Seuil de CONFLICTING_VOTES, fixé par mesure

La « part contraire » est le rapport entre les votes contraires à la majorité et l'ensemble des votes, toutes positions confondues. Mesures sur 20 000 lignes, avec une graine fixe (`IndividualizationTest#measuresTheMinorityShareAndNeverAccusesAnInnocent`) :

| Extrait (bruit < δ/2 en plus) | 100 % des lignes | 20 % des lignes | Verdict |
|---|---|---|---|
| Une seule copie | 0,000 | 0,000 | IDENTIFIEE |
| Une copie, 10 % des lignes retouchées au hasard | 0,048 | 0,058 | IDENTIFIEE |
| Une copie, 20 % des lignes retouchées au hasard | 0,087 | 0,079 | IDENTIFIEE |
| Mélange de 2 copies (collusion) | 0,199 | 0,170 | INDETERMINE (CONFLICTING_VOTES) |
| Mélange de 3 copies | 0,240 | 0,178 | INDETERMINE (CONFLICTING_VOTES) |
| Copie arrondie au dixième (nettoyage) | 0,266 | 0,183 | INDETERMINE (CONFLICTING_VOTES) |

Le seuil part à 25 %, comme demandé. À ce niveau, un mélange de deux copies passait (0,199) et désignait l'un des deux auteurs. Il est donc **retenu à 0,15** : c'est entre 0,087 (une copie fortement retouchée) et 0,170 (le plus faible mélange mesuré).

### Statistique sous H0 (graine fixe)

On compare 1 020 identifiants qui ne sont pas la source à un extrait de 20 % d'une copie :
- accord moyen : **0,4993** (on attend 0,5) ;
- faux positifs : **0**, pour 0,03 attendu (1 020 × α/30).

## 3. Neutralisation des formules (SR-INT-03)

**Où elle s'applique** : seulement aux copies sortantes (`CsvWriter.Formulas.NEUTRALIZE`). La version PROTECTED stockée n'est **pas** neutralisée, car elle doit se relire à l'identique.

**La règle** (`CsvFormulas`) :
- elle s'applique aux en-têtes et aux colonnes TEXT et CATEGORY seulement ;
- si la valeur commence par `=`, `+`, `-`, `@`, une tabulation, un retour chariot **ou une apostrophe**, on ajoute une apostrophe devant et le champ est toujours entre guillemets ;
- INTEGER, DECIMAL et DATE ne sont jamais touchés (CA-04 : `-12.50` reste `-12.50`) ;
- la règle est réversible : à la relecture, on retire une apostrophe de tête. On a toujours `restore(neutralize(s)) = s`, y compris quand s commence déjà par une apostrophe (elle est alors doublée).

**Effet sur une colonne CLE de type texte** : une pk `-A12` est écrite `"'-A12"`. Le marquage n'est pas touché, car il est calculé sur la valeur canonique avant l'écriture. À la détection, `SuspectCsvReader` retire l'apostrophe des champs CLE TEXT ou CATEGORY et des en-têtes (`HeaderMapping.suspectKey`), puis retrouve l'identité d'origine. Le filigrane et l'empreinte sont donc relus sans perte. L'import strict, lui, ne retire rien.

**Limites documentées** :
- **Apostrophes retirées par un adversaire** :
  - pour une valeur d'origine qui commençait par `=`, `-`, etc., la clé est retrouvée telle quelle ;
  - pour une valeur d'origine qui commençait par une apostrophe, la ligne est perdue ou ne compte que comme du bruit ;
  - dans les deux cas, on obtient au pire INDETERMINE, jamais une fausse attribution (testé).
- **Lecture de la version PROTECTED** : elle n'est jamais neutralisée, donc elle ne doit pas être relue par le lecteur d'extrait si une clé texte y commence par une apostrophe. En pratique, elle ne quitte pas la plateforme.
- **En-têtes** : un en-tête neutralisé s'affiche avec son apostrophe dans un tableur.

## 4. Limites assumées

- **Collusion (P2, CA-03)** :
  - Ce qui se passe :
    - en comparant leurs copies, plusieurs destinataires localisent des cellules d'empreinte et peuvent les mélanger ;
    - le mélange donne CONFLICTING_VOTES, donc INDETERMINE ;
    - si l'extrait est très petit, la part contraire peut descendre sous le seuil, et l'un des auteurs peut alors être désigné.
  - Ce qui est garanti : un innocent n'est accusé qu'avec une probabilité ≤ α = 10⁻³ par enquête, car son code est indépendant de l'extrait.
  - Ce qu'on ne fait pas : pas de code anti-collusion (de type Tardos), c'est hors périmètre.
  - Ce qui reste intact : le filigrane commun, identique sur toutes les copies, n'est pas affecté par le mélange.
- **Nettoyage (CA-16)** :
  - un bruit ≥ δ/2 ou un arrondi plus grossier que δ détruit l'empreinte, avec une perte d'utilité des données. On obtient INDETERMINE (CONFLICTING_VOTES ou INSUFFICIENT_POSITIONS) ou NON_IDENTIFIEE, jamais une attribution forcée ;
  - supprimer une colonne n'efface qu'une partie des positions.
- **Taille du code** : 64 bits, avec une redondance d'environ 104 cellules par bit sur 100 000 lignes. Une identification est un indice technique, jamais une preuve de responsabilité.
- **Forge (P4)** : fabriquer l'empreinte d'un tiers exige Km.
- **Sceau** : la couche SEAL porte le sceau d'intégrité quand la capacité le permet (voir [qim-sceau.md](qim-sceau.md)) ; l'individualisation ne la modifie pas.

## 5. Mesures (poste de développement, indicatives)

| Mesure | Valeur |
|---|---|
| Protection de 100 000 lignes (2 passes) | ≈ 2,0 à 2,5 s |
| Individualisation de 100 000 lignes (2 passes) | ≈ 2,3 s |
| Identification parmi 30 candidats sur 100 000 lignes | ≈ 0,9 s |

La mesure officielle (cible < 60 s sur 4 vCPU) se fait au jalon J2.
