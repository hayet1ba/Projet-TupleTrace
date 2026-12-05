# Qualification scientifique et performances du moteur de dissimulation

Ce document justifie et mesure les propriétés du moteur `tupletrace-qim` : filigrane QIM, empreinte par copie et sceau caché. Toutes les valeurs ci-dessous viennent d'une **exécution réelle** du banc de mesure. Elles sont reproductibles : clés et données sont tirées par des graines fixes.

```sh
./mvnw -pl tupletrace-qim test -Dtest=QualificationBench -Dqualification=true -DargLine=-Xmx256m
```

- **Banc** : `QualificationBench` (environ 7 minutes, hors du build normal).
- **Garde-fou du build** : `QualificationTest` vérifie à chaque build une version courte des mêmes propriétés.
- **Transformations** : `Transformations` est le simulateur de transformations (README, module Investigation).
- **Mesures du sceau** : voir [qim-sceau.md](qim-sceau.md).

**Données** : jeu synthétique de capteurs, 7 colonnes : clé `record_id`, 3 colonnes `ELIGIBLE` (`temperature` au pas 0,01 et tolérance 0,05, `humidity` au pas 0,02 et tolérance 0,10, `count` au pas 1 et tolérance 2) et 3 colonnes interdites. γ = 5 (environ 20 % des lignes sélectionnées), sauf mention contraire. Aucune donnée réelle (SR-PRV-02).

## 1. Modèle statistique et seuil de détection

- **Bits relus** : pour chaque ligne du filigrane retrouvée par la clé, on relit un bit (parité de round(x/δ)) et on le compare au bit attendu HMAC(K_wm, pk). Soit **n** le nombre de bits relus et **k** le nombre de concordances.
- **H0** (l'extrait ne porte pas ce filigrane) : chaque bit relu concorde avec probabilité 1/2, indépendamment, puisque le bit attendu est pseudo-aléatoire et inconnu sans la clé. Donc k ~ Binomiale(n, 1/2).
- **Test** : binomial unilatéral, p = P(X ≥ k), calculé exactement, en log10 pour rester exact même sous 10⁻³⁰⁸.
- **Seuil** : **p < 10⁻⁶**, donc au plus une fausse reconnaissance sur un million d'enquêtes. Le seuil est choisi très bas parce qu'une reconnaissance engage l'organisation.
- **n minimal = 20** : c'est le plus petit n pour lequel p < 10⁻⁶ est possible (2⁻²⁰ ≈ 9,5·10⁻⁷). En dessous, même une concordance parfaite ne permet pas de conclure : le verdict est INDETERMINE, jamais NEGATIF.
- **Hypothèse d'indépendance** : une pk répétée dans l'extrait rendrait ses bits dépendants. Toutes ses occurrences sont donc écartées.

## 2. Comparaisons multiples (Bonferroni)

| Où | Nombre de tests | Correction |
|---|---|---|
| Enquête sur un jeu protégé k fois (k clés) | k détections sur le même extrait | Seuil 10⁻⁶ / k (au plus 10 protections) : risque global ≤ 10⁻⁶ |
| Identification d'une copie parmi N candidates | N tests binomiaux | Seuil α / N avec α = 10⁻³, N ≤ 30 : un innocent est désigné avec une probabilité ≤ 10⁻³ par enquête |

L'identification exige en plus au moins 16 positions décidées (2⁻¹⁶ < 10⁻³/30). Elle exige aussi au plus 15 % de votes contradictoires ; au-delà, c'est un mélange de copies, et le verdict est INDETERMINE.

## 3. Faux positifs et calibration (données sans ce filigrane)

1 000 clés, extrait de 20 000 lignes, environ 1 330 bits relus par test :

| Données | Clés | p < 0,05 | p < 0,01 | p < 0,001 | POSITIF (p < 10⁻⁶) | INDETERMINE |
|---|---|---|---|---|---|---|
| non marquées | 1 000 | 52 (5,2 %) | 6 (0,6 %) | 0 | **0** | 0 |
| marquées par une autre clé | 1 000 | 47 (4,7 %) | 6 (0,6 %) | 1 (0,1 %) | **0** | 0 |

- **Le modèle H0 est juste** : les proportions observées sont celles attendues pour un test bien calibré (5 % sous 0,05, 1 % sous 0,01, 0,1 % sous 0,001). Le test binomial discret est légèrement conservateur.
- **Aucun faux positif sur 2 000 tests.** Une mesure ne peut pas, à elle seule, démontrer un taux de 10⁻⁶ : par la règle de trois, 0 sur 2 000 borne seulement le taux à 0,15 % (confiance 95 %). La garantie de 10⁻⁶ vient du calcul exact sous H0, que cette calibration confirme.
- **Clés liées au jeu** : le filigrane d'une autre clé, ou d'un autre jeu, se comporte exactement comme des données non marquées.

## 4. Robustesse et faux négatifs

30 jeux marqués (30 clés), 20 000 lignes chacun ; chaque transformation est appliquée à chacun :

| Transformation | POSITIF | n médian | k/n médian | log10 p médian |
|---|---|---|---|---|
| aucune (copie entière) | 30/30 | 1 350 | 1,00 | −404,9 |
| lignes mélangées + colonnes permutées | 30/30 | 1 350 | 1,00 | −404,9 |
| extrait 20 % | 30/30 | 257 | 1,00 | −77,4 |
| extrait 5 % | 30/30 | 63 | 1,00 | −19,0 |
| 2 % des températures retouchées (+0,01) | 30/30 | 1 350 | 0,99 | −380,3 |
| 10 % des températures retouchées | 30/30 | 1 350 | 0,97 | −326,9 |
| 30 % des températures retouchées | 30/30 | 1 350 | 0,90 | −220,5 |
| température et humidité arrondies à 0,1 | 30/30 | 1 350 | 0,70 | −47,8 |
| colonne `temperature` supprimée | 30/30 | 899 | 1,00 | −270,0 |
| 50 % de lignes inventées ajoutées | 30/30 | 2 020 | 0,83 | −212,9 |
| 10 % de lignes dupliquées et retouchées | 30/30 | 1 218 | 1,00 | −366,1 |
| température et humidité × 1,1 | 30/30 | 1 350 | 0,65 | −27,2 |
| attaque réaliste : 20 % + mélange + 2 % retouchés | 30/30 | 257 | 1,00 | −73,3 |

Aucun NEGATIF ni INDETERMINE dans ce tableau : **0 faux négatif sur 390 extraits transformés.**

- **Invariance aux permutations** : la sélection dépend de la pk, jamais de la position d'une ligne ; les colonnes sont lues par leur nom. Le résultat est identique bit pour bit.
- **Lignes dupliquées** : elles sont écartées, puisque leur pk est répétée. n baisse un peu, mais aucun faux bit n'entre.
- **Lignes inventées** : elles diluent le signal (k/n = 0,83), sans l'effacer.
- **Arrondi et changement d'échelle** : les bits portés par `temperature` et `humidity` deviennent aléatoires. Ceux portés par `count`, qui n'est pas modifié, restent. C'est la force d'un marquage réparti sur plusieurs colonnes.

**Limite assumée** : une transformation qui détruit **toutes** les colonnes éligibles (arrondi de chacune au-delà de son pas, bruit supérieur à δ/2 partout) efface le filigrane. Elle détruit aussi l'utilité métier des données, puisque les pas sont choisis sous la tolérance de chaque colonne.

### Taille minimale d'un extrait (γ = 5)

| Lignes dans l'extrait | POSITIF | INDETERMINE | NEGATIF | n médian |
|---|---|---|---|---|
| 50 | 0/30 | 30 | 0 | 3 |
| 100 | 0/30 | 30 | 0 | 6 |
| 200 | 2/30 | 28 | 0 | 13 |
| 300 | 15/30 | 15 | 0 | 20 |
| 500 | 29/30 | 1 | 0 | 33 |
| 1 000 | 30/30 | 0 | 0 | 68 |
| 2 000 | 30/30 | 0 | 0 | 132 |

Environ **une ligne sur 15** porte un bit du filigrane (γ = 5, 3 couches). Il faut donc environ 300 lignes pour atteindre n = 20, et **500 lignes pour une détection quasi certaine**. En dessous, le moteur répond INDETERMINE, jamais NEGATIF : l'absence de preuve n'est pas présentée comme une preuve d'absence (SR-INT-14).

## 5. Attribution (empreinte)

5 jeux × 30 copies (le maximum de 30 destinataires par jeu), soit 150 extraits par cas :

| Cas | Bonne copie | Autre copie accusée | Pas de conclusion |
|---|---|---|---|
| Extrait de 20 % d'une copie | **150** | 0 | 0 |
| Extrait de 5 % d'une copie | **150** | 0 | 0 |
| Vraie copie absente des candidats (que des innocents) | — | **0** | 150 (NON_IDENTIFIEE) |
| Collusion de 2 copies (une ligne sur deux), extrait de 20 % | 27 complices désignés | **0 innocent** | 122 INDETERMINE, 1 NON_IDENTIFIEE |

- **Aucun innocent n'est jamais désigné** : 0 sur 300 cas où un innocent pouvait l'être.
- **Collusion** : en mélangeant deux copies, les complices obtiennent surtout INDETERMINE (votes contradictoires). Dans 18 % des cas, l'un des deux complices est tout de même désigné, ce qui est correct, puisque sa copie a réellement fui.

## 6. Distorsion (100 000 lignes)

| Étape | Colonne (pas, tolérance) | Cellules marquées | Modifiées | Écart max | Écart moyen | Δ moyenne | Δ variance relative |
|---|---|---|---|---|---|---|---|
| protection | temperature (0,01 ; 0,05) | 2 177 | 1 070 | 0,01 | 0,0049 | 0,00011 | 1,4·10⁻⁷ |
| protection | humidity (0,02 ; 0,10) | 2 251 | 1 682 | 0,02 | 0,0100 | 0,00011 | −2,8·10⁻⁷ |
| protection | count (1 ; 2) | 2 213 | 1 094 | 1 | 0,4944 | 0,01094 | −3,9·10⁻⁷ |
| empreinte (copie) | temperature | 2 193 | 1 102 | 0,01 | 0,0050 | 0,00011 | 3,6·10⁻⁸ |
| empreinte (copie) | humidity | 2 253 | 1 703 | 0,02 | 0,0101 | 0,00011 | 3,0·10⁻⁸ |
| empreinte (copie) | count | 2 258 | 1 120 | 1 | 0,4960 | 0,01120 | −9,1·10⁻⁸ |

- **Écart par cellule** : il ne dépasse jamais le pas δ, toujours ≤ tolérance (garanti par construction ; refus de la protection sinon).
- **Proportion modifiée** : environ 2,2 % des cellules d'une colonne portent un bit, et environ la moitié seulement changent de valeur, puisque la parité est déjà la bonne une fois sur deux.
- **Statistiques globales** : la moyenne se déplace d'environ 10⁻⁴ et la variance relative d'environ 10⁻⁷. L'utilité statistique est préservée.
- **Valeurs non modifiées** : les colonnes `CLE`, `INTERDIT`, dates, catégories et textes ne sont jamais modifiées.

## 7. Performances et mémoire

JVM limitée à **256 Mio** de tas (`-Xmx256m`). Fichiers lus et écrits en flux, par lots de 500 lignes :

| Lignes | Taille | Opération | Durée | Débit | Pic du tas |
|---|---|---|---|---|---|
| 100 000 | 4,7 Mo | protection avec sceau (2 passes) | 1,78 s | 56 301 lignes/s | 107 Mio |
| 100 000 | 4,7 Mo | individualisation (2 passes) | 1,67 s | 59 913 lignes/s | 110 Mio |
| 100 000 | 4,7 Mo | détection du filigrane | 0,43 s | 231 995 lignes/s | 98 Mio |
| 100 000 | 4,7 Mo | identification (30 candidats) | 0,44 s | 224 719 lignes/s | 98 Mio |
| 100 000 | 4,7 Mo | lecture du sceau | 0,49 s | 202 785 lignes/s | 98 Mio |
| 999 000 | 49,1 Mo | protection avec sceau (2 passes) | 15,25 s | 65 501 lignes/s | 214 Mio |
| 999 000 | 49,1 Mo | individualisation (2 passes) | 15,91 s | 62 803 lignes/s | 214 Mio |
| 999 000 | 49,1 Mo | détection du filigrane | 4,67 s | 213 979 lignes/s | 218 Mio |
| 999 000 | 49,1 Mo | identification (30 candidats) | 4,91 s | 203 649 lignes/s | 218 Mio |
| 999 000 | 49,1 Mo | lecture du sceau | 4,94 s | 202 365 lignes/s | 225 Mio |

- **Flux** : le fichier le plus gros accepté (50 Mo, 1 million de lignes, bornes `CsvLimits`) est traité dans 256 Mio sans jamais être chargé en entier.
- **Pic du tas** : il compte aussi les objets morts que le ramasse-miettes n'a pas encore libérés. Le vrai besoin est plus faible : la détection ne garde en mémoire que les lignes d'une couche, environ 7 %.
- **Débits** : la protection et l'individualisation font deux passes (validation complète, puis écriture) pour l'échec fermé ; c'est pourquoi elles sont environ 3,5 fois plus lentes que la détection. Une distribution de 30 copies d'un jeu d'un million de lignes demande donc environ 8 minutes, d'où la validation asynchrone et son délai de 30 minutes.
- **Le sceau** est inséré pour 999 000 lignes, mais pas pour 100 000 (capacité insuffisante avec γ = 5, voir [qim-sceau.md](qim-sceau.md)).

## 8. Traçabilité

La correspondance copie → destinataire → registre signé est vérifiée par les tests de l'enquête (`InvestigationServiceTest`, `InvestigationSealTest`) :

- **Registre** : les copies candidates sont lues dans le registre signé, pas dans une table modifiable.
- **Signature** : celle de l'entrée de la copie identifiée est revérifiée avec le certificat REGISTRY. Une signature invalide, ou une entrée corrigée, bloque l'attribution.
- **Rapport** : il est signé (Ed25519, clé REPORT) et revérifiable avec openssl ([ops/investigation/README.md](../ops/investigation/README.md)).

## 9. Ce qui n'est pas qualifié ici

- **Données** : uniquement synthétiques (distribution uniforme des valeurs). Sur des données réelles, la parité reste au hasard sous H0 grâce au HMAC, mais les tailles minimales dépendent du nombre de cellules vides des colonnes éligibles.
- **Attaquant** : on suppose qu'il ne connaît pas la clé. Avec la clé, il pourrait retrouver et effacer toutes les cellules marquées (SR-CON-04).
- **Transformations non couvertes** : la fusion avec un autre jeu ou l'agrégation (moyennes, regroupements) détruisent l'identité ligne par ligne. Elles sont hors du modèle, comme dans Agrawal et Kiernan.
