# Sceau d'intégrité caché (stéganographie) — moteur qim

Exigences : BF-STG-01 (sceau caché, signé, chiffré, avec code correcteur), SR-CON-04 (sans la clé, ni la présence ni l'emplacement du sceau ne sont déterminables), SR-CON-05 (sous-clés séparées par usage). Référence : cahier des charges §6.3 et §6.4.

Cette étape couvre le **canal caché** dans le moteur (`tupletrace-qim`). Le contenu du sceau (champs, signature Ed25519, clé publique) est préparé et vérifié par l'API (étape suivante) : pour le moteur, ce sont 149 octets opaques.

## Chaîne complète

```
contenu (149 o)  = contenu signé (53) | signature Ed25519 (64) | clé publique (32)        [API]
sceau chiffré    = nonce (12) | AES-256-GCM(K_seal, contenu, AAD) | étiquette (16) = 177 o [SealCipher]
mot codé         = 2 blocs Reed-Solomon RS(178, 89), entrelacés = 356 o = 2 848 bits      [SealCodec]
insertion        = ligne de la couche SEAL -> bit d'indice HMAC(K_stg, pk) mod 2 848     [MarkingEngine]
lecture          = votes par position, majorité, Reed-Solomon, AES-GCM                   [SealReader]
```

| Clé | Dérivation | Usage |
|---|---|---|
| K_stg | HKDF(Km, "stg", id_jeu, version du schéma) | position d'une ligne dans le sceau codé |
| K_seal | HKDF(Km, "seal-enc", id_jeu, version du schéma) | AES-256-GCM du sceau |

- **Nonce** : 96 bits tirés par `SecureRandom` à chaque chiffrement, jamais dérivé de id_jeu.
- **AAD** : `"TupleTrace seal v1" | 0x00 | id_jeu | version`. Un sceau copié vers un autre jeu ne s'ouvre pas.
- **Droit de déchiffrement** : seul le détenteur de Km, c'est-à-dire de la clé de marquage de la protection, lit le sceau (§6.3).
- **Couches** : le sceau utilise la couche SEAL, disjointe du filigrane et de l'empreinte. Il est inséré à la protection, puis traverse l'individualisation sans changement : chaque copie le porte.

## Pourquoi Reed-Solomon *et* des votes

- Chaque ligne de la couche SEAL porte un bit, à une position tirée par HMAC. Certaines positions reçoivent plusieurs votes, d'autres aucun.
- **Vote majoritaire** : il absorbe le bruit. Une égalité ou l'absence de vote laisse le bit inconnu.
- **Reed-Solomon sur GF(256)** : il reconstruit les octets manquants (effacements : au moins un bit inconnu dans l'octet) et corrige les octets faux (erreurs), tant que 2·erreurs + effacements ≤ 89 par bloc.
- **AES-GCM** : il authentifie le résultat. Une « fausse correction » de Reed-Solomon, des données sans sceau ou une autre clé ne passent pas l'étiquette de 128 bits.

## Test de capacité (§6.4 : « activation uniquement si le test de capacité réussit »)

- Pendant la passe 1 (marquage à blanc), le moteur compte les cellules qui porteraient chaque position.
- Si un bloc a plus de **44** octets effacés sur le **jeu complet** (la moitié de sa capacité), le jeu est protégé **sans sceau** (`INSUFFICIENT_CAPACITY`). La couche SEAL reste alors intacte, octet pour octet identique à une protection sans sceau.
- La moitié restante sert de marge pour un extrait qui a perdu des lignes ou dont des cellules ont été modifiées.

## Mesures (données synthétiques, 3 colonnes ELIGIBLE)

| γ | Lignes | Cellules du sceau | Pire bloc (octets effacés) | Sceau | Jeu complet | Extrait 70 % | Extrait 50 % |
|---|---|---|---|---|---|---|---|
| 5 | 50 000 | 3 311 | 170 | non activé | — | — | — |
| 5 | 100 000 | 6 662 | 106 | non activé | — | — | — |
| 5 | 150 000 | 10 021 | 45 | non activé | — | — | — |
| 5 | 200 000 | 13 317 | 13 | **inséré** | relu | relu | refusé |
| 2 | 30 000 | 5 043 | 138 | non activé | — | — | — |
| 2 | 50 000 | 8 191 | 67 | non activé | — | — | — |
| 2 | 80 000 | 13 383 | 14 | **inséré** | relu | relu | refusé |

- **Seuil pratique** : environ 13 000 cellules de sceau, soit environ 200 000 lignes avec γ = 5 ou 80 000 avec γ = 2. L'estimation du cahier des charges (une ligne par bit) était trop optimiste, parce qu'un octet est perdu dès qu'un seul de ses 8 bits manque.
- **Durée** : la protection de 200 000 lignes avec sceau prend environ 6 s (deux passes).
- **Bruit** (80 000 lignes, γ = 2) :
  - 2 % de lignes modifiées : la majorité absorbe le bruit, 0 erreur à corriger ;
  - 15 % : sceau relu, 7 octets corrigés par Reed-Solomon.
- **Jamais de faux sceau** : sans sceau, avec une autre clé, pour un autre jeu ou sur un extrait trop petit, la lecture rend `INSUFFICIENT_DATA` ou `NOT_AUTHENTIC`, jamais un contenu.

Tests : `ReedSolomonTest`, `SealCipherTest`, `SealTest` (tupletrace-qim).

## Limites

- **Taille** : le sceau ne protège que les grands jeux. La démonstration doit utiliser un jeu d'au moins environ 200 000 lignes (γ = 5) ou baisser γ.
- **Ce qui est authentifié** : le sceau atteste ce qui a été publié, par qui et dans quelle version. Il ne prouve rien sur les cellules qui ne le portent pas. L'intégrité fine du fichier reste celle du SHA-256 enregistré.
- **Lignes dupliquées** : comme pour le filigrane, les lignes dont la pk est répétée dans l'extrait sont écartées.
