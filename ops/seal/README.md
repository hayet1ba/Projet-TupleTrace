# Clés SEAL : signature du sceau caché

Chaque organisation signe le sceau caché de ses jeux protégés (BF-STG-01, cahier des charges §6.3) avec sa propre clé **Ed25519**, d'usage `SEAL`. Cet usage est déjà prévu par V2 : aucune migration.

- **Sans clé SEAL active :** les jeux sont protégés sans sceau. La réponse de protection l'indique (`quality.seal.status = NO_SEAL_KEY`).
- **Clé déclarée mais illisible :** la protection répond `503`. Le sceau n'est jamais absent sans que ce soit dit.

Message signé :

```
"TupleTrace seal content v1" 0x00 | contenu signé (53 octets : format, id_jeu, propriétaire, SHA-256 tronqué de l'original, date, id de clé)
```

Le sceau transporte aussi la clé publique brute (32 octets). Le tout est chiffré par le moteur avec une clé dérivée de la clé de marquage de la protection, puis caché dans les lignes. Format détaillé : [docs/qim-sceau.md](../../docs/qim-sceau.md).

## Ce qu'il faut

| Élément | Emplacement |
|---|---|
| Fichier de clé | `TT_KEY_DIR/<store_alias>.p12`, un fichier par clé |
| Entrée dans le fichier | alias `<store_alias>`, clé privée Ed25519 et son certificat |
| Mot de passe | variable `TT_SEAL_KEYSTORE_PASSWORD` (le même pour le magasin et la clé). Elle n'est lue que si l'organisation a une clé SEAL active. |
| Métadonnées | une ligne `tt.signing_key_version` (`purpose = 'SEAL'`), écrite par `tt_migrator` |

## 1. Créer la clé (sur l'hôte des clés)

```sh
ALIAS="seal-<organisation>-v1"
keytool -genkeypair -keyalg Ed25519 -alias "$ALIAS" \
  -keystore "$TT_KEY_DIR/$ALIAS.p12" -storetype PKCS12 \
  -storepass:env TT_SEAL_KEYSTORE_PASSWORD -keypass:env TT_SEAL_KEYSTORE_PASSWORD \
  -dname "CN=TupleTrace seal, O=<organisation>" -validity 3650
chmod 600 "$TT_KEY_DIR/$ALIAS.p12"
chown wildfly:wildfly "$TT_KEY_DIR/$ALIAS.p12"
```

Publier le certificat (`keytool -exportcert -rfc -alias "$ALIAS" ...`) auprès des vérificateurs autorisés. C'est la racine de confiance qui relie la clé publique du sceau à l'organisation (§6.3).

## 2. Déclarer la clé (par `tt_migrator`)

```sql
INSERT INTO tt.signing_key_version (organization_id, purpose, version, store_alias, status)
VALUES ('<organisation>', 'SEAL', 1, 'seal-<organisation>-v1', 'ACTIVE');
```

**Rotation :** même procédure que pour REGISTRY (voir [ops/registry/README.md](../registry/README.md)), avec `purpose = 'SEAL'`. Garder les anciens certificats : les sceaux déjà insérés se vérifient avec eux.

## Taille des jeux

Le sceau n'est inséré que si le jeu est assez grand (test de capacité du moteur) : environ 200 000 lignes avec `gamma` = 5, ou 80 000 avec `gamma` = 2. Pour la démonstration, utiliser un jeu de cette taille ou protéger avec `{"gamma": 2}`.

## Ce que le sceau prouve, et ce qu'il ne prouve pas

- **Il prouve :** quelle organisation a publié ce jeu, quel original il désigne (16 premiers octets du SHA-256), quand, et avec quelle clé. Cela tient même sans accès au registre, à condition d'avoir la clé de marquage (droit de déchiffrement) et le certificat (racine de confiance).
- **Il ne prouve pas :** que chaque cellule est intacte. L'intégrité exacte du fichier reste celle du SHA-256 enregistré.
