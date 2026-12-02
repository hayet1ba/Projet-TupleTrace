# Clés REGISTRY : signature du registre des distributions

Chaque organisation signe son registre (copies émises, révocations, corrections) avec sa propre clé **Ed25519**, d'usage `REGISTRY`. La base vérifie que la signature fait 64 octets et qu'elle utilise la clé `ACTIVE` de l'organisation ; le service signe, puis vérifie aussitôt la signature avec le certificat avant de l'enregistrer.

Message signé :

```
"TupleTrace registry v1" 0x00 | organisation (16 octets) | sequence_no (int8, gros-boutien) | entry_hash (32 octets)
```

Le contenu haché est décrit dans [docs/registre-et-telechargements.md](../../docs/registre-et-telechargements.md).

## Ce qu'il faut

| Élément | Emplacement |
|---|---|
| Fichier de clé | `TT_KEY_DIR/<store_alias>.p12`, un fichier par clé |
| Entrée dans le fichier | alias `<store_alias>`, clé privée Ed25519 et son certificat |
| Mot de passe | variable `TT_REGISTRY_KEYSTORE_PASSWORD` (le même pour le magasin et la clé) |
| Métadonnées | une ligne `tt.signing_key_version` (`purpose = 'REGISTRY'`), écrite par `tt_migrator` |

Règles pour `store_alias` : lettres, chiffres, `.`, `_` ou `-`, sans `.` en tête, 128 caractères au plus. Exemple : `registry-<org>-v1`.

## 1. Créer la clé (sur l'hôte des clés)

Le mot de passe est lu depuis une variable déjà exportée par le mécanisme de secrets ; il ne doit apparaître ni dans l'historique du shell ni dans le dépôt.

```sh
ALIAS="registry-<organisation>-v1"
keytool -genkeypair -keyalg Ed25519 -alias "$ALIAS" \
  -keystore "$TT_KEY_DIR/$ALIAS.p12" -storetype PKCS12 \
  -storepass:env TT_REGISTRY_KEYSTORE_PASSWORD -keypass:env TT_REGISTRY_KEYSTORE_PASSWORD \
  -dname "CN=TupleTrace registry, O=<organisation>" -validity 3650
chmod 600 "$TT_KEY_DIR/$ALIAS.p12"
chown wildfly:wildfly "$TT_KEY_DIR/$ALIAS.p12"
```

Vérifier : `keytool -list -v -keystore "$TT_KEY_DIR/$ALIAS.p12" -storepass:env TT_REGISTRY_KEYSTORE_PASSWORD` doit montrer une `PrivateKeyEntry` d'algorithme `Ed25519`.

**Sauvegarde** : copier le fichier `.p12` hors de l'hôte, séparément du mot de passe. Une clé perdue n'empêche pas de vérifier le registre (le certificat suffit), mais empêche de signer.

## 2. Déclarer la clé (par `tt_migrator`)

Une organisation a **au plus une** clé `REGISTRY` `ACTIVE`. Pour une première clé :

```sql
INSERT INTO tt.signing_key_version (organization_id, purpose, version, store_alias, status)
VALUES ('<organisation>', 'REGISTRY', 1, 'registry-<organisation>-v1', 'ACTIVE');
```

## 3. Rotation

1. Créer la nouvelle clé (`…-v2`) comme au point 1.
2. La déclarer `STAGED` :
   ```sql
   INSERT INTO tt.signing_key_version (organization_id, purpose, version, store_alias, status)
   VALUES ('<organisation>', 'REGISTRY', 2, 'registry-<organisation>-v2', 'STAGED');
   ```
3. Dans **une** transaction, retirer l'ancienne et activer la nouvelle :
   ```sql
   BEGIN;
   UPDATE tt.signing_key_version SET status = 'RETIRED'
    WHERE organization_id = '<organisation>' AND purpose = 'REGISTRY' AND status = 'ACTIVE';
   UPDATE tt.signing_key_version SET status = 'ACTIVE'
    WHERE organization_id = '<organisation>' AND purpose = 'REGISTRY' AND version = 2;
   COMMIT;
   ```
4. **Garder** l'ancien fichier `.p12` (ou au moins son certificat) : les entrées déjà signées se vérifient avec lui.

Une validation ou une révocation en cours pendant la rotation échoue proprement (la base refuse une signature avec une clé qui n'est plus `ACTIVE`) : la distribution reste PENDING (`lastFailure UNAVAILABLE` ou `REFUSED`) et peut être revalidée.

## Sans clé REGISTRY active

La validation (`POST /api/distributions/{id}/validate`) laisse la distribution PENDING avec `lastFailure UNAVAILABLE`, et la révocation répond `503`. Aucune copie n'est publiée.
