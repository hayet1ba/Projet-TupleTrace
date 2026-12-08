# Clés REPORT : signature des rapports d'enquête

Chaque organisation signe ses rapports d'enquête (SR-NRP-02) avec sa propre clé **Ed25519**, d'usage `REPORT` (déjà prévu par V2 : aucune migration). Le service signe le rapport, puis vérifie aussitôt la signature avec le certificat avant de le rendre.

Message signé :

```
"TupleTrace investigation report v1" 0x00 | octets UTF-8 exacts du rapport JSON
```

Le libellé est différent de celui du registre (`TupleTrace registry v1`) : une signature de rapport ne peut pas passer pour une signature du registre, et inversement.

## Ce qu'il faut

| Élément | Emplacement |
|---|---|
| Fichier de clé | `TT_KEY_DIR/<store_alias>.p12`, un fichier par clé |
| Entrée dans le fichier | alias `<store_alias>`, clé privée Ed25519 et son certificat |
| Mot de passe | variable `TT_REPORT_KEYSTORE_PASSWORD` (le même pour le magasin et la clé) |
| Métadonnées | une ligne `tt.signing_key_version` (`purpose = 'REPORT'`), écrite par `tt_migrator` |

L'enquête utilise aussi, sans rien écrire : `datasets.p12` et `TT_DATASET_KEYSTORE_PASSWORD` (l'extrait est gardé **chiffré** dans `TT_DATASET_DIR` le temps de l'enquête, puis supprimé), `marking.p12` et `TT_MARKING_KEYSTORE_PASSWORD` (clé de marquage de chaque protection), les certificats REGISTRY et `TT_REGISTRY_KEYSTORE_PASSWORD` (revérification de l'entrée du registre de la copie identifiée). Si la protection reconnue porte un sceau, `TT_SEAL_KEYSTORE_PASSWORD` sert aussi à ouvrir le certificat de la clé SEAL qui l'a signé (voir [ops/seal/README.md](../seal/README.md)). Une variable absente donne `503` sur la route d'enquête seulement.

## 1. Créer la clé (sur l'hôte des clés)

```sh
ALIAS="report-<organisation>-v1"
keytool -genkeypair -keyalg Ed25519 -alias "$ALIAS" \
  -keystore "$TT_KEY_DIR/$ALIAS.p12" -storetype PKCS12 \
  -storepass:env TT_REPORT_KEYSTORE_PASSWORD -keypass:env TT_REPORT_KEYSTORE_PASSWORD \
  -dname "CN=TupleTrace investigation reports, O=<organisation>" -validity 3650
chmod 600 "$TT_KEY_DIR/$ALIAS.p12"
chown wildfly:wildfly "$TT_KEY_DIR/$ALIAS.p12"
```

## 2. Déclarer la clé (par `tt_migrator`)

```sql
INSERT INTO tt.signing_key_version (organization_id, purpose, version, store_alias, status)
VALUES ('<organisation>', 'REPORT', 1, 'report-<organisation>-v1', 'ACTIVE');
```

Rotation : même procédure que pour REGISTRY (voir [ops/registry/README.md](../registry/README.md)) avec `purpose = 'REPORT'`. Garder les anciens certificats : les rapports déjà rendus se vérifient avec eux.

## 3. Vérifier un rapport sans TupleTrace

La réponse de l'enquête contient `signedReport` (les octets exacts signés, en Base64), `signature.value` (Base64) et `signature.keyId`. Avec le certificat publié de la clé (`keytool -exportcert -rfc`) :

```sh
jq -r .signedReport reponse.json | base64 -d > rapport.json
jq -r .signature.value reponse.json | base64 -d > rapport.sig
{ printf 'TupleTrace investigation report v1\0'; cat rapport.json; } > message.bin
openssl x509 -in report-cert.pem -pubkey -noout > report-pub.pem
openssl pkeyutl -verify -pubin -inkey report-pub.pem -rawin -in message.bin -sigfile rapport.sig
```

`Signature Verified Successfully` : le rapport n'a pas été modifié depuis sa signature. Toute modification, même d'un caractère, fait échouer la vérification.

## Limites connues

- Le quota (une enquête à la fois par enquêteur, deux sur le serveur) est en mémoire : valable pour **une seule instance WildFly**, comme les autres limiteurs.
- Le rapport n'est pas conservé côté serveur dans ce lot (aucune migration) : l'enquêteur garde la réponse signée ; l'audit garde la trace de l'enquête (acteur, jeu, corrélation). Une table `tt.investigation` serait une évolution possible.
