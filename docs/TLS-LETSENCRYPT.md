# Certificat Let's Encrypt, TLS 1.3 et HSTS

Procédure suivie pour `dev.tuple-trace.me` et `api.dev.tuple-trace.me` (domaine `tuple-trace.me`, DNS chez Namecheap BasicDNS),
avec WildFly 42 sous Windows. Aucun secret dans ce document : le `.pfx`, son mot de passe et les enregistrements TXT restent hors du dépôt.

## État

| Élément | État |
|---|---|
| Certificat Let's Encrypt de production (émetteur `CN=YR2, O=Let's Encrypt`), SAN : les deux noms | obtenu et installé |
| TLS 1.3 accepté, TLS 1.2 refusé | vérifié en local |
| HSTS (`max-age=63072000; includeSubDomains; preload`) | vérifié en local, après correction (voir 4) |
| Accès depuis Internet et test SSL Labs | **non fait** : il faut un serveur joignable sur le port 443 |

Les vérifications ont été faites depuis le poste de développement (`curl --resolve ... 127.0.0.1`), pas depuis Internet.

## 1. Obtenir le certificat (win-acme, validation DNS-01)

DNS-01 évite d'ouvrir le port 80 : Let's Encrypt vérifie un enregistrement TXT.

```powershell
cd C:\TupleTrace-local\wacs
.\wacs.exe --baseuri https://acme-v02.api.letsencrypt.org/ --accepttos --emailaddress <adresse> `
  --target manual --host dev.tuple-trace.me,api.dev.tuple-trace.me `
  --validationmode dns-01 --validation manual `
  --store pfxfile --pfxfilepath C:\TupleTrace-local\tls --pfxpassword "<mot de passe du pfx>"
```

- Faire d'abord un essai avec `--test --baseuri https://acme-staging-v02.api.letsencrypt.org/`, puis relancer sans `--test` avec l'adresse de production.
- **`--baseuri` est indispensable** : par défaut win-acme 2.4 utilise ZeroSSL, pas Let's Encrypt.
- À chaque nom, win-acme affiche un TXT à créer. Dans Namecheap (Advanced DNS) : Host `_acme-challenge.api.dev` puis `_acme-challenge.dev`
  (sans le domaine), valeur sans guillemets. Contrôler avec `nslookup -type=TXT <nom> 8.8.8.8`, puis « Retry check ». Les valeurs changent à chaque demande.
- Répondre `n` au renouvellement automatique : la validation manuelle ne peut pas se renouveler seule.

Contrôle du certificat (l'option `-v` de `keytool` plante en français, JDK 25) :

```powershell
$c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new("C:\TupleTrace-local\tls\dev.tuple-trace.me.pfx", "<mot de passe>")
$c.Issuer; $c.NotAfter
($c.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.17" }).Format($true)   # noms alternatifs (OID, indépendant de la langue)
```

Un émetteur contenant `(STAGING)` est le certificat d'essai.

## 2. Installer le certificat dans WildFly

```powershell
$env:JBOSS_HOME = "C:\TupleTrace-local\wildfly-42.0.0.Final"
Copy-Item C:\TupleTrace-local\tls\dev.tuple-trace.me.pfx "$env:JBOSS_HOME\standalone\configuration\tuple-trace-prod.pfx"
```

Dans le script de démarrage local (hors dépôt), `$env:TT_TLS_STORE_PASSWORD` reçoit le mot de passe du `.pfx` (`docs/DEV-HTTPS.md`, section 4).
Puis, serveur démarré :

```powershell
& "$env:JBOSS_HOME\bin\jboss-cli.bat" --connect --command="/subsystem=elytron/key-store=ttDevKS:write-attribute(name=path,value=tuple-trace-prod.pfx)"
& "$env:JBOSS_HOME\bin\jboss-cli.bat" --connect --command="reload"
```

Le contexte TLS (`protocols=[TLSv1.3]`, suites TLS 1.3) est celui de `docs/DEV-HTTPS.md` : il n'est pas modifié.

## 3. TLS 1.3 uniquement

Depuis un poste où le nom ne résout pas vers lui-même, forcer la résolution :

```powershell
curl.exe --resolve dev.tuple-trace.me:8443:127.0.0.1 -sI https://dev.tuple-trace.me:8443/
curl.exe --resolve dev.tuple-trace.me:8443:127.0.0.1 --tlsv1.2 --tls-max 1.2 -v -o NUL https://dev.tuple-trace.me:8443/
```

La seconde doit échouer (`SEC_E_UNSUPPORTED_FUNCTION` avec schannel). Pour lire l'émetteur réellement servi (et ne pas se fier à la confiance du poste, qui peut
encore accepter mkcert) : `openssl s_client -connect 127.0.0.1:8443 -servername dev.tuple-trace.me -tls1_3`, ligne `issuer`.

## 4. HSTS derrière une redirection de ports

`ops/wildfly/course/default-host.cli` limite le filtre HSTS au port local 443 (`equals(%p,443)`). Derrière une redirection 443 vers 8443, ou en développement
sur 8443, l'en-tête n'est jamais envoyé : constaté ici (tous les autres en-têtes de sécurité étaient présents, pas `Strict-Transport-Security`).
`ops/wildfly/hsts-behind-proxy.cli` ajoute le port 8443 au prédicat sans modifier les scripts du cours :

```powershell
& "$env:JBOSS_HOME\bin\jboss-cli.bat" --connect --file=ops/wildfly/hsts-behind-proxy.cli
```

Avertissement : `max-age` de deux ans avec `includeSubDomains` est difficile à annuler dans un navigateur qui l'a vu. Ne pas inscrire le domaine à la liste
de préchargement tant que tous les sous-domaines ne sont pas en HTTPS durable.

## 5. Avant SSL Labs

SSL Labs ne teste que le port 443 d'un nom public. Il faut donc, sur un serveur joignable d'Internet :
- les enregistrements A de `dev` et `api.dev` vers son IP ; retirer les lignes de `hosts` qui renvoient ces noms vers `127.0.0.1` ;
- le port 443 vers WildFly (redirection 443 vers 8443, ou écoute directe) et le pare-feu ouvert ;
- le certificat et le script HSTS ci-dessus.

Un hébergement domestique n'est pas adapté : redirection de ports parfois impossible, adresse partagée (CGNAT) ou changeante, machine éteinte.
Un petit VPS est préférable. Un résultat plafonné par l'absence de TLS 1.2 serait à documenter, pas à corriger : TLS 1.3 seul est une exigence du projet.

## 6. Renouvellement

Le certificat dure 90 jours (jusqu'au 10 mars 2027 pour celui émis le 10 décembre 2026). La validation manuelle ne se renouvelle pas seule :
refaire l'étape 1 (nouveaux TXT) environ un mois avant l'échéance, remplacer le `.pfx`, puis `reload`. Pour automatiser, passer à un plugin DNS de win-acme
(Namecheap n'en a pas dans la liste de la version 2.4.1) ou à un serveur Linux avec certbot.

## À ne jamais committer

`*.pfx`, `*.p12`, `*.pem`, clés privées, mot de passe du keystore, dossier `wacs`, valeurs des TXT `_acme-challenge`.
