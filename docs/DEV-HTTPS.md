# Développement local en HTTPS (domaines locaux + mkcert)

Objectif : chaque membre de l'équipe reproduit la même configuration pour tester le flux OAuth/PKCE de bout en bout.
Le serveur OAuth exige HTTPS (`req.isSecure()`), un `redirect_uri` HTTPS exact, et le cookie `__Host-tt-oauth`
(`Secure`, sans attribut `Domain`) : on ne peut donc pas tester sur `http://localhost`.

> Statut : procédure de développement **local uniquement**. Les commandes WildFly de la section 4 n'ont pas encore été
> exécutées sur une instance WildFly 42 ; elles seront remplacées par les scripts `.cli` de l'encadrant une fois adaptés
> (voir `ATTRIBUTION.md`). Corrigez ce document si une commande diffère chez vous.

## 1. Noms de domaine retenus

Le domaine du projet est `tuple-trace.me`. Les scripts WildFly du cours (`ops/wildfly/course/`) servent la PWA sur l'hôte par défaut
et l'API sur un hôte dédié : **deux origines**.

| Environnement | PWA (React) | API (WAR) | Résolution | Certificat |
|---|---|---|---|---|
| Développement | `https://dev.tuple-trace.me:8443` | `https://api.dev.tuple-trace.me:8443` | fichier `hosts` → `127.0.0.1` | mkcert (local, non public) |
| Production | `https://tuple-trace.me` | `https://api.tuple-trace.me` | DNS public | certificat public (ex. Let's Encrypt), **jamais mkcert** |

Conséquences : le frontend est compilé avec `VITE_API_BASE=https://api.dev.tuple-trace.me:8443`, le callback OAuth est sur la PWA
(`https://dev.tuple-trace.me:8443/auth/callback`) et le cookie `__Host-tt-oauth` reste sur l'hôte API (authorize et interaction y ont lieu).
Voir `ops/wildfly/README.md` pour la configuration Undertow.

## 2. Fichier `hosts` (Windows)

1. Ouvrir le Bloc-notes **en tant qu'administrateur**, puis `C:\Windows\System32\drivers\etc\hosts`.
2. Ajouter à la fin :
   ```
   127.0.0.1  dev.tuple-trace.me
   127.0.0.1  api.dev.tuple-trace.me
   ```
3. Enregistrer, puis dans un terminal : `ipconfig /flushdns`.
4. Vérifier : `ping dev.tuple-trace.me` doit répondre depuis `127.0.0.1`.

Linux/macOS : même contenu dans `/etc/hosts` (avec `sudo`).

## 3. Certificats mkcert

Chaque membre installe **sa propre** autorité locale et génère **ses propres** certificats. Ne partagez jamais la CA ni les clés.

```powershell
# Installation (une des deux)
winget install FiloSottile.mkcert      # ou : choco install mkcert / scoop install mkcert

# 1) Installe l'autorité locale dans les magasins du système, de Firefox et de Java (si JAVA_HOME est défini)
mkcert -install

# 2) Génère le certificat dans un dossier HORS du dépôt
mkdir $env:USERPROFILE\.tupletrace\certs
cd $env:USERPROFILE\.tupletrace\certs
mkcert -pkcs12 -p12-file tuple-trace-dev.p12 dev.tuple-trace.me api.dev.tuple-trace.me localhost 127.0.0.1 ::1
```

- Le fichier `.p12` est protégé par le mot de passe fixe `changeit` de mkcert. C'est acceptable **uniquement** parce que la clé
  n'est approuvée que sur votre poste.
- Redémarrer le navigateur après `mkcert -install`.
- Ne committez rien venant de `mkcert -CAROOT` (`rootCA-key.pem` surtout) ni de `.tupletrace/certs`.
  Le dépôt ne doit contenir aucune clé privée.

## 4. WildFly : HTTPS et TLS 1.3

Le mot de passe du keystore est injecté par variable d'environnement, jamais écrit dans un fichier du dépôt :

```powershell
$env:TT_TLS_STORE_PASSWORD = "changeit"        # dev uniquement
copy $env:USERPROFILE\.tupletrace\certs\tuple-trace-dev.p12 $env:JBOSS_HOME\standalone\configuration\
```

Commandes `jboss-cli` (le serveur doit tourner ; vérifier d'abord le nom du listener avec
`/subsystem=undertow/server=default-server:read-resource(recursive=true)`) :

```
/subsystem=elytron/key-store=ttDevKS:add(path=tuple-trace-dev.p12,relative-to=jboss.server.config.dir,type=PKCS12,credential-reference={clear-text="${env.TT_TLS_STORE_PASSWORD}"})
/subsystem=elytron/key-manager=ttDevKM:add(key-store=ttDevKS,credential-reference={clear-text="${env.TT_TLS_STORE_PASSWORD}"})
/subsystem=elytron/server-ssl-context=ttDevSSC:add(key-manager=ttDevKM,protocols=[TLSv1.3])
/subsystem=elytron/server-ssl-context=ttDevSSC:write-attribute(name=cipher-suite-names,value="TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256")
/subsystem=undertow/server=default-server/https-listener=https:write-attribute(name=ssl-context,value=ttDevSSC)
reload
```

`protocols=[TLSv1.3]` répond à l'exigence TLS 1.3 de l'encadrant. Si un outil de test n'est pas compatible, le noter plutôt
que d'élargir silencieusement les protocoles.

## 5. Variables d'environnement du serveur (OAuth)

À définir **avant** de lancer WildFly, dans le même terminal :

```powershell
# Callbacks autorisés pour le client public tupletrace-pwa (URI exactes, HTTPS, séparées par des espaces)
$env:TT_OAUTH_CALLBACKS = "https://dev.tuple-trace.me:8443/auth/callback"
# Les autres variables (TT_JDBC_URL, TT_APP_PASSWORD, TT_TOKEN_ISSUER, ...) restent celles de ops/postgres/README.md
```

Le build servi par WildFly et le WAR utilisent aussi `TT_WEB_ROOT` (dossier de la PWA, slashes `/` même sous Windows) :
`$env:TT_WEB_ROOT = "C:/wildfly/www/root"`.

`TT_PROFILE=isolated-development` (login JSON historique) ne sert que tant que le client React n'a pas migré vers OAuth.
Il disparaîtra à la fusion de la migration PKCE.

## 6. Vérifications

| Vérification | Commande / action | Résultat attendu |
|---|---|---|
| Résolution | `ping dev.tuple-trace.me` | `127.0.0.1` |
| Confiance | ouvrir `https://api.dev.tuple-trace.me:8443/api/health` | pas d'avertissement de certificat |
| TLS 1.3 | `openssl s_client -connect api.dev.tuple-trace.me:8443 -tls1_3 </dev/null` | `Protocol : TLSv1.3` |
| TLS 1.2 refusé | `openssl s_client -connect api.dev.tuple-trace.me:8443 -tls1_2 </dev/null` | échec de la négociation |
| curl | `curl --cacert "$(mkcert -CAROOT)/rootCA.pem" https://api.dev.tuple-trace.me:8443/api/health` | 200 |

Sans `openssl` sous Windows, utiliser celui fourni par Git Bash.

## 7. Serveur Vite en HTTPS (`npm run dev:https`)

Permet de tester OAuth avec le rechargement à chaud, sans passer par le build servi par WildFly. L'origine de la PWA devient
`https://dev.tuple-trace.me:5173` (port fixe).

1. Générer le certificat au format PEM (hors du dépôt) :
   ```powershell
   cd $env:USERPROFILE\.tupletrace\certs
   mkcert -cert-file dev.pem -key-file dev-key.pem dev.tuple-trace.me api.dev.tuple-trace.me localhost 127.0.0.1 ::1
   ```
2. Dans `frontend/`, avec l'API sur son hôte dédié :
   ```powershell
   $env:TT_DEV_CERT = "$env:USERPROFILE\.tupletrace\certs\dev.pem"
   $env:TT_DEV_KEY  = "$env:USERPROFILE\.tupletrace\certs\dev-key.pem"
   $env:VITE_USE_MOCKS = 'false'; $env:VITE_MOCK_AUTH = 'false'; $env:VITE_API_BASE = 'https://api.dev.tuple-trace.me:8443'
   npm run dev:https
   ```
3. Ouvrir `https://dev.tuple-trace.me:5173`.
4. Côté serveur, ajouter ce callback à `TT_OAUTH_CALLBACKS` (URI séparées par un espace) avant de démarrer WildFly :
   `https://dev.tuple-trace.me:8443/auth/callback https://dev.tuple-trace.me:5173/auth/callback`.
   Le CORS du cours accepte déjà n'importe quel port du domaine ; l'origine `:5173` doit aussi être acceptée par `PublicClientRegistry` (déduite des callbacks).

Le fichier `frontend/vite.config.https.ts` lit ces deux variables et refuse de démarrer si elles manquent. Rien n'est enregistré dans le dépôt.

## 8. Production

- Domaine `tuple-trace.me` avec un certificat reconnu publiquement (jamais mkcert), TLS 1.3 et HSTS.
- Fichiers `.properties` et `TT_OAUTH_CALLBACKS` **distincts** : `https://tuple-trace.me/auth/callback` seulement.
  Aucune URI `dev.` ni `localhost` en production.
- Aucun mot de passe de keystore ou clé privée dans le dépôt : injection au démarrage (Elytron credential store).

## 9. Dépannage

| Symptôme | Cause probable |
|---|---|
| Avertissement de certificat | `mkcert -install` non exécuté, ou navigateur non redémarré |
| `dev.tuple-trace.me` introuvable | `hosts` non enregistré en administrateur, ou cache DNS non vidé |
| `error=invalid_request` sur `/authorize` | l'URI de callback ne correspond pas **exactement** à `TT_OAUTH_CALLBACKS` (port, chemin, `/` final) |
| Boucle de connexion | l'authorize et l'interaction ne sont pas sur le même hôte (cookie `__Host-`) |
| Erreur CORS dans la console | `TT_OAUTH_CALLBACKS` ne contient pas l'origine exacte de la PWA, ou `api.domains` ne correspond pas (`ops/wildfly/dev.properties`) |
| 400 sur `/api/oauth/*` | requête reçue en HTTP, ou proxy qui ne transmet pas le schéma HTTPS |

## Dépannage WildFly local (constaté sur WildFly 42, Windows)

- **`SSLHandshakeException: No appropriate protocol`** (le client voit `handshake_failure` ou `failed to receive handshake`) : un contexte SSL limité à `TLSv1.3`
  sans `cipher-suite-names` n'offre aucune suite utilisable. Ajouter la ligne `write-attribute(name=cipher-suite-names, ...)` de la section 4, puis `reload`.
- **`Cannot resolve expression '... ${csp.api.origin} ...'`** : `jboss-cli --properties` ne remplace pas les variables `${...}` placées dans une valeur
  entre guillemets (cas de `frontend-security-headers.cli` et `http-limits.cli`). Exécuter une copie du script où les valeurs de `ops/wildfly/dev.properties`
  sont déjà remplacées, **hors du dépôt** ; le script du dépôt reste inchangé. `default-host.cli` et `add-api.cli` s'exécutent sans cette étape.
- **Ordre constaté** : PostgreSQL et migrations, clés, comptes de test, WildFly avec les variables `TT_*`, pilote JDBC, `datasource.cli`, `authentication.cli`,
  TLS, puis `deploy-frontend.ps1`, `wildfly.ps1 -Action Deploy` et `-Action Configure`.