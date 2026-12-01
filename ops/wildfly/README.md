# WildFly / Undertow : hôtes, API et PWA

Utilise les scripts du cours **tels quels** (`ops/wildfly/course/`) avec nos fichiers de variables.

## Topologie retenue (impose par les scripts du cours)

| Rôle | Hôte dev | Hôte prod | Mécanisme |
|---|---|---|---|
| PWA React (fichiers compilés) | `dev.tuple-trace.me:8443` | `tuple-trace.me` | `default-host.cli` : `default.path` = `${env.TT_WEB_ROOT}` |
| API Java (WAR) | `api.dev.tuple-trace.me:8443` | `api.tuple-trace.me` | `add-api.cli` : `default-web-module` = `tupletrace-0.1.0.war` |

Conséquence : **deux origines**. Le frontend reçoit `VITE_API_BASE` au build, l'API autorise la PWA via CORS, et la CSP de la PWA
liste l'hôte API dans `connect-src` (`frontend-security-headers.cli`).
`add-host.cli` (hôte statique supplémentaire) n'est pas nécessaire : l'hôte par défaut sert déjà la PWA.

## Ordre d'exécution (WildFly démarré avec les variables d'environnement)

```powershell
$env:JBOSS_HOME = 'C:\wildfly-42'
.\ops\scripts\deploy-frontend.ps1 -WebRoot C:/wildfly/www/root -ApiBase https://api.dev.tuple-trace.me:8443   # TT_WEB_ROOT = C:/wildfly/www/root
.\ops\scripts\wildfly.ps1 -Action Deploy    -Profile dev     # WAR nommé tupletrace-0.1.0.war
.\ops\scripts\wildfly.ps1 -Action Configure -Profile dev     # default-host.cli, add-api.cli, en-têtes PWA
.\ops\scripts\wildfly.ps1 -Action Status    -Profile dev
```
Équivalent manuel : `jboss-cli.bat --connect --file=ops/wildfly/course/<script>.cli --properties=ops/wildfly/dev.properties`.
Le WAR doit être déployé **avant** `add-api.cli` : `default-web-module` désigne son nom.

## Points à valider (non testés ici : aucun WildFly disponible)

1. **`jboss-web.xml`** (fichier de Chaima) contient `context-root=/` mais pas de `<virtual-host>`. Sans lui, le WAR se rattache à l'hôte par défaut
   (celui de la PWA) au lieu de `tupletrace-host`. Il faut sans doute ajouter `<virtual-host>tupletrace-host</virtual-host>` : à décider avec Chaima.
2. **Parenthèse manquante ?** Ligne `set corsRegex=...` de `default-host.cli` et `add-host.cli` : `:resolve-expression(` n'est pas refermée
   (`add-api.cli` l'est). Si `jboss-cli` signale une erreur, ne pas corriger le fichier du cours : en parler à l'encadrant ou documenter une copie corrigée.
3. **Nom du WAR** : Maven produit `tupletrace.war` (`finalName=tupletrace`). On le déploie avec `--name=tupletrace-0.1.0.war` plutôt que de modifier `pom.xml`.
   `api.version` doit suivre la version du `pom.xml` (0.1.0).
4. **CORS** : les filtres du cours renvoient `Access-Control-Allow-Origin: *` avec `Allow-Credentials: true` pour les origines du domaine.
   Sans effet pour nous (jeton en en-tête `Authorization`, aucun cookie envoyé à l'API), mais un scanner le signalera. `OAuthServlet` et `OAuthCors`
   écrasent l'en-tête avec l'origine exacte sur leurs routes. `Expose-Headers` du cours n'inclut pas `X-Correlation-ID` : le frontend ne peut le lire
   que si le corps `problem+json` contient `traceId`.
5. **SPA** : `error-page 404 -> index.html` sert l'application avec un statut 404 au rechargement d'une route (`/datasets/12`). Ça fonctionne
   dans le navigateur ; une fois la PWA installée, c'est le service worker qui sert `index.html`.
6. **HSTS / redirection HTTP** ne s'appliquent qu'aux ports 443 et 80 (`equals(%p,443)`) : absents en développement sur 8443, voulus en production.
7. **Import 50 Mio** : `http-limits.cli` règle `max-post-size` à 55 050 240 octets sur les listeners `default` et `https` (noms par défaut de WildFly ;
   vérifier avec `/subsystem=undertow/server=default-server:read-resource(recursive=true)`). Au-delà, Undertow peut couper la connexion sans corps
   `problem+json` : le frontend refuse déjà > 50 Mio avant l'envoi. La limite multipart du WAR doit être au moins égale (à confirmer avec Yosr).
8. **TLS** : ces scripts ne configurent pas le certificat. Voir `docs/DEV-HTTPS.md` §4 (keystore mkcert, TLS 1.3).
