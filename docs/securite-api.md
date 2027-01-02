# Sécurité des entrées HTTP et validation asynchrone

## Contrats d’entrée

| Parcours | Vérification côté serveur | Résultat attendu |
|---|---|---|
| Corps JSON IAM lus par `IamResource.fields` et connexion locale `LoginResource` | HTTPS, aucun paramètre de requête, objet plat, champs autorisés sans doublon, valeurs chaînes, 8 192 octets au maximum | 400 pour un corps invalide. Au-delà de la limite, 400 côté IAM et 413 pour la connexion historique, réservée au profil local autorisé. |
| `IamResource.stringFields` | Décodage UTF-8 strict avant JSON-P, refus de NUL et des substituts Unicode isolés, y compris après décodage des échappements JSON | Refus avant utilisation des valeurs. Les tampons explicites sont effacés, les chaînes Java restent gérées par la JVM. |
| `JsonMediaType.accepts` | `application/json`, éventuellement un unique `charset=UTF-8` avec ou sans guillemets, sans distinction de casse | Les autres paramètres sont refusés. Cette règle s’applique aussi aux corps JSON de distribution et de protection. Le corps vide de protection conserve la configuration par défaut. |
| `GET /api/audit` | `after` et `limit` uniques, chiffres ASCII uniquement, respectivement 1 à 19 et 1 à 3 chiffres | Curseur de 0 à `Long.MAX_VALUE`, limite de 1 à 100, valeurs par défaut 0 et 50. Paramètre inconnu, signe, doublon ou dépassement donnent 400. |
| `OAuthCors` | Origine configurée, méthode permise pour la route, tous les champs `Access-Control-Request-Headers` contrôlés, y compris les lignes répétées | Prévol accepté en 204 ou refusé en 403. `X-Download-Token` est réservé au téléchargement. |

La PWA envoie `application/json`. Un autre encodage déclaré entraîne un refus 415. `IamResource.UnsupportedJson` est une exception applicative EJB afin de conserver ce statut jusqu’à Jakarta REST. Un corps mal encodé déclaré en UTF-8 donne 400 sur les routes IAM.

Les formulaires OAuth et les imports multipart ont leurs propres lecteurs. `OAuthServlet` lie le contrôle CSRF à l’interaction et à sa phase, avec un cookie `__Host-tt-oauth` marqué `Secure`, `HttpOnly` et `SameSite=Lax`. CORS détermine ce que le navigateur peut lire. Le serveur vérifie séparément l’identité, les permissions, l’organisation et les relations entre ressources.

## Fichiers et remise des résultats

- Pour les imports CSV, conserver les [limites HTTP WildFly](../ops/wildfly/http-limits.cli) en plus des bornes de lecture applicatives. `BoundedMultipartReader` limite les en-têtes de partie à 4 Kio et l’épilogue à 1 Kio. Vérifier la configuration du connecteur et du proxy avant de qualifier les imports volumineux en production.
- `CopyService` vérifie le contenu avant la consommation du droit de téléchargement. `tt.consume_download` décide sous verrou. Une interruption réseau après validation de la transaction peut donc consommer un usage sans remise complète.
- `InvestigationService` referme le stockage intermédiaire dans un bloc `finally`. Le contrôle de remise du rapport utilise à nouveau `AccessTokens.verify` en production. Les décisions d’accès ne sont pas déduites des identifiants fournis dans l’URL.

## Erreurs et corrélation

`RequestCorrelation.current` crée un UUID côté serveur. Pour les erreurs REST de 400 à 599, `ProblemResponses` remplace la représentation par `application/problem+json` avec `Cache-Control: no-store`. L’en-tête `X-Correlation-ID`, le champ `traceId` et l’URN de `instance` portent le même UUID. Les métadonnées de longueur, d’encodage, de téléchargement et de validation de l’ancienne entité sont retirées. Les en-têtes de protocole tels que `WWW-Authenticate`, `Allow` et `Retry-After` restent disponibles lorsqu’ils sont fournis.

Pour une exception inattendue arrivée au mapper, rechercher cet UUID dans le journal serveur. Le mapper consigne la classe de l’exception sans son message ni ses paramètres. Une indisponibilité lors de l’authentification ou de l’audit d’un refus anonyme produit un problème 503. `OAuthServlet` conserve son format d’erreur OAuth et indique les méthodes permises sur ses réponses 405. Un refus du connecteur avant entrée dans l’application ou une réponse déjà envoyée échappe à ce filtre.

## Une tentative par validation

1. `DistributionValidationService.start` réserve un créneau dans `ValidationTracker` et génère un UUID de tentative distinct de la corrélation HTTP. La limite reste une validation par organisation et deux au total par instance.
2. `DistributionValidationWorker.validate` transmet la tentative au service. Sous verrou, `started` ne laisse démarrer qu’une fois la tentative courante. Une attente supérieure à cinq minutes est constatée au prochain contrôle du suivi. Un appel tardif ne peut ni produire de copies ni libérer le créneau d’une nouvelle tentative. `dispatchFailed` libère uniquement une tentative encore en attente.
3. Le service vérifie l’interruption avant le chargement des ressources, entre les destinataires et avant la transaction finale. La génération respecte aussi `TT_VALIDATION_TIMEOUT_MINUTES`. Une interruption constatée à ces points laisse la distribution en attente et signale `UNAVAILABLE`. Le contrôle est coopératif et ne peut interrompre une entrée-sortie bloquée.
4. `JtaBusinessTransactions.run` revérifie l’accès de l’acteur avant les opérations en base. La transaction finale regroupe copies, registre, signatures, transition d’état et audit. En cas d’échec connu avant publication, le service tente de retirer ses fichiers. Si l’issue du commit est inconnue, les fichiers sont conservés. Réconcilier PostgreSQL et le [stockage](../ops/datasets/README.md) avant toute décision de nettoyage.

Le suivi reste local et volatil. Après redémarrage, consulter l’état persistant avant de relancer une validation. Voir le [contrat de distribution](contrat-distribution.md). Aucune modification du schéma ni de la réponse REST n’est nécessaire pour l’identifiant interne de tentative.

## Reproduction sur données fictives

| Couche | Contrôles |
|---|---|
| `RequestCorrelationTest` | Origines ambiguës, lignes CORS répétées, types JSON, remplacement des métadonnées, panne d’audit et confidentialité du 503 |
| `ValidationPartsTest` | Horloge contrôlée, tentative obsolète, compétition entre deux threads, limites des créneaux |
| `DistributionValidationServiceTest` | Échec de soumission, relance, interruption avant publication, conservation en cas de commit incertain |
| `OAuthHttpsChecks` | UTF-8 invalide, UTF-16, caractères interdits, frontière 8 192/8 193 octets, prévol ambigu, contrats de distribution et d’investigation |
| `AccountApiChecks` | Connexion historique avec paramètre inattendu et pagination d’audit invalide |

Exécuter `.\mvnw.cmd -B -ntp -Ppostgres-it clean verify` avec une instance PostgreSQL 17 de test, puis `python -B ci/check_war.py tupletrace-api/target/tupletrace.war`. Les vérifications HTTPS nécessitent un déploiement distinct sur WildFly 42. Suivre [la configuration CI](../.github/workflows/ci.yml) avec des clés et comptes jetables, le profil production pour OAuth puis le profil `isolated-development` pour la connexion historique. Les tests de concurrence du suivi en mémoire et les contrôles HTTPS ne reproduisent pas une panne physique du coordinateur JTA.
