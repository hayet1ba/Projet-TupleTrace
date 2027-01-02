# Isolation organisationnelle

## Identité et relations

`AccountAuthentication` compare l'organisation de l'identité vérifiée avec celle de `AccountDirectory.active`. Les services reçoivent cet identifiant serveur. Les paramètres de chemin identifient la ressource recherchée. Ils ne choisissent pas l'organisation effective. Voir la [matrice par route](rbac.md).

- V1 lie `tt.app_user` à `tt.organization` et impose la même organisation dans `tt.role_assignment`. `IamResource.admin` transmet séparément acteur, organisation et cible. Une cible étrangère ou l'acteur lui-même ne peut être administré par cette voie.
- V10, V12 et V21 encadrent jeu, schéma, attributs, versions et protection. `DatasetResource` transmet l'organisation aux lectures de `DatasetQueries`. Un identifiant étranger et un identifiant absent ont la même réponse de consultation. La protection vérifie le jeu source.
- V14 à V16 encadrent destinataires, distributions et copies. Les compteurs de `DistributionRepository` et `CopyRepository` comparent aussi `organization_id` dans leurs sous-requêtes. Une copie requiert le lien entre le compte et le destinataire, y compris dans la même organisation. `CopyService` contrôle la copie et le lien avant consommation. `tt.consume_download` applique les contraintes de consommation.
- Le rapport est produit par POST /api/investigations/{datasetId}. `InvestigationResource.stillValid` revérifie le bearer dans la transaction finale après contrôle des droits. Aucun endpoint générique de suppression de jeu ou d'export global n'est ajouté.
- `tt.audit_page` filtre les événements de l'organisation. Les changements de politique sont des événements plateforme. L'absence d'un événement plateforme dans une page d'organisation est attendue.

## Ordre des décisions

Pour les jeux, destinataires, distributions et copies, `JtaBusinessTransactions.run` ouvre une transaction et obtient la connexion. `AuthorizationService.currentBusinessAccess` exige une portée métier reconnue et utilise deux instructions SQL au maximum avant le travail, indépendamment du nombre de lignes retournées.

1. `tt.rbac_allowed` verrouille en partage les lignes correspondantes de politique, affectation, compte et organisation jusqu'à la fin de la transaction. Pour la distribution, la même instruction vérifie aussi le rôle statutaire. Un refus arrête le traitement.
2. `AccessTokens.isCurrent` relit la session dans une **nouvelle instruction**. En READ COMMITTED, une déconnexion validée pendant l'attente du verrou est ainsi visible. La signature a été contrôlée à l'entrée HTTP.

Le traitement lourd reste hors transaction. `DistributionValidationWorker` transporte l'identité acceptée et répète la décision à chaque transaction, notamment avant publication. Une révocation peut donc interrompre une validation acceptée et laisser une distribution en attente. Vérifier l'état avant de relancer. Une issue de commit incertaine conserve les fichiers pour réconciliation. Les investigations ont leur propre contrôle final.

Cette frontière ne rappelle pas les octets déjà servis. Une révocation individuelle validée après la dernière lecture V22 ne préempte pas une transaction déjà admise. Les verrous peuvent retarder une suspension. Les lectures de profil et d'organisation utilisent l'état de la requête. L'isolation repose sur les contrôles applicatifs et SQL, sans garantie générale de filtrage de toutes les lignes pour un accès SQL direct.

## Qualification reproductible

Sur une base jetable `tupletrace_test` vide, suivre la préparation du job `build` de `.github/workflows/ci.yml` et exécuter `.\mvnw.cmd -B -ntp -Ppostgres-it clean verify`. Les contrôles HTTPS sont des programmes séparés qui nécessitent le WAR déployé sur WildFly 42, des comptes fictifs et le magasin de confiance de test.

| Preuve | Résultat attendu |
|---|---|
| OAuthBoundaryTest | Refus des chemins locaux inconnus et de l'administration sans rôle, permission ou preuve récente |
| PostgresIT.policyChangesAreAtomicAuditedAndVisibleOnTheNextDecision | Refus de l'opérateur applicatif, rollback de l'audit, attente bornée pour politique, rôle, compte et organisation, retrait visible après commit |
| PostgresIT.iamLifecycleIsolationAndRollback et oauthSessionRequiresItsOriginalAccountAndConfirmedFactor | Cible et session liées au compte, révocation et rollback |
| PostgresV10DatasetsIT, PostgresV12ProtectionIT, PostgresV14DistributionIT, PostgresV16RegistryIT | Refus des relations étrangères et consommation concurrente unique |
| JtaBusinessTransactionsTest | Erreur initiale conservée et distinction du commit incertain par doubles de test |
| OAuthHttpsChecks, mode standard | Refus audité des révocations administrative étrangère et personnelle |
| --distribution-contract | Retrait de permission ou logout pendant l'attente, listes et détails étrangers, refus du paramètre d'organisation |
| --distribution-concurrency | Validation et annulation concurrentes |
| --investigation-flow | Lien valide inutilisable par une autre organisation, téléchargement légitime puis rapport et contrôles finaux |
| AccountApiChecks | Profil, droits dynamiques et filtrage des organisations sur HTTPS |

## Coût observé

Mesures ponctuelles `EXPLAIN ANALYZE` sous PostgreSQL 17.12 local, opérateur de test, deux organisations et 5 000 jeux par organisation après `ANALYZE tt.dataset`. La première décision `recipients:manage` avec contrôle GESTIONNAIRE a pris 2,658 ms et une vérification V22 de session `profile` 5,501 ms. Mille appels à `tt.rbac_allowed` dans une instruction avec `generate_series(1,1000)` ont pris 66,491 ms au total.

Pour `SELECT name FROM tt.dataset WHERE id = ? AND organization_id = ?`, le plan utilise `dataset_organization_id_id_key` en 0,034 ms contre 0,028 ms pour la recherche expérimentale par clé primaire seule. Le comptage d'une organisation lit la table séquentiellement en 1,981 ms pour 50 % des lignes. Ces mesures isolées excluent le réseau JDBC, la charge HTTP et les attentes en production. Aucun nouvel index ni cache d'autorisation.
