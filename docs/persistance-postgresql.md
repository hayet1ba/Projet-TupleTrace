# Persistance PostgreSQL de TupleTrace

## Lecture transactionnelle des habilitations

`tt.role_assignment` rattache le couple organisation et utilisateur à `tt.rbac_role`.
`tt.rbac_role_permission` associe ce rôle à `tt.rbac_permission` au niveau plateforme.
V18 expose à `tt_app` les fonctions de décision `tt.rbac_permissions` et `tt.rbac_allowed`.
V20 réserve la liaison `investigations:run` à ENQUETEUR. La relecture de session passe par
`tt.iam_token_current` de V22. Le durcissement réutilise ces objets sans migration, index
ou privilège supplémentaire. Voir [administration](rbac.md) et [verrous et mesures](multi-tenancy.md).

## Schéma et parcours

PostgreSQL 17 stocke les métadonnées et les états transactionnels dans `tt`.
Les fichiers chiffrés restent hors de PostgreSQL. Flyway applique le schéma
avec `tt_migrator`. WildFly utilise `tt_app` via la datasource JTA
`java:/jdbc/TupleTraceDS`. Le bootstrap sépare le rôle lecteur du journal
`tt_audit_reader`. Les rôles métier du RBAC sont des lignes SQL.

| Migrations | Tables | Relations et garanties principales |
|---|---|---|
| V1 | `organization`, `app_user`, `role_assignment` | UUID, e-mail unique, affectations rattachées au compte et à son organisation par clé composite, exclusion du cumul avec le rôle administrateur |
| V2, V4 | `signing_key_version` | Version par organisation et usage, unicité conditionnelle de la clé active |
| V3, V8, V11, V13, V15, V18, V20 | `audit_event` | Journal en ajout seul, ordre et intégrité de la chaîne, contrôle historique de l'acteur à l'écriture |
| V5 à V7 | `password_credential`, `login_failure`, `revoked_access_token`, `totp_factor` | Références de comptes, échéances, compteur TOTP et accès par fonctions selon l'opération |
| V9, V11, V13, V17, V19, V20, V22 | `oauth_interaction`, `oauth_code`, `interaction_budget` | Code unique par interaction, échéances, cascade code/interaction et [contrôle de session par jti](iam-sessions.md) |
| V10, V21 | `dataset`, `dataset_schema`, `dataset_attribute`, `dataset_version` | Clés composites organisation/jeu/schéma, versions historiques en ajout seul, référence de stockage unique par table, métadonnées de marquage compatibles avec Java |
| V12 | `dataset_protection` | Source et version dérivée du même jeu, vérification directe de la relation et de la cohérence du schéma et du nombre de lignes |
| V13 | `iam_ticket` | Tickets associés aux comptes, consommés via les fonctions dédiées |
| V14, V15, V17, V18 | `recipient`, `distribution`, `distribution_recipient`, `distribution_copy` | Historique du destinataire, états contrôlés, copies liées au jeu et au destinataire via des clés composites |
| V16, V18 | `registry_entry`, `registry_signature`, `download_link`, `copy_download` | Registre ordonné par organisation, signature liée à l'entrée, consommation rattachée au lien et à la copie |
| V18, V20 | `rbac_role`, `rbac_permission`, `rbac_role_permission` | Catalogue, associations uniques et audit transactionnel des déclarations et changements |

Les dépôts JDBC de `tupletrace-domain` reçoivent la connexion de l'appelant.
Les filtres organisationnels et paramètres de requête restent dans le SQL.
`tupletrace-security` utilise les fonctions d'identité et OAuth ainsi que
la persistance des facteurs et révocations. Les ressources de `tupletrace-api`
portent le contrôle d'accès et orchestrent connexions, transactions et audit.
Les requêtes examinées utilisent des paramètres JDBC pour les valeurs ou des
assemblages de fragments SQL fixes. Certains droits de lecture de `tt_app`
portent sur des tables entières. L'isolation dépend aussi des filtres de
requête et des contrôles d'autorisation. Cette architecture ne revendique pas
une isolation générale par politiques PostgreSQL RLS.

## Transactions et fichiers

- L'import et la protection préparent le fichier chiffré en dehors de la
  transaction longue. Ils publient les références, les métadonnées et
  l'audit dans une transaction métier. Une issue de commit incertaine impose
  de préserver le fichier jusqu'à réconciliation.
- La validation de distribution enregistre les copies, l'état et le
  registre transactionnellement. Les déclencheurs V14 vérifient les
  relations et transitions. La consommation de lien vérifie l'état et le
  quota sous verrou dans les fonctions V16 et V18. La purge OAuth V11
  verrouille de petits lots avec `SKIP LOCKED`.
- `JtaBusinessTransactions` ferme la connexion avant le commit. Après
  succès, aucun appel supplémentaire au coordinateur n'est requis pour
  restituer le résultat. En cas d'échec, le rollback est tenté pour une
  transaction active ou marquée. Une erreur de statut ou de rollback est
  attachée à l'exception initiale. Ainsi, une issue de commit incertaine reste
  visible des services qui décident de conserver ou de supprimer le fichier.
- Les fonctions à privilèges délégués, leurs `GRANT` et leur
  `search_path` restent inchangés. Le lot ne modifie ni le niveau
  d'isolation global, ni les transitions d'authentification, ni les quotas.

## Index utilisés par les parcours principaux

| Parcours | Index ou clé du schéma |
|---|---|
| Jeux par organisation et dernière version | `dataset_by_organization` et clé unique `(dataset_id, version_no)` |
| Attributs d'un schéma | Clé primaire par jeu, version de schéma et attribut. `dataset_attribute_name` impose l'unicité du nom sans distinction de casse |
| Protections et distributions par jeu | `dataset_protection_by_dataset`, `distribution_by_dataset` |
| Profils et copies par destinataire | `recipient_one_active_profile`, `distribution_copy_by_recipient` |
| Suivi du registre et des usages | Clé primaire du registre par organisation et séquence, `registry_by_distribution`, `copy_download_by_copy`, `copy_download_by_link` |
| Audit paginé et purge | `audit_org_page`, index d'échéance OAuth et des jetons révoqués |

V21 ajoute des contraintes validées et ne crée aucun index. La liste des
copies joint plusieurs états et ordonne les résultats. L'intérêt d'un index
supplémentaire dépend de la répartition des copies et de la sélectivité
du filtre. Mesurer sur des données de test représentatives avec
`EXPLAIN (ANALYZE, BUFFERS)` avant d'élargir les index.

## Préparer la migration V21

V10 accepte une précision ou une échelle isolée pour un attribut non
décimal. PostgreSQL `numeric` accepte également des valeurs spéciales
hors du domaine Java `BigDecimal`. V21 rend ces cas invalides dans
`tt.dataset_attribute`, sans réécrire les lignes. Les contraintes V10
restent en vigueur, notamment les bornes et la paire requise pour DECIMAL.

Exécuter d'abord cette lecture avec le rôle de migration et avec une vue
complète des organisations. Une ligne retournée nécessite une
réconciliation de la source avant la migration.

```sql
SELECT organization_id, dataset_id, schema_version, attribute_id
FROM tt.dataset_attribute
WHERE (data_type <> 'DECIMAL' AND (decimal_precision IS NOT NULL OR decimal_scale IS NOT NULL))
   OR tolerance >= 'Infinity'::numeric
   OR step >= 'Infinity'::numeric;
```

Les attributs sont en ajout seul. La migration valide l'historique sous
verrou `ALTER TABLE`. Prévoir une fenêtre de maintenance et une sauvegarde
cohérente. Si une ligne incompatible existe, PostgreSQL annule la migration
et conserve les lignes. Établir une procédure de réconciliation approuvée
avant de reprendre. Les corrections historiques en place exigent une
décision d'exploitation et ne font pas partie de V21.

## Création, migration et tests

Utiliser le [guide PostgreSQL](../ops/postgres/README.md) pour créer un
volume de test vierge, initialiser les rôles avec `bootstrap.sql` et
configurer `TT_JDBC_URL`, `TT_MIGRATION_PASSWORD` et `TT_APP_PASSWORD`
avec des valeurs d'essai. La suite exige une base `tupletrace_test`
sur PostgreSQL 17, vide avant `PostgresIT`.

```bash
# Base de test vierge et profil d'intégration
sh ./mvnw -B -ntp -Ppostgres-it clean verify

# Base d'essai distincte pour la mise à niveau
sh ./mvnw -B -ntp -pl db -Dflyway.target=20 flyway:migrate
sh ./mvnw -B -ntp -pl db flyway:migrate flyway:validate
```

Sur une installation historique, valider sur un silo la migration depuis
son état réel. Flyway applique uniquement les versions manquantes. Les
fichiers V1 à V20 conservent leurs checksums. Dans
`ci/check-flyway-upgrade.sh`, la CI contrôle les migrations historiques V1 à
V8 entre les deux versions de Flyway, puis applique V9 à V20 sur la base
jetable. Elle y enregistre un attribut historiquement accepté avec une
tolérance infinie et exige le refus de V21 avec le SQLSTATE `23514`.
Elle compare les données et l'historique Flyway avant et après l'échec,
puis vérifie l'absence des deux nouvelles contraintes.

Les tests PostgreSQL couvrent les SQLSTATE de contraintes, le retour au
point de sauvegarde et la relecture via JDBC. Les tests JTA reproduisent
les erreurs du coordinateur avec des doubles de test. Une panne réelle
du gestionnaire WildFly et la reprise des fichiers après panne restent
des scénarios de qualification séparés.
