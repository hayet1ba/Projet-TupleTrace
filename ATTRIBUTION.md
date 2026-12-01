# Fiche d'Attribution, d'Intégrité Académique et d'Usage de l'IA

## 1. Identification de l'Équipe & Rôles

- **Établissement :** École Supérieure des Communications de Tunis (SUP'COM)
- **Année universitaire :** 2026–2027
- **Groupe :** Trinôme 8
- **Nom de l'Application Métier :** TupleTrace

### Membres de l'équipe :

1. **Chaima Ammar**
   - Email : cheima.ammar@supcom.tn
   - Rôle principal : Conception et développement des services Backend

2. **Hayet Ben Amor**
   - Email : hayet.benamor@supcom.tn
   - Rôle principal : Analyse des menaces, sécurité applicative et protection du mécanisme de dissimulation

3. **Yosr Omrane**
   - Email : yosr.omrane@supcom.tn
   - Rôle principal : Conception des interfaces utilisateur et intégration avec le Backend
---

## 2. Déclaration d'Intégrité et d'Anti-Plagiat

Par la présente, nous certifions sur l'honneur que :

- L'architecture, la conception logicielle et l'implémentation métier de l'application TupleTrace sont le fruit de notre propre travail d'équipe.
- Aucun copier-coller de code, de diagrammes ou de documentations provenant d'un autre groupe de l'atelier n'a été effectué.
- Toute source externe (bibliothèques open-source, articles de recherche et documentation technique, notamment WildFly/Jakarta EE) est correctement citée dans la documentation technique.

---

## 3. Déclaration de l'Usage des Intelligences Artificielles (IA)

Conformément aux directives de l'atelier, nous déclarons les utilisations des outils d'intelligence artificielle dans le cadre du développement de TupleTrace.

L'utilisation de l'IA est limitée à l'assistance à la réflexion, à la structuration, à la compréhension des concepts techniques et au débogage. Elle ne remplace pas le travail intellectuel et technique réalisé par les membres de l'équipe.

### 3.1. Tableau de transparence IA

| Composant / Phase | IA utilisée (Nom/Version) | Pourcentage estimé de contenu généré | Rôle précis de l'IA & Prompts clés utilisés |
|---|---|---:|---|
| Phase 1 : Exigences (SRE) | ChatGPT, Claude | 15 % | Aide à l'analyse et à la structuration des exigences fonctionnelles et non fonctionnelles de TupleTrace. |
| Phase 2 : Threat Modelling | ChatGPT, Claude | 20 % | Brainstorming pour identifier les menaces potentielles, analyser les risques de sécurité et proposer des contre-mesures adaptées à l'application. |
| Développement Backend | Codex, sprint 5 | Non mesuré | Contributions IAM et OAuth de Chaima détaillées ci-dessous. |
| Développement Frontend | Non utilisé à ce stade | 0 % | Aucun recours à l'IA pour cette partie à ce stade. |
| Moteur de Dissimulation | Non utilisé à ce stade | 0 % | Aucun recours à l'IA pour cette partie à ce stade. |

### 3.2. Prompt clé utilisé durant la Phase 1

> Aide-nous à analyser les exigences fonctionnelles et non fonctionnelles de l'application TupleTrace, à identifier les principaux risques de sécurité et à proposer une structuration claire de la documentation technique. Explique les recommandations de manière simple et justifie les choix proposés.

---

### 3.3. Sprint 5 — contribution backend de Chaima

Codex a assisté Chaima dans la maintenance pgJDBC (PR #9), la corrélation HTTP (PR #10), la façade d'audit typée et ses essais transactionnels (PR #11 et #12), la qualification Bouncy Castle LTS (PR #13), la maintenance Maven et Flyway (PR #14 et #15), puis les primitives de clients publics, de validation OAuth et de PKCE (PR #16). Ces références identifient les changements intégrés. Elles ne constituent pas à elles seules des preuves d'exécution de chaque test.

Pour les lots 2B à 2D, l'assistance couvre l'isolation Flyway V1–V8, la migration V9, OAuthStore, les transactions JTA, les formulaires serveur, les contrôles CSRF et MFA, la restriction des scopes du PASETO, la révocation après rejeu et les tests PostgreSQL/HTTPS. Les demandes de Chaima portaient notamment sur l'expiration pendant une attente de verrou, le retour du jeton après commit, le maintien de l'IAM et la fermeture du login direct en production.

Le point de contrôle local du lot 2B comptait 211 tests réussis. La première qualification locale du 30 novembre 2026 comptait 222 tests Maven réussis (168 QIM, 33 sécurité et 21 API), sans échec, erreur ni test ignoré. Les quatre tests Python du contrôle du WAR et la vérification du WAR construit ont réussi. Les sept sources du profil postgres-it ont compilé. Les tests JTA simulés vérifient le comportement Java aux erreurs de commit. Les scénarios d'intégration nécessitent la base PostgreSQL dédiée et le déploiement WildFly du job build. La revue humaine porte particulièrement sur les privilèges SQL, les callbacks configurés avec Hayet, les scopes et les preuves de rollback et de rejeu de la CI. Références techniques utilisées : RFC 6749, RFC 7636, RFC 9700, Jakarta Transactions et PostgreSQL 17.

Lors de la revue finale du bloc OAuth 2B–2D, Codex a comparé le patch initial aux 29 fichiers de travail, aligné la validation et la restitution du state sur l’ASCII imprimable de V9, et avancé le traitement CORS avant la lecture du formulaire token. L’émission et la vérification du PASETO pendant l’échange utilisent désormais la connexion transactionnelle de l’appelant. La revue a complété les assertions HTTPS, de rollback, de révocation après rejeu et de privilèges PostgreSQL. Les limites du profil de développement derrière un proxy et les prérequis de rétention sont documentés dans ops/accounts/README.md.

Les 52 tests ciblés ont réussi. La qualification Maven complète du 30 novembre 2026 a ensuite exécuté 224 tests (168 QIM, 35 sécurité, 21 API), avec zéro échec, erreur ou test ignoré. Les sept sources d’intégration du profil postgres-it ont compilé. Les assertions sur les transactions réelles, les privilèges effectifs et le parcours HTTPS dans les deux profils restent à valider sur PostgreSQL et WildFly en CI.

### 3.4. Bloc B — audit et intégrité

Cheima, avec l’assistance de Codex, a préparé les événements IAM/OAuth, les réponses Problem Details, la consultation par organisation, la vérification de chaîne, les checkpoints Ed25519 et les contrôles PostgreSQL de quota et de purge. Le contrat HTTP et le mode opératoire figurent dans ops/audit/README.md.

Qualification locale sur bea9d4d : clean verify a exécuté 227 tests (168 QIM, 35 sécurité, 24 API), sans échec, erreur ou test ignoré. Les sept sources postgres-it et l’outil AuditCheckpoint ont compilé. Les scénarios PostgreSQL/WildFly restent à exécuter après intégration de la migration. V10__datasets.sql est déjà publiée dans main. La coordination de la prochaine version avec Yosr, la garde des clés et la conservation indépendante des reçus nécessitent une validation humaine.

Après synchronisation sur 0ec6c7e, Codex a intégré V11, les scopes datasets et les événements d’import, la fixture PROPRIETAIRE avec TOTP et le contrôle exact du POST /api/datasets. Les GET restent fermés en attente de Yosr. La qualification complète a exécuté 240 tests (12 domaine, 168 QIM, 35 sécurité, 25 API), tous réussis. Les huit sources postgres-it ont compilé ; PostgreSQL et WildFly restent à qualifier en CI.

La vérification après git fetch origin confirme que la PR #18 (881f3da, fusion 0ec6c7e) livre la persistance datasets. Aucun gestionnaire REST datasets ne figure dans origin/main. Les deux lectures proposées restent fermées ; le POST dispose de ses contrôles en prévision du service métier. La qualification répétée sur cette référence a confirmé les 240 tests et la compilation des huit sources postgres-it.

Revue ciblée sur 0ec6c7e : Codex a préparé le parcours HTTPS PROPRIETAIRE avec le scope datasets:import, les refus, le rollback du compteur TOTP en cas d’échec de l’audit et les contrôles d’export, reprise, rotation et troncature des checkpoints. Les fixtures conservent les événements de promotion et l’organisation référencée. Les 14 tests ciblés ont réussi ; les huit sources postgres-it et les deux classes du contrôle opérateur ont compilé. Les scénarios PostgreSQL et WildFly sont à exécuter en CI.

### 3.5 Bloc C

Codex a contribué au cycle de vie IAM, à sa migration V13, à la preuve OAuth distincte pour les codes de secours, aux règles datasets convenues et aux tests. La PR #20 a été intégrée par fast-forward. La qualification locale de cette révision compte 285 tests réussis (12 domaine, 168 QIM, 36 sécurité, 69 API), dont 42 tests ciblés également exécutés séparément. Les huit sources postgres-it ont compilé. Les scénarios SQL et HTTPS restent à exécuter après V12. Le transport IamDelivery n’a été exercé qu’en test isolé. La nomination aux rôles privilégiés reste soumise à un processus séparé.

### 3.6 Blocs D et E autonomes

Codex a contribué au transport IAM configurable, au provisionnement local, au
démarrage VS Code, aux sondes TLS, à la maintenance OAuth et des checkpoints,
aux scripts de sauvegarde et de restauration, et au diagnostic WildFly de CI.
Les guides décrivent les contrats navigateur et métier, les accès opérateur et
les étapes de qualification qui restent propres à chaque environnement.

La qualification sur PostgreSQL 17.12 dédié a exécuté 329 tests Maven (289
unitaires et d’architecture, 40 d’intégration), sans échec ni test ignoré.
Flyway a appliqué et validé V1 à V13 sur la base jetable. Six tests Python des
outils d’exploitation et quatre tests du vérificateur WAR ont également réussi.
Les utilitaires Java d’opérateur ont compilé. Un laboratoire WildFly 42 a
validé les négociations TLS 1.2 et 1.3 avec validation du certificat et du nom,
la connexion du pool JTA, OAuthHttpsChecks et le rechargement du serveur.
La restauration sur un second cluster a retrouvé l’historique Flyway et la
ligne synthétique. La purge a été exercée sur un lot vide. La base de
développement est restée à V11. SMTP, la programmation des tâches et le
basculement des secrets applicatifs vers Elytron restent à qualifier.

#### Revue corrective D+E

Codex a resserré la liste d'environnement WildFly et les gardes de cible,
ajouté le reçu de sauvegarde et mutualisé la validation SMTP. Les tests
couvrent la boîte locale, les refus de configuration, le reçu de migration
et les publications concurrentes. Le diagnostic CI est tenté avant l'arrêt
en cas d'échec. Les définitions de tâches restent désactivées.

La qualification PostgreSQL 17.12 sur la base 2386eee compte 333 tests
Maven réussis, dont 40 d'intégration. Les 8 tests IAM ciblés, les 16 gardes
PowerShell, les 10 tests SRE Python et les 4 tests du contrôle WAR ont réussi.
Le laboratoire a purgé 101 interactions synthétiques par lots 100 puis 1
en conservant un code consommé et une interaction récente. Il a publié
deux reçus Ed25519 et refusé un reçu altéré. L'archive synthétique entière
a été décodée et sa copie tronquée refusée. WildFly isolé a validé les alias
Credential Store du DataSource, du magasin TLS et du gestionnaire de clés,
le pool JDBC et TLS 1.2/1.3 après rechargement. Aucun serveur permanent, SMTP
réel, support d'ancrage externe ou sauvegarde EFS réelle n'a été qualifié.
Le SCA hors ligne a été bloqué par un plugin absent. CodeQL reste à exécuter.

#### Clôture collaborative D+E

Sur 4b2bde5, Codex a ajusté le précontrôle CORS aux méthodes des routes
datasets et IAM déjà publiées. Les origines restent dérivées des callbacks
OAuth HTTPS enregistrés. Le lanceur et son coffre DPAPI acceptent le mot de
passe de marking.p12 sans transmettre les identifiants opérateur. Les
contrats restant à coordonner sont dans docs/INTEGRATION-DE-CHAIMA.md.

La qualification Maven intégrée compte 377 tests réussis, dont 48
d'intégration sur PostgreSQL jetable, sans échec ni test ignoré. Les
14 tests Python et 17 gardes PowerShell ont réussi et le WAR a été contrôlé.
Sur le lockfile officiel, npm ci et les 65 tests React ont réussi. La
génération du service worker a été bloquée par Windows Application Control
sur le binaire natif de Rollup. Aucun parcours réel dans le navigateur ni
déploiement collaboratif n'est présenté comme qualifié.

### Autorisations OAuth de distribution

Codex a assisté Chaima dans la traduction de la matrice confirmée par Yosr en contrôles OAuth, RBAC et CORS, dans la migration V17 limitée au catalogue et dans les tests PostgreSQL et HTTPS. L'équipe devra préciser le verbe et le chemin de l'annulation ainsi que les mutations individuelles de destinataires avant leur ouverture.

La qualification a couvert 394 tests Maven distincts, dont 60 tests PostgreSQL. La première exécution complète a révélé une fixture IAM sensible au temps de calcul Argon2id. Après stabilisation de la fixture, la reprise ciblée a réussi, ainsi que le test des alias de chemin. Flyway a validé V1–V17 sur une base neuve et la reprise V16 vers V17 avec historique et données témoins conservés. OAuthHttpsChecks a réussi sous WildFly 42. La vérification des logs du banc a confirmé l'absence du jeton de téléchargement synthétique. Les tests HTTPS vérifient la frontière d'autorisation; ils ne prétendent pas exercer des services de distribution encore absents.

## 4. Signatures des membres

En inscrivant nos noms ci-dessous dans le commit de validation, nous signons électroniquement ce document et nous engageons sur l'exactitude des informations fournies.

- **Chaima Ammar** : Engagée / Date : 09-11-2026
- **Hayet Ben Amor** : Engagée / Date : 09-11-2026
- **Yosr Omrane** : Engagée / Date : 09-11-2026

---

**Note :** Ce document sera mis à jour à chaque phase de l'atelier afin de refléter les contributions de l'équipe et les éventuelles utilisations supplémentaires des outils d'intelligence artificielle.
### Qualification cibl?e du bloc C ? 1 d?cembre 2026

Codex a compl?t? les sc?narios d'int?gration PostgreSQL de reset atomique et concurrent, de rollback de reset et de renouvellement MFA, de consommation concurrente des codes et de permissions V13/cha?ne des nouveaux ?v?nements DATASET_*. La revue a confirm? qu'une interaction OAuth authentifi?e avant r?vocation pouvait encore cr?er un code inutilisable; V13 remplace oauth_issue afin de refuser l'?mission et ajoute le contr?le de r?gression. OAuthHttpsChecks pr?pare le parcours de renouvellement par TOTP, la connexion limit?e avec code de secours, sa consommation unique, le refus du scope iam:recovery et les autorisations datasets par scope, m?thode, chemin et r?le. Les ressources GET/protect absentes ne sont pas simul?es comme des succ?s.

mvnw clean verify a ex?cut? 285 tests : 12 domaine, 168 QIM, 36 s?curit? et 69 API; aucun ?chec, erreur ou test ignor?. Apr?s la derni?re correction de journalisation, mvnw -pl tupletrace-api -am test a de nouveau ex?cut? ces 285 tests avec succ?s. Le profil postgres-it a compil? ses huit sources apr?s la qualification compl?te. Aucun test PostgreSQL ou HTTPS WildFly n'a ?t? ex?cut?. Apr?s git fetch, V12 reste absente de origin/main et de toutes les r?f?rences distantes observ?es; V13 n'a donc pas ?t? appliqu?e ni qualifi?e sur PostgreSQL. Le test de capacit? r?elle du pool @Asynchronous reste ?galement ? ex?cuter sous WildFly. Le transport IamDelivery de production n'existe pas dans ce d?p?t. Les limitations et le traitement provisoire d'un facteur perdu sont consign?s dans ops/accounts/README.md.
