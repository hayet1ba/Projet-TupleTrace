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

## 4. Signatures des membres

En inscrivant nos noms ci-dessous dans le commit de validation, nous signons électroniquement ce document et nous engageons sur l'exactitude des informations fournies.

- **Chaima Ammar** : Engagée / Date : 09-11-2026
- **Hayet Ben Amor** : Engagée / Date : 09-11-2026
- **Yosr Omrane** : Engagée / Date : 09-11-2026

---

**Note :** Ce document sera mis à jour à chaque phase de l'atelier afin de refléter les contributions de l'équipe et les éventuelles utilisations supplémentaires des outils d'intelligence artificielle.
