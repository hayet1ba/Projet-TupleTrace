# Texte à intégrer dans ATTRIBUTION.md (partie de Hayet)

`ATTRIBUTION.md` est signé par toute l'équipe : ne l'éditer qu'après accord de Chaima et Yosr, et sans toucher aux autres sections.
**Important** : la ligne actuelle « Développement Frontend : Non utilisé à ce stade, 0 % » devient inexacte. À corriger avant de rendre le dossier.

## 1. Remplacer la ligne « Développement Frontend » du tableau 3.1

| Composant / Phase | IA utilisée (Nom/Version) | Pourcentage estimé de contenu généré | Rôle précis de l'IA & Prompts clés utilisés |
|---|---|---:|---|
| Développement Frontend, intégration et déploiement | Claude (Anthropic), Claude Sonnet 5.5 | Non mesuré | Assistance à Hayet pour le client OAuth PKCE, la gestion des erreurs RFC 9457, la PWA, la configuration WildFly/Undertow et les scripts de déploiement, détaillée en 3.4. |

Si l'équipe préfère un pourcentage, l'estimer honnêtement à partir des fichiers listés en 3.4 plutôt que d'inscrire 0 %.

## 2. Ajouter une section 3.4 après la 3.3

### 3.4. Sprint 5 — contribution frontend et déploiement de Hayet

Claude (Anthropic, Sonnet 5.5) a assisté Hayet pour :
- le client OAuth Authorization Code avec PKCE côté React (`frontend/src/auth/pkce.ts`, `pages/AuthCallback.tsx`, migration de `AuthContext.tsx`, `Login.tsx` et `StepUpForm.tsx`) et ses tests ;
- la lecture des réponses `application/problem+json` et des messages d'erreur (`frontend/src/api/client.ts`) ;
- la finalisation de la PWA (icônes, manifest) et le script de contrôle du build `frontend/scripts/check-pwa.mjs` ;
- le profilage du CSV et la construction de la configuration d'import (`frontend/src/lib/csv.ts`, `frontend/src/lib/importConfig.ts`) ;
- les fichiers de variables `ops/wildfly/dev.properties` et `prod.properties`, les en-têtes de sécurité et la limite de taille (`frontend-security-headers.cli`, `http-limits.cli`), les scripts PowerShell de configuration et de déploiement (`ops/scripts/`) et la documentation (`docs/DEV-HTTPS.md`, `ops/wildfly/README.md`, `docs/WILDFLY-MISES-A-JOUR.md`, `docs/CHECKLIST-DURCISSEMENT.md`).

Vérification : Hayet a exécuté chez elle la vérification de types, les 63 tests unitaires et le build de production avec le contrôle `check:pwa`, tous réussis. Le parcours complet React → OAuth → API, le déploiement sous WildFly et les scripts PowerShell n'ont pas encore été qualifiés au moment de cette rédaction.
[À compléter par Hayet : ce qu'elle a relu, modifié ou refusé dans les propositions de l'IA.]

### Ressources du cours réutilisées sans modification

Les scripts WildFly fournis par l'encadrant, `default-host.cli`, `add-host.cli` et `add-api.cli`, sont copiés tels quels dans `ops/wildfly/course/`. Nos adaptations sont des fichiers séparés : valeurs dans `ops/wildfly/dev.properties` et `prod.properties`, en-têtes de sécurité dans `ops/wildfly/frontend-security-headers.cli`, limites HTTP dans `ops/wildfly/http-limits.cli`, enchaînement dans `ops/scripts/wildfly.ps1`. `add-host.cli` n'est pas utilisé : l'hôte par défaut (`default-host.cli`) sert déjà la PWA.

### Sources externes citées (section 2, point 3)

- RFC 7636 (PKCE) et RFC 9457 (Problem Details for HTTP APIs).
- Documentation WildFly 42 (Undertow, Elytron) et documentation Prospero : https://docs.wildfly.org/prospero/
- mkcert (FiloSottile) pour les certificats de développement.
