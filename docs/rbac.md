# Autorisations de TupleTrace

## Décision côté serveur

1. `web.xml` et `AccountAuthentication.validateRequest` protègent les ressources. `AccessTokens.verify` vérifie le PASETO et la [session V22](iam-sessions.md).
2. `AccountDirectory.active` recharge par sujet le compte, son organisation active, le facteur, les rôles et les groupes `perm:` issus de `tt.rbac_permissions`. Aucun cache de permissions entre requêtes. `GET /api/auth/me` est une photographie destinée à l'interface.
3. `scopeAllows` lie méthode, chemin et portée. `AuthorizationService.allows` vérifie aussi la concordance du sujet et de l'organisation, les groupes et la preuve requise. Les EJB appliquent `@RolesAllowed`. Pour les organisations, `OrganizationScopeFilter.decide` traite l'UUID avant de statuer sur la portée.
4. Les transactions métier relisent les droits et la session selon les [frontières de transaction](multi-tenancy.md). La possession d'un UUID, d'un rôle seul ou d'une portée OAuth seule ne suffit pas.

## Matrice des ressources protégées

Préfixe `/api`. Le rôle indiqué est celui activé à l'installation par V18 et V20. Un astérisque impose aussi le rôle statutaire en plus de la permission. Sauf indication contraire, la portée OAuth reprend la permission et l'organisation est celle du compte authentifié. Les rôles sont cumulables sauf ADMINISTRATEUR.

| Méthode et chemin | Permission | Rôle initial | Contrôle complémentaire |
|---|---|---|---|
| GET /datasets et /datasets/{id} | datasets:read | PROPRIETAIRE | Organisation, TOTP |
| POST /datasets | datasets:import | PROPRIETAIRE | Auteur authentifié, TOTP |
| POST /datasets/{id}/protect | datasets:protect | PROPRIETAIRE | Jeu source local, TOTP |
| GET et POST /recipients, GET /recipients/{id}, POST /recipients/{id}/revoke | recipients:manage | GESTIONNAIRE* | Destinataire de la même organisation |
| POST /distributions | distributions:prepare | GESTIONNAIRE* | Version protégée et destinataires locaux |
| GET /distributions et /distributions/{id}, POST /distributions/{id}/cancel | distributions:prepare ou distributions:validate | GESTIONNAIRE* ou PROPRIETAIRE* respectivement | `DistributionAccess` associe chaque portée à son rôle, annulation sous conditions d'état |
| POST /distributions/{id}/validate et /revoke | distributions:validate | PROPRIETAIRE* | TOTP récent, transitions SQL, séparation préparation et validation |
| GET /copies, POST /copies/{id}/links, GET /copies/{id}/download | copies:download | DESTINATAIRE* | Utilisateur destinataire, état, validité, lien et quota au téléchargement |
| POST /investigations/{datasetId} | investigations:run | ENQUETEUR* | Jeu local, nouvelle vérification avant remise du rapport |
| GET /organizations/{organization} | organizations:read | AUDITEUR | TOTP, UUID identique à celui du compte |
| GET /audit | audit:read | AUDITEUR | TOTP, `tt.audit_page`, contrôle de l'organisation et du hachage |
| GET /private | private:read | AUDITEUR | Profil local historique, TOTP |
| POST /iam/admin/{action} | iam:admin | ADMINISTRATEUR* | TOTP de 300 s maximum, cible et rôle vérifiés en SQL |

`SessionResource` réserve GET /auth/me, POST /auth/logout et POST /auth/factor/revoke au compte courant. Portées respectives `profile`, toute portée canonique et `mfa:revoke`, avec prise en charge de la combinaison canonique. Le jeton historique local sans portée ne passe que ces trois routes et GET /private, selon leur méthode. POST /iam/recovery exige `iam:recovery` et une preuve forte renouvelée. Les opérations publiques de connexion, accès par ticket, demande de réinitialisation, OAuth, santé et publication JWKS conservent leurs contrôles propres.

## Administration et révocation

- Utiliser `IamResource.admin` pour `invite`, `grant`, `remove`, `suspend` ou `revoke`. V13 et V18 imposent `tt.iam_admin`. Les attributions déléguées sont limitées à GESTIONNAIRE, DESTINATAIRE et ENQUETEUR. Les actions sur un compte existant excluent l'acteur, les comptes privilégiés et les autres organisations. Cette interface ne peut retirer le dernier administrateur. Les interventions directes de l'opérateur SQL nécessitent un contrôle séparé.
- Pour modifier la politique de plateforme, examiner `tt.rbac_role_permission` sous une identité opérateur habilitée. Dans une transaction, appeler `tt.rbac_set_permission(role_value, permission_value, enable, correlation)` avec un UUID de changement unique. Vérifier le couple, la valeur et, en cas de transition, `RBAC_PERMISSION_GRANTED` ou `RBAC_PERMISSION_REVOKED` dans `tt.audit_event` avant validation. Annuler en cas d'écart. Cette opération affecte **toutes** les organisations. Aucun droit d'administration de politique pour `tt_app`.
- Après validation, contrôler avec un compte de test autorisé puis un compte hors périmètre. Pour rétablir une politique, appliquer l'ancienne valeur avec une nouvelle corrélation. Ne jamais enregistrer de bearer ou de code MFA dans la preuve. Une désactivation de permission laisse la session en place. Pour invalider les sessions du compte, utiliser `revoke`.
- Les permissions et les rôles appartiennent à un catalogue fermé. La modification des associations existantes est dynamique. L'ajout d'une nouvelle capacité nécessite une évolution coordonnée du catalogue, de la portée et du contrôle serveur.
