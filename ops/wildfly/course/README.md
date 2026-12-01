# Scripts WildFly fournis par l'encadrant (NON MODIFIÉS)

`default-host.cli`, `add-host.cli` et `add-api.cli` sont copiés tels quels depuis le cours. Ne pas les éditer ici :
nos adaptations vivent dans `ops/wildfly/*.properties` (valeurs), `ops/wildfly/frontend-security-headers.cli` (en-têtes ajoutés)
et `ops/scripts/` (enchaînement). À citer dans `ATTRIBUTION.md` comme ressource du cours réutilisée sans modification.

Variables attendues (passées avec `jboss-cli --properties=<fichier>`) :

| Script | Variables |
|---|---|
| `default-host.cli` | `default.path`, `default.aliases`, `default.domains` |
| `add-host.cli` | `host.key`, `host.path`, `host.aliases`, `host.domains` |
| `add-api.cli` | `api.name`, `api.version`, `api.aliases`, `api.context`, `api.domains` |

`add-host.cli` et `add-api.cli` référencent les filtres créés par `default-host.cli` (`hsts-header`, `http-to-https`, `Access-Control-*`) :
`default-host.cli` doit donc passer en premier, une seule fois (il n'est pas idempotent et se termine par `reload`).
