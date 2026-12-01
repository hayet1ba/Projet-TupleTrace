# Automatiser les mises à jour de WildFly (étude)

Amélioration appréciée par l'encadrant. WildFly 42.0.0.Final est sorti le 22 octobre 2026. L'outil officiel pour installer, mettre à jour et revenir en arrière
est **Prospero** (https://docs.wildfly.org/prospero/), fondé sur Galleon et les « channels » WildFly. Les commandes ci-dessous viennent de sa documentation ;
elles n'ont **pas été exécutées** sur notre installation.

## 1. Prérequis important

Prospero ne met à jour qu'un serveur qui porte ses métadonnées (`.installation/` et `.galleon/`), générées à l'installation par Prospero. Un WildFly décompressé
depuis le zip de téléchargement n'en a pas. Deux options :
1. Réinstaller WildFly avec Prospero (recommandé pour la production) :
   `prospero install --dir wildfly-42 --profile wildfly --manifest <manifest.yaml>`
2. Abonner un serveur existant : `prospero update subscribe --dir <JBOSS_HOME> --product=wildfly --version=<version exacte>`.
   La documentation ne précise pas si cela couvre pleinement un serveur issu du zip : à tester sur une copie avant tout usage.

## 2. Procédure de mise à jour avec arrêt minimal

```text
prospero update list    --dir <JBOSS_HOME>                                        # voir les mises à jour disponibles (serveur peut tourner)
prospero update prepare --dir <JBOSS_HOME> --candidate-dir <candidat> --yes       # prépare un serveur candidat (serveur peut tourner)
# arrêter WildFly
prospero update apply   --dir <JBOSS_HOME> --candidate-dir <candidat>             # applique (serveur arrêté)
# redémarrer WildFly
```
Un candidat n'est valable que pour le serveur dont il est issu et tant que celui-ci n'a pas été mis à jour entre-temps.
`prospero update perform` fait tout en une étape, serveur arrêté.

## 3. Retour arrière

```text
prospero history --dir <JBOSS_HOME>                                  # liste les états précédents avec leur identifiant
prospero revert perform --dir <JBOSS_HOME> --revision <identifiant>  # serveur arrêté
```
Le retour arrière réutilise les dépôts enregistrés pour l'état visé ; `--repositories` permet d'en indiquer un autre s'ils ne sont plus disponibles.

## 4. Intégration à notre projet

`ops/scripts/wildfly-update.ps1` enveloppe ces commandes (actions Check, Prepare, Apply, History, Revert) avec trois garde-fous :
- refuse d'appliquer ou de revenir en arrière si WildFly écoute encore sur le port d'administration 9990 ;
- sauvegarde `standalone\configuration` et `standalone\deployments` dans `%USERPROFILE%\.tupletrace\wildfly-backups\<date>` avant toute modification ;
- n'écrit aucun secret.

Chaîne recommandée après une mise à jour : redémarrer WildFly, `wildfly.ps1 -Action Status`, puis `ops/scripts/check-hardening.ps1` (TLS 1.3, en-têtes, CORS, journaux),
puis un parcours de connexion React → OAuth → API. En cas d'échec : `revert perform`, puis redémarrer.

## 5. Limites et points à décider avec l'équipe

- Mises à jour de sécurité uniquement, ou aussi de version mineure ? Un manifeste de channel à version fixe donne le contrôle ; un channel ouvert (`resolve-if-no-stream: latest`) prend le plus récent.
- Planification (tâche Windows planifiée) : déconseillée tant que les contrôles post-mise-à-jour ne sont pas automatisés et que le serveur de production n'a pas de fenêtre de maintenance définie.
- En CI, tester la mise à jour sur une copie du serveur, jamais directement en production.
- La mise à jour de Prospero lui-même (`update perform --self`) est une opération distincte, non couverte ici.
- Tests unitaires du script : aucun ; il doit être essayé sur un WildFly jetable.
