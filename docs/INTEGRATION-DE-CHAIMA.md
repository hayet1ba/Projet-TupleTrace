# Clôture IAM, sécurité et SRE

Le patch part de main à 4b2bde5, qui contient les PR 23 et 24. Il reprend les
blocs D+E qualifiés et ajoute les ajustements de compatibilité du périmètre
IAM et SRE. Les migrations, le frontend et les services métier restent
sous leurs contrats existants.

## Contrats à reprendre avec l'équipe

- Hayet conserve le callback exact /auth/callback. Le registre serveur
  TT_OAUTH_CALLBACKS doit lister l'URI HTTPS complète de chaque déploiement.
  Les réponses CORS pour les appels Bearer viennent de l'application et
  autorisent seulement les origines correspondant à ces URI. Ne pas cumuler
  les filtres Undertow génériques du cours avec cette politique d'API.
  Pour les journaux d'accès de l'API, n'inclure ni la chaîne de requête ni
  Authorization ni cookies. Le nom et la cible du WAR, les virtual hosts
  et le raccordement des scripts de déploiement restent à convenir.
- React sait naviguer vers /login et /auth/callback. Le parcours actuel
  ouvre une session avec profile. Les opérations datasets exigent des
  jetons avec datasets:read, datasets:import ou datasets:protect. Convenir
  de l'acquisition ciblée de ces scopes avec Hayet, en conservant la
  vérification de rôle et la session profile. Aucun élargissement serveur
  des scopes ni retrait du login historique n'est inclus. Les écrans
  /iam/activate et /iam/reset restent à intégrer avec Hayet.
- Yosr conserve la lecture autorisée à 200, la protection et l'isolation
  organisationnelle. Le lanceur charge TT_MARKING_KEYSTORE_PASSWORD depuis
  son coffre DPAPI pour TT_KEY_DIR/marking.p12. Conserver les alias de
  marquage et de chiffrement encore référencés. La limite applicative
  multipart est 52 510 720 octets. La limite de transport proposée à
  55 050 240 octets laisse la place à l'enveloppe. La qualification du
  navigateur au proxy sur un import limite reste conjointe.
- Le certificat de développement doit être approuvé localement. Le profil de
  production utilise un certificat public et TLS 1.3 pour le transfert
  de données. Le laboratoire D+E a déjà vérifié TLS 1.2 et 1.3 sur son
  contexte de développement. La topologie finale n'est pas activée ici.
- SMTP réel, ancrage externe et activation des tâches ne sont pas qualifiés.
  Le job CodeQL est à exécuter en CI. Le cache local ne contient pas
  Dependency-Check ni ses données de vulnérabilités.

## Commandes proposées pour la PR

Dans une PowerShell autorisée, après revue du patch et validation de la
publication, exécuter les commandes suivantes. Le worktree de la PR est
distinct de la copie locale qui contient le travail sur cheima.

```powershell
$repo = 'C:\Users\chaim\Desktop\Projet-TupleTrace'
$patch = 'C:\Users\chaim\Desktop\bloc-de-final.patch'
$worktree = 'C:\TupleTrace-local\cheima-de-pr'
git -C $repo fetch origin
git -C $repo worktree add -b feat/cheima-de-final $worktree origin/main
git -C $worktree apply --check --index $patch
git -C $worktree apply --index $patch
git -C $worktree diff --cached --check
git -C $worktree diff --cached --stat
git -C $worktree commit -m "Finaliser la contribution IAM et SRE des blocs D et E"
git -C $worktree push -u origin feat/cheima-de-final
Push-Location $worktree
try {
    gh pr create --base main --head feat/cheima-de-final --title "Finaliser IAM et SRE des blocs D et E" --fill
} finally { Pop-Location }
```

Exécuter chaque étape uniquement après réussite de la précédente. Si
origin/main a avancé après 4b2bde5, refaire le contrôle d'application et
qualifier les changements concernés avant de committer.
