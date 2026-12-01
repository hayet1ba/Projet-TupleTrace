# Journal d’audit du bloc B

## Déploiement et contrat HTTP

Le WAR utilise V11 après V10 datasets. V12 est prévue pour Yosr. Un ExceptionMapper métier peut choisir le statut et les en-têtes ; le filtre commun produit le problème générique et reprend le même UUID dans traceId et X-Correlation-ID. Les fonctions à privilèges élevés appartiennent au migrateur et fixent leur chemin de recherche. Le rôle applicatif est un principal de confiance pour transmettre l’identité serveur. Il ne reçoit aucun SELECT global sur le journal.

Pour Hayet, demander le scope autonome `audit:read`, soumettre le PASETO via Bearer à `GET /api/audit?after=0&limit=50`. L’API exige aussi le rôle courant AUDITEUR et la preuve MFA requise par l’IAM. L’organisation vient de la membership active. La page JSON contient position, occurredAt, event, traceId. Utiliser la dernière position comme curseur. Limite maximale 100. Chaque empreinte de la page est recalculée. Le vérificateur opérateur contrôle les liens globaux. Les positions globales peuvent présenter des écarts. Conserver les réponses hors cache et hors Service Worker.

Les erreurs JAX-RS utilisent application/problem+json avec type, title, status, instance et traceId. Le même UUID figure dans X-Correlation-ID. Le client utilise le statut et préserve le challenge Bearer. Les refus traités par le mécanisme Jakarta Security produisent aussi un problème générique. Les rejets Undertow avant l’application dépendent du conteneur. OAuth conserve ses erreurs protocolaires et ses réponses d’interaction HTML.

## Vocabulaire de distribution (V15)

Après V14, les services peuvent utiliser les événements de distribution de
`AuditTrail.Event`. Pour les nouveaux ajouts, PostgreSQL refuse les types
inconnus des familles `DISTRIBUTION`, `RECIPIENT`, `DOWNLOAD`, `COPY` et
`REGISTRY`, et conserve `DOWNLOAD_SUCCEEDED` et `DOWNLOAD_FAILED`. Les
anciennes lignes ne sont pas réévaluées (`NOT VALID`) ni réécrites. La
contrainte s'applique à chaque nouvel ajout. Les autres familles, les
droits d'accès et le format signé des checkpoints restent inchangés.

## Vérification et checkpoints

AuditChain parcourt un SELECT trié. La représentation de V3 utilise le prédécesseur, deux entiers signés réseau de 64 bits (position et microsecondes depuis 2000-01-01 UTC), les UUID organisation/acteur optionnels, la corrélation obligatoire, la cible optionnelle et le type UTF-8. Un UUID optionnel a un octet de présence suivi des 16 octets si présent. La racine est constituée de 32 octets nuls. Les positions doivent croître strictement.

Exécuter AuditCheckpoint.java avec Java 25, les classes API compilées et pgJDBC dans le classpath. Fournir TT_AUDIT_JDBC_URL, TT_AUDIT_READER_USER et TT_AUDIT_READER_PASSWORD depuis l’environnement opérateur. L’identité SQL dédiée hérite de tt_audit_reader (NOLOGIN). L’ordre des arguments est : UUID permanent du journal, répertoire des clés publiques, kid actif, fichier PKCS#8 DER Ed25519 dédié, dernier reçu externe (genesis seulement au premier démarrage), nouveau chemin d’export exclusif. Le répertoire de confiance contient les anciennes clés publiques X.509 DER sous <kid>.der. Assurer des ACL restrictives sur la clé privée et planifier sa fourniture par Elytron.

Le message signé est constitué de six lignes ASCII terminées par LF : TupleTrace-Audit-v1, UUID canonique du journal, position décimale, SHA-256 hexadécimal minuscule, secondes Unix, kid. Le reçu ajoute une septième ligne contenant la signature standard Base64. Transférer les reçus dans un stockage immuable indépendant et épingler le plus récent. Sérialiser les exécutions de l’opérateur. Une exécution compare le reçu précédent à un instantané PostgreSQL repeatable read et exporte si 100 événements sont apparus ou si une heure est écoulée. La fréquence effective dépend du déclenchement externe. Écarter tout export incomplet. Le nom de clé est versionné à chaque rotation.

La chaîne détecte une altération ou une suppression intermédiaire. Un dernier reçu de confiance détecte une troncature de la partie déjà couverte. Une queue jamais ancrée peut disparaître sans preuve. Une réécriture accompagnée du remplacement des clés ou du reçu de référence échappe à ce modèle. Les UUID restent pseudonymes et nécessitent un contrôle d’accès.

## Limitation et rétention

Le budget PostgreSQL limite à 120 les créations par client et par minute. Les POST d’interaction et d’échange disposent chacun de 600 tentatives globales par minute, débitées avant l’analyse du formulaire dans une transaction indépendante. Les requêtes refusées par le quota reçoivent 429 et Retry-After. Ces budgets collectifs doivent être dimensionnés par mesure de charge ; un client peut subir la contention d’autres utilisateurs. Les compteurs n’emploient aucun en-tête réseau fourni par le navigateur.

Faire appeler périodiquement `SELECT tt.purge_interactions()` par la maintenance dédiée, en transaction courte, au plus 100 interactions par appel. La cascade supprime seulement les codes dépendants. Les preuves de rejeu restent disponibles jusqu’à 24 heures après la plus tardive des échéances (interaction, code, consommation, jeton). La purge saute les lignes verrouillées. Les paramètres de rétention et la cadence d’export doivent être validés en exploitation.

POST /api/datasets exige datasets:import et PROPRIETAIRE. Yosr filtre les ressources par organisation dans le service. GET /api/datasets et GET /api/datasets/{id} restent fermés en attendant sa confirmation de datasets:read.

Un ExceptionMapper métier peut choisir le statut et des en-têtes sûrs. Pour toute réponse Jakarta REST de statut 400 à 599, ProblemResponses remplace le corps du mapper par le document générique, supprime Content-Length et impose no-store et la corrélation serveur. Ne pas transmettre de données sensibles via les en-têtes. Les servlets OAuth restent hors de ce filtre. Les scopes audit:read, datasets:read et datasets:import sont autonomes ; seule la combinaison historique mfa:revoke profile est admise.
