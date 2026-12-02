package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.AuditTrail.Event;
import tn.supcom.tupletrace.api.dataset.BusinessTransactions;
import tn.supcom.tupletrace.api.distribution.DistributionException.Reason;
import tn.supcom.tupletrace.domain.distribution.NewDownloadLink;
import tn.supcom.tupletrace.domain.distribution.RecipientCopy;
import tn.supcom.tupletrace.domain.distribution.StoredCopy;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.DigestInputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Copies du destinataire (BF-FP-04) : liste, liens de téléchargement et téléchargement.
 *
 * <h2>Téléchargement, dans cet ordre</h2>
 * <ol>
 *   <li>En-tête {@code X-Download-Token} absent ou mal formé, identifiant invalide : refus.</li>
 *   <li>Lecture : la copie servable du compte et un lien non expiré portant ce jeton. Sinon : refus.
 *       Ce pré-contrôle évite de déchiffrer pour un jeton faux ; il ne consomme rien.</li>
 *   <li>Contrôle d'intégrité <b>avant toute consommation</b> : le fichier est déchiffré une première
 *       fois (AES-GCM authentifie chaque segment) et le SHA-256 du clair doit être égal à
 *       {@code content_sha256} (SR-INT-04). Sinon : 503, rien n'est consommé ni envoyé, et le refus est
 *       audité ({@code COPY_DOWNLOAD_REFUSED}, cible la copie) dans sa propre transaction.</li>
 *   <li>Une transaction : {@code tt.consume_download} (qui décide sous verrou : quota compté, usages du
 *       lien, état, compte) puis l'audit {@code COPY_DOWNLOADED}. {@code NULL} : refus.</li>
 *   <li>Après la validation de cette transaction seulement, le flux est envoyé (seconde lecture
 *       authentifiée, hachée à nouveau).</li>
 * </ol>
 * Tout refus répond 404, sans motif, et écrit {@code COPY_DOWNLOAD_REFUSED} dans sa propre transaction ;
 * la cible est la copie seulement si elle appartient à l'organisation de l'appelant.
 */
final class CopyService {
    private static final System.Logger LOG = System.getLogger(CopyService.class.getName());

    /** Lien créé : le jeton n'est rendu qu'ici, une seule fois. */
    record CreatedLink(UUID id, String token, int maxUses, Instant expiresAt) {
        @Override
        public String toString() {
            return "CreatedLink[id=" + id + ", maxUses=" + maxUses + ", expiresAt=" + expiresAt + "]";
        }
    }

    /** Envoi d'une copie dont le téléchargement est déjà validé en base. */
    @FunctionalInterface
    interface Delivery {
        void writeTo(OutputStream out) throws IOException;
    }

    private final CopyStore store;
    private final Supplier<CopyContents> contents;

    CopyService(CopyStore store, Supplier<CopyContents> contents) {
        this.store = Objects.requireNonNull(store);
        this.contents = Objects.requireNonNull(contents);
    }

    static CopyService create(Supplier<CopyContents> contents) {
        return new CopyService(CopyStore.jdbc(), contents);
    }

    List<RecipientCopy> list(BusinessTransactions transactions, AccessTokens.Identity who) {
        return Operations.run(transactions, "liste des copies",
                db -> store.copies(db, who.organization(), who.subject()));
    }

    CreatedLink createLink(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation, UUID copyId,
                           String contentType, InputStream body) {
        var request = DistributionRequests.LinkRequest.read(contentType, body);
        return Operations.run(transactions, "création d'un lien", db -> {
            var copy = store.copy(db, who.organization(), who.subject(), copyId)
                    .orElseThrow(() -> new DistributionException(Reason.NOT_FOUND, "copie introuvable"));
            var token = DownloadTokens.issue();
            var link = new NewDownloadLink(UUID.randomUUID(), who.organization(), copy.distributionId(), copy.id(),
                    who.subject(), token.sha256(), request.maxUses(), request.ttlMinutes());
            Instant expiresAt;
            try {
                expiresAt = store.insertLink(db, link);
            } catch (SQLException refused) {
                throw linkRefusal(refused);
            }
            store.audit(db, who, Event.DOWNLOAD_LINK_CREATED, copy.id(), correlation);
            return new CreatedLink(link.id(), token.text(), link.maxUses(), expiresAt);
        });
    }

    /** 23514 : état, profil ou quota réservé ; 42501 et 23503 : pas sa copie (même réponse qu'une copie inconnue). */
    private static DistributionException linkRefusal(SQLException refused) throws SQLException {
        return switch (String.valueOf(refused.getSQLState())) {
            case "23514" -> new DistributionException(Reason.CONFLICT, "lien refusé par la base (SQLSTATE 23514)");
            case "42501", "23503" -> new DistributionException(Reason.NOT_FOUND,
                    "lien refusé par la base (SQLSTATE " + refused.getSQLState() + ")");
            default -> throw refused;
        };
    }

    /**
     * Valide le téléchargement en base, puis rend l'envoi à effectuer. L'appelant n'écrit la réponse
     * qu'après le retour de cette méthode, donc après la validation de la transaction.
     */
    Delivery download(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                      Optional<UUID> copyId, String tokenHeader) {
        var tokenHash = DownloadTokens.hashOf(tokenHeader);
        if (copyId.isEmpty() || tokenHash.isEmpty()) {
            throw refuse(transactions, who, correlation, copyId.orElse(null), "jeton ou identifiant mal formé");
        }
        UUID copyIdentifier = copyId.get();
        byte[] hash = tokenHash.get();

        StoredCopy copy = Operations.run(transactions, "lecture de la copie", db -> {
            var found = store.copy(db, who.organization(), who.subject(), copyIdentifier);
            return found.isPresent() && store.linkLooksUsable(db, who.organization(), copyIdentifier, hash)
                    ? found.get() : null;
        });
        if (copy == null) {
            throw refuse(transactions, who, correlation, copyIdentifier, "copie ou lien introuvable");
        }

        var source = contents.get();
        try {
            verify(source, copy);
        } catch (DistributionException altered) {
            // Copie illisible ou altérée : 503, rien n'est consommé, et le refus est audité à part.
            auditRefusal(transactions, who, correlation, copyIdentifier);
            throw altered;
        }

        boolean consumed = Operations.run(transactions, "téléchargement", db -> {
            if (store.consume(db, who.organization(), who.subject(), copyIdentifier, hash, correlation).isEmpty()) {
                return false;
            }
            store.audit(db, who, Event.COPY_DOWNLOADED, copyIdentifier, correlation);
            return true;
        });
        if (!consumed) {
            throw refuse(transactions, who, correlation, copyIdentifier, "téléchargement refusé par la base");
        }
        return out -> send(source, copy, out, correlation);
    }

    private DistributionException refuse(BusinessTransactions transactions, AccessTokens.Identity who,
                                         UUID correlation, UUID copyId, String detail) {
        auditRefusal(transactions, who, correlation, copyId);
        return new DistributionException(Reason.NOT_FOUND, detail);
    }

    /** COPY_DOWNLOAD_REFUSED dans sa propre transaction ; cible = la copie si elle est de l'organisation. */
    private void auditRefusal(BusinessTransactions transactions, AccessTokens.Identity who, UUID correlation,
                              UUID copyId) {
        Operations.run(transactions, "audit d'un refus de téléchargement", db -> {
            UUID target = copyId != null && store.exists(db, who.organization(), copyId) ? copyId : null;
            store.audit(db, who, Event.COPY_DOWNLOAD_REFUSED, target, correlation);
            return null;
        });
    }

    /** Première lecture complète : contenu authentifié et SHA-256 égal à celui de la base. */
    private static void verify(CopyContents source, StoredCopy copy) {
        try (var in = new DigestInputStream(source.open(copy), sha256())) {
            in.transferTo(OutputStream.nullOutputStream());
            if (!MessageDigest.isEqual(in.getMessageDigest().digest(), copy.contentSha256())) {
                throw integrity(copy, null);
            }
        } catch (IOException | GeneralSecurityException | RuntimeException unreadable) {
            if (unreadable instanceof DistributionException refused) {
                throw refused;
            }
            throw integrity(copy, unreadable);
        }
    }

    private static DistributionException integrity(StoredCopy copy, Exception cause) {
        LOG.log(System.Logger.Level.ERROR, "Copie {0} illisible ou altérée : téléchargement suspendu", copy.id());
        return new DistributionException(Reason.UNAVAILABLE, "contenu de copie illisible ou altéré", cause);
    }

    /** Seconde lecture, après validation : authentifiée segment par segment et hachée à nouveau. */
    private static void send(CopyContents source, StoredCopy copy, OutputStream out, UUID correlation)
            throws IOException {
        try (var in = new DigestInputStream(source.open(copy), sha256())) {
            in.transferTo(out);
            if (!MessageDigest.isEqual(in.getMessageDigest().digest(), copy.contentSha256())) {
                throw new IOException("contenu modifié pendant l'envoi");
            }
            out.flush();
        } catch (GeneralSecurityException | IOException failure) {
            LOG.log(System.Logger.Level.ERROR, "Envoi de la copie {0} interrompu (correlation {1})", copy.id(), correlation);
            throw failure instanceof IOException io ? io : new IOException("copie illisible", failure);
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 indisponible", unavailable);
        }
    }
}
