package tn.supcom.tupletrace.domain.investigation;

import java.util.Objects;
import java.util.UUID;

/**
 * Une copie telle que le registre signé l'a inscrite (entrée COPY_ISSUED de V16) : c'est le registre,
 * et non la table des copies, qui fait foi pour l'attribution.
 *
 * @param sequenceNo       numéro de l'entrée dans la chaîne de l'organisation
 * @param entryHash        SHA-256 de l'entrée, calculé par la base (32 octets)
 * @param contentSha256    SHA-256 de la copie inscrit dans l'entrée (32 octets)
 * @param signature        signature Ed25519 de l'entrée (64 octets), ou {@code null} si absente
 * @param signingKeyId     clé REGISTRY qui a signé, ou {@code null}
 * @param signingKeyAlias  alias PKCS#12 de cette clé, ou {@code null}
 * @param corrected        une entrée CORRECTION vise cette entrée (SR-NRP-04)
 */
public record IssuedCopy(UUID copyId, UUID distributionId, UUID recipientId, UUID recipientUserId, long sequenceNo,
                         byte[] entryHash, byte[] contentSha256, byte[] signature, UUID signingKeyId,
                         String signingKeyAlias, boolean corrected) {
    public IssuedCopy {
        Objects.requireNonNull(copyId, "copie");
        Objects.requireNonNull(distributionId, "distribution");
        Objects.requireNonNull(recipientId, "destinataire");
        Objects.requireNonNull(recipientUserId, "compte destinataire");
        if (sequenceNo < 1 || entryHash == null || entryHash.length != 32
                || contentSha256 == null || contentSha256.length != 32) {
            throw new IllegalArgumentException("entrée du registre invalide");
        }
        entryHash = entryHash.clone();
        contentSha256 = contentSha256.clone();
        signature = signature == null ? null : signature.clone();
    }

    @Override
    public byte[] entryHash() {
        return entryHash.clone();
    }

    @Override
    public byte[] contentSha256() {
        return contentSha256.clone();
    }

    @Override
    public byte[] signature() {
        return signature == null ? null : signature.clone();
    }
}
