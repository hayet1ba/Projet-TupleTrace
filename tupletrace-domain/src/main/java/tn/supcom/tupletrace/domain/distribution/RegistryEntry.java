package tn.supcom.tupletrace.domain.distribution;

import java.util.Objects;
import java.util.UUID;

/**
 * Entrée du registre qui vient d'être chaînée (V16) : ce qu'il faut pour la signer.
 *
 * @param entryHash SHA-256 du contenu de l'entrée, calculé par la base (32 octets)
 */
public record RegistryEntry(UUID organizationId, long sequenceNo, byte[] entryHash) {
    public RegistryEntry {
        Objects.requireNonNull(organizationId, "organisation");
        if (sequenceNo < 1 || entryHash == null || entryHash.length != 32) {
            throw new IllegalArgumentException("entrée du registre invalide");
        }
        entryHash = entryHash.clone();
    }

    @Override
    public byte[] entryHash() {
        return entryHash.clone();
    }
}
