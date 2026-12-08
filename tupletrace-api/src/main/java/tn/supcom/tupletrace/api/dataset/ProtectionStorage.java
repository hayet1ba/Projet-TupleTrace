package tn.supcom.tupletrace.api.dataset;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.util.Objects;

/**
 * Stockage et clés nécessaires au marquage, construits seulement à la première protection (voir
 * {@link DatasetImportConfiguration#protectionStorage()}).
 *
 * @param store   fichiers .ttseg chiffrés (lecture de la source, écriture de la copie protégée)
 * @param marking clés de marquage (marking.p12)
 * @param sources ouverture de la source déchiffrée ; remplaçable dans les tests (source modifiée
 *                entre les deux passes du moteur)
 */
record ProtectionStorage(SegmentedAeadStore store, MarkingKeys marking, SourceOpener sources, SealKeys seals) {
    /** Ouvre le contenu en clair, authentifié segment par segment, d'une version stockée. */
    @FunctionalInterface
    interface SourceOpener {
        InputStream open(String storageRef, SegmentedAeadStore.ObjectId object, int keyVersion)
                throws IOException, GeneralSecurityException;
    }

    /**
     * Ouvre la paire Ed25519 d'une clé SEAL ({@code TT_KEY_DIR/<store_alias>.p12}). Appelé seulement si
     * l'organisation a une clé SEAL active : une installation sans sceau n'a besoin d'aucune variable de plus.
     */
    @FunctionalInterface
    interface SealKeys {
        Ed25519Keys.Pair open(String storeAlias) throws IOException, GeneralSecurityException;
    }

    /** Aucune clé SEAL configurée : une organisation qui en déclare une obtient 503 (échec fermé). */
    static final SealKeys NO_SEAL_KEYS = alias -> {
        throw new GeneralSecurityException("aucun magasin de clés SEAL configuré");
    };

    ProtectionStorage {
        Objects.requireNonNull(store, "stockage");
        Objects.requireNonNull(marking, "clés de marquage");
        Objects.requireNonNull(sources, "sources");
        Objects.requireNonNull(seals, "clés SEAL");
    }

    ProtectionStorage(SegmentedAeadStore store, MarkingKeys marking, SourceOpener sources) {
        this(store, marking, sources, NO_SEAL_KEYS);
    }

    static ProtectionStorage of(SegmentedAeadStore store, MarkingKeys marking) {
        return new ProtectionStorage(store, marking, store::open);
    }

    static ProtectionStorage of(SegmentedAeadStore store, MarkingKeys marking, SealKeys seals) {
        return new ProtectionStorage(store, marking, store::open, seals);
    }
}
