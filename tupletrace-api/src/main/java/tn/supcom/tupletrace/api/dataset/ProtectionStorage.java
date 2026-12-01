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
record ProtectionStorage(SegmentedAeadStore store, MarkingKeys marking, SourceOpener sources) {
    /** Ouvre le contenu en clair, authentifié segment par segment, d'une version stockée. */
    @FunctionalInterface
    interface SourceOpener {
        InputStream open(String storageRef, SegmentedAeadStore.ObjectId object, int keyVersion)
                throws IOException, GeneralSecurityException;
    }

    ProtectionStorage {
        Objects.requireNonNull(store, "stockage");
        Objects.requireNonNull(marking, "clés de marquage");
        Objects.requireNonNull(sources, "sources");
    }

    static ProtectionStorage of(SegmentedAeadStore store, MarkingKeys marking) {
        return new ProtectionStorage(store, marking, store::open);
    }
}
