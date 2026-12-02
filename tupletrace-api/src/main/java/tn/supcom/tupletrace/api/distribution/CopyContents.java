package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.domain.distribution.StoredCopy;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.util.Objects;

/**
 * Contenu en clair d'une copie, déchiffré en flux. Une copie est un fichier {@code .ttseg} lié à
 * {@code ObjectId(organisation, jeu, id_copie)} : la génération des copies (lot 3b-2) doit les chiffrer
 * avec cette même identité. Seul {@code tt.distribution_copy.storage_ref} est lu : jamais le fichier
 * d'une version du jeu, donc jamais l'original.
 */
@FunctionalInterface
interface CopyContents {
    InputStream open(StoredCopy copy) throws IOException, GeneralSecurityException;

    static CopyContents of(SegmentedAeadStore store) {
        Objects.requireNonNull(store, "stockage");
        return copy -> {
            if (copy.formatVersion() != SegmentedAeadStore.FORMAT_VERSION) {
                throw new GeneralSecurityException("format de copie inconnu");
            }
            return store.open(copy.storageRef(),
                    new SegmentedAeadStore.ObjectId(copy.organizationId(), copy.datasetId(), copy.id()),
                    copy.keyVersion());
        };
    }
}
