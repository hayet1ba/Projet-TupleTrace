package tn.supcom.tupletrace.domain.dataset;

import java.util.Objects;
import java.util.UUID;

/**
 * Données nécessaires pour enregistrer une version de contenu.
 *
 * @param storageId     nom du fichier chiffré (storageId + ".ttseg") : jamais un chemin
 * @param contentSha256 empreinte du contenu canonique en clair
 * @param keyVersion    version de la clé de stockage qui a chiffré le fichier
 * @param formatVersion version du format de fichier chiffré
 */
public record NewDatasetVersion(UUID id, UUID organizationId, UUID datasetId, int versionNo, int schemaVersion,
                                VersionKind kind, UUID parentVersionId, long rowCount, Sha256Digest contentSha256,
                                UUID storageId, int keyVersion, int formatVersion, UUID createdBy) {
    public static final long MAX_ROWS = 1_000_000L;

    public NewDatasetVersion {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(kind, "nature");
        Objects.requireNonNull(contentSha256, "empreinte");
        Objects.requireNonNull(storageId, "fichier");
        Objects.requireNonNull(createdBy, "auteur");
        if (versionNo < 1 || schemaVersion < 1 || keyVersion < 1 || formatVersion < 1 || formatVersion > Short.MAX_VALUE) {
            throw new IllegalArgumentException("numéros de version invalides");
        }
        if (rowCount < 0 || rowCount > MAX_ROWS) {
            throw new IllegalArgumentException("nombre de lignes hors de [0, 1 000 000]");
        }
        if ((kind == VersionKind.ORIGINAL) != (parentVersionId == null)) {
            throw new IllegalArgumentException("seule une version protégée a une version parente");
        }
    }

    /** Nom du fichier chiffré, tel qu'il est enregistré dans tt.dataset_version.storage_ref. */
    public String storageRef() {
        return storageId + ".ttseg";
    }
}
