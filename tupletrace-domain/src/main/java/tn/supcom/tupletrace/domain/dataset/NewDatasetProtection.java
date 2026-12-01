package tn.supcom.tupletrace.domain.dataset;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.UUID;

/**
 * Un acte de protection à enregistrer dans tt.dataset_protection (V12) : la version ORIGINAL
 * marquée, la version PROTECTED produite et de quoi refaire le marquage (algorithme, numéro de clé,
 * gamma). Jamais la clé elle-même.
 *
 * @param schemeVersion     version de l'algorithme de marquage (1 = QIM actuel)
 * @param markingKeyVersion numéro de la clé de marquage (alias tt-marking-v&lt;n&gt;)
 * @param sourceSha256      SHA-256 des octets lus par le moteur (= content_sha256 de la source)
 * @param qualityReport     rapport de qualité JSON, sans valeurs extrêmes (BF-WM-02)
 */
public record NewDatasetProtection(UUID id, UUID organizationId, UUID datasetId, UUID sourceVersionId,
                                   UUID protectedVersionId, int schemeVersion, int markingKeyVersion, int gamma,
                                   Sha256Digest sourceSha256, String qualityReport, UUID createdBy) {
    public static final int MIN_GAMMA = 2;
    public static final int MAX_GAMMA = 20;
    public static final int MAX_REPORT_BYTES = 65_536;

    public NewDatasetProtection {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(organizationId, "organisation");
        Objects.requireNonNull(datasetId, "jeu");
        Objects.requireNonNull(sourceVersionId, "version source");
        Objects.requireNonNull(protectedVersionId, "version protégée");
        Objects.requireNonNull(sourceSha256, "empreinte");
        Objects.requireNonNull(qualityReport, "rapport");
        Objects.requireNonNull(createdBy, "auteur");
        if (sourceVersionId.equals(protectedVersionId)) {
            throw new IllegalArgumentException("la source et la version protégée doivent différer");
        }
        if (schemeVersion < 1 || schemeVersion > Short.MAX_VALUE || markingKeyVersion < 1) {
            throw new IllegalArgumentException("numéros de version invalides");
        }
        if (gamma < MIN_GAMMA || gamma > MAX_GAMMA) {
            throw new IllegalArgumentException("gamma hors de [" + MIN_GAMMA + ", " + MAX_GAMMA + "]");
        }
        if (qualityReport.getBytes(StandardCharsets.UTF_8).length > MAX_REPORT_BYTES) {
            throw new IllegalArgumentException("rapport de qualité trop gros");
        }
    }
}
