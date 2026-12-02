package tn.supcom.tupletrace.domain.distribution;

import java.util.Objects;
import java.util.UUID;

/**
 * Une copie vue par son destinataire : rien d'interne (ni fichier, ni empreinte, ni version de clé).
 *
 * @param remainingDownloads quota de la copie moins les téléchargements réussis, comptés dans
 *                           tt.copy_download (jamais un compteur modifiable) ; jamais négatif
 */
public record RecipientCopy(UUID id, String datasetName, long rowCount, int remainingDownloads) {
    public RecipientCopy {
        Objects.requireNonNull(id, "copie");
        Objects.requireNonNull(datasetName, "nom du jeu");
        if (rowCount < 0 || remainingDownloads < 0) {
            throw new IllegalArgumentException("valeurs négatives");
        }
    }
}
