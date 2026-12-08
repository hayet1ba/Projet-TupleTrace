package tn.supcom.tupletrace.qim.detect;

import tn.supcom.tupletrace.qim.ingest.SuspectSummary;

import java.util.Optional;

/**
 * Résultat de la lecture du sceau dans un extrait. Le moteur rend le contenu déchiffré et authentifié
 * (149 octets opaques) ; c'est l'appelant qui en lit les champs et vérifie la signature Ed25519.
 *
 * @param status           RECOVERED seulement si Reed-Solomon a reconstruit le sceau et que
 *                         l'étiquette AES-GCM est correcte
 * @param content          contenu du sceau, présent seulement si RECOVERED
 * @param cellsRead        cellules de la couche SEAL relues (lignes à pk répétée écartées)
 * @param positionsCovered positions du sceau codé (sur 2 848) dont le bit est décidé par majorité
 * @param erasedBytes      octets effacés (au moins un bit indécis), sur 356
 * @param correctedErrors  octets faux corrigés par Reed-Solomon
 * @param extract          bilan de lecture de l'extrait
 */
public record SealReading(Status status, Optional<byte[]> content, long cellsRead, int positionsCovered,
                          int erasedBytes, int correctedErrors, SuspectSummary extract) {
    public enum Status {
        /** Sceau reconstruit et authentifié. */
        RECOVERED,
        /** Trop de positions manquantes ou d'erreurs : Reed-Solomon ne peut pas reconstruire le sceau. */
        INSUFFICIENT_DATA,
        /** Un mot a été reconstruit, mais l'étiquette AES-GCM ne correspond pas : pas un sceau de cette clé. */
        NOT_AUTHENTIC,
        /** Une colonne de la clé stable manque dans l'extrait. */
        MISSING_KEY_COLUMN,
        /** Un nom de colonne apparaît plusieurs fois. */
        AMBIGUOUS_HEADER
    }

    public SealReading {
        content = content.map(byte[]::clone);
        if ((status == Status.RECOVERED) != content.isPresent()) {
            throw new IllegalArgumentException("contenu présent si et seulement si RECOVERED");
        }
    }

    @Override
    public Optional<byte[]> content() {
        return content.map(byte[]::clone);
    }
}
