package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.api.dataset.SealContent;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.domain.investigation.InvestigationTarget;
import tn.supcom.tupletrace.qim.detect.SealReading;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Le sceau caché retrouvé dans l'extrait (BF-STG-02), comparé à ce que la base sait de la protection.
 *
 * <ul>
 *   <li>Lu seulement pour la protection reconnue par le filigrane, et seulement si elle porte un sceau
 *       ({@code scheme_version} 2) : sinon {@code NOT_EXPECTED}, sans relire l'extrait.</li>
 *   <li>Signature : le sceau ne porte que 64 bits de l'identifiant de clé ; on cherche la clé SEAL de
 *       l'organisation (active ou retirée) qui y correspond, puis on vérifie avec <b>son certificat</b>
 *       (racine de confiance) et on contrôle que la clé publique transportée est bien la sienne.</li>
 *   <li>Comparaison : même jeu, même organisation, même original (SHA-256 tronqué).</li>
 * </ul>
 * Le sceau atteste l'origine du jeu, pas le destinataire : il ne change pas la conclusion de l'enquête.
 *
 * @param status        RECOVERED, INSUFFICIENT_DATA, NOT_AUTHENTIC, MISSING_KEY_COLUMN, AMBIGUOUS_HEADER
 *                      (moteur), ou NOT_EXPECTED (protection sans sceau)
 * @param reading       lecture du moteur, ou {@code null} si NOT_EXPECTED
 * @param fields        champs du sceau, présents seulement si RECOVERED
 * @param keyId         clé SEAL de la base qui correspond au sceau, ou {@code null} si aucune
 * @param signatureVerified la signature est valide pour le certificat de cette clé
 * @param publicKeyMatches  la clé publique transportée par le sceau est celle du certificat
 */
record SealCheck(InvestigationTarget target, String status, SealReading reading, SealContent.Fields fields,
                 UUID keyId, boolean signatureVerified, boolean publicKeyMatches) {

    /** Certificat d'une clé SEAL, par alias. */
    @FunctionalInterface
    interface Certificates {
        PublicKey publicKey(String storeAlias) throws IOException, GeneralSecurityException;
    }

    SealCheck {
        Objects.requireNonNull(target, "protection");
        Objects.requireNonNull(status, "état");
    }

    static SealCheck notExpected(InvestigationTarget target) {
        return new SealCheck(target, "NOT_EXPECTED", null, null, null, false, false);
    }

    /** Vérifie une lecture du moteur ; les certificats ne sont ouverts que si un sceau a été retrouvé. */
    static SealCheck of(InvestigationTarget target, SealReading reading, List<SigningKey> sealKeys,
                        Certificates certificates) throws IOException, GeneralSecurityException {
        if (reading.status() != SealReading.Status.RECOVERED) {
            return new SealCheck(target, reading.status().name(), reading, null, null, false, false);
        }
        byte[] content = reading.content().orElseThrow();
        var fields = SealContent.parse(content);
        var key = sealKeys.stream().filter(k -> fields.signedWith(k.keyId())).findFirst();
        if (key.isEmpty()) {
            return new SealCheck(target, reading.status().name(), reading, fields, null, false, false);
        }
        var certificate = certificates.publicKey(key.get().storeAlias());
        return new SealCheck(target, reading.status().name(), reading, fields, key.get().keyId(),
                SealContent.verify(certificate, content), SealContent.carries(certificate, content));
    }

    /** Sceau retrouvé, signé par une clé connue de l'organisation, vérifié, et cohérent avec la base. */
    boolean consistent() {
        return fields != null && signatureVerified && publicKeyMatches && datasetMatches() && ownerMatches()
                && originalMatches();
    }

    boolean datasetMatches() {
        return fields != null && fields.datasetId().equals(target.datasetId());
    }

    boolean ownerMatches() {
        return fields != null && fields.ownedBy(target.organizationId());
    }

    boolean originalMatches() {
        return fields != null && fields.sealsOriginal(target.originalSha256());
    }
}
