package tn.supcom.tupletrace.api.investigation;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Objects;
import java.util.UUID;

/**
 * Signe les rapports d'enquête avec la clé REPORT active de l'organisation (Ed25519, SR-NRP-02).
 *
 * <pre>
 * message   = "TupleTrace investigation report v1" 0x00 | octets UTF-8 exacts du rapport JSON
 * signature = Ed25519(clé privée, message), 64 octets, vérifiée aussitôt avec la clé du certificat
 * </pre>
 * Les octets signés sont rendus tels quels (en Base64) : n'importe qui peut revérifier le rapport avec
 * le certificat et openssl, sans faire confiance à l'interface TupleTrace (voir ops/investigation/README.md).
 * Le libellé empêche de faire passer une signature de rapport pour une signature du registre.
 */
final class ReportSigner {
    static final byte[] LABEL = "TupleTrace investigation report v1".getBytes(StandardCharsets.US_ASCII);

    private final UUID keyId;
    private final PrivateKey privateKey;
    private final PublicKey publicKey;

    ReportSigner(UUID keyId, PrivateKey privateKey, PublicKey publicKey) {
        this.keyId = Objects.requireNonNull(keyId);
        this.privateKey = Objects.requireNonNull(privateKey);
        this.publicKey = Objects.requireNonNull(publicKey);
    }

    UUID keyId() {
        return keyId;
    }

    static byte[] message(byte[] report) {
        Objects.requireNonNull(report, "rapport");
        byte[] message = new byte[LABEL.length + 1 + report.length];
        System.arraycopy(LABEL, 0, message, 0, LABEL.length);
        System.arraycopy(report, 0, message, LABEL.length + 1, report.length);
        return message;
    }

    /** Signature Ed25519 (64 octets), vérifiée avec la clé publique du certificat avant d'être rendue. */
    byte[] sign(byte[] report) throws GeneralSecurityException {
        var signer = Signature.getInstance("Ed25519");
        signer.initSign(privateKey);
        signer.update(message(report));
        byte[] signature = signer.sign();
        if (signature.length != 64 || !verify(publicKey, report, signature)) {
            throw new GeneralSecurityException("signature du rapport non vérifiable");
        }
        return signature;
    }

    static boolean verify(PublicKey publicKey, byte[] report, byte[] signature) throws GeneralSecurityException {
        var verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(publicKey);
        verifier.update(message(report));
        try {
            return verifier.verify(signature);
        } catch (java.security.SignatureException undecodable) {
            // Octets qui ne forment pas une signature Ed25519 (point hors de la courbe) : signature invalide,
            // jamais une panne (ils peuvent venir d'un fichier ou d'une ligne altérés).
            return false;
        }
    }

    @Override
    public String toString() {
        return "ReportSigner[" + keyId + ", ****]";
    }
}
