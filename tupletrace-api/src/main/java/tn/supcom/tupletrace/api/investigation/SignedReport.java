package tn.supcom.tupletrace.api.investigation;

import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * Rapport signé rendu à l'enquêteur.
 *
 * @param report      le rapport, pour l'affichage
 * @param reportBytes les octets UTF-8 exacts qui ont été signés (JsonText de {@code report})
 * @param signature   signature Ed25519 (64 octets) de {@code LABEL || 0x00 || reportBytes}
 * @param keyId       clé REPORT qui a signé (tt.signing_key_version)
 */
public record SignedReport(UUID investigationId, Map<String, Object> report, byte[] reportBytes, byte[] signature,
                           UUID keyId) {
    public SignedReport {
        Objects.requireNonNull(investigationId, "enquête");
        Objects.requireNonNull(report, "rapport");
        Objects.requireNonNull(keyId, "clé");
        reportBytes = reportBytes.clone();
        signature = signature.clone();
    }

    @Override
    public byte[] reportBytes() {
        return reportBytes.clone();
    }

    @Override
    public byte[] signature() {
        return signature.clone();
    }

    /**
     * Corps de la réponse : le rapport lisible, puis de quoi le revérifier hors de TupleTrace
     * ({@code signedReport} = octets exacts en Base64, {@code signature.value} en Base64).
     */
    public Map<String, Object> toJson() {
        var body = new LinkedHashMap<String, Object>();
        body.put("investigationId", investigationId.toString());
        body.put("report", report);
        body.put("signedReport", Base64.getEncoder().encodeToString(reportBytes));
        body.put("reportSha256", HexFormat.of().formatHex(sha256(reportBytes)));
        var signed = new LinkedHashMap<String, Object>();
        signed.put("algorithm", "Ed25519");
        signed.put("keyId", keyId.toString());
        signed.put("label", new String(ReportSigner.LABEL, java.nio.charset.StandardCharsets.US_ASCII));
        signed.put("value", Base64.getEncoder().encodeToString(signature));
        body.put("signature", signed);
        return body;
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (java.security.NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 indisponible", unavailable);
        }
    }
}
