package tn.supcom.tupletrace.api.investigation;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.investigation.InvestigationException.Reason;

import javax.crypto.KeyGenerator;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Clé REPORT créée par keytool (procédure de ops/investigation/README.md), signature et environnement. */
class InvestigationKeysTest {
    private static final String PASSWORD = "mot-de-passe-de-test-uniquement";

    @TempDir Path keyDir;
    @TempDir Path dataDir;

    private String keytool(String alias) throws Exception {
        var keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        var process = new ProcessBuilder(keytool, "-genkeypair", "-keyalg", "Ed25519", "-alias", alias,
                "-keystore", keyDir.resolve(alias + ".p12").toString(), "-storetype", "PKCS12",
                "-storepass", PASSWORD, "-keypass", PASSWORD, "-dname", "CN=TupleTrace report test", "-validity", "2")
                .redirectErrorStream(true).start();
        process.getInputStream().readAllBytes();
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        assertEquals(0, process.exitValue());
        return alias;
    }

    @Test
    void theReportKeyCreatedByKeytoolSignsAndTheCertificateVerifies() throws Exception {
        String alias = keytool("report-test-" + UUID.randomUUID());
        var pair = Ed25519Keys.open(keyDir, PASSWORD::toCharArray, alias);
        var signer = new ReportSigner(UUID.randomUUID(), pair.privateKey(), pair.publicKey());
        byte[] report = "{\"conclusion\":\"NO_MARK\"}".getBytes(StandardCharsets.UTF_8);
        byte[] signature = signer.sign(report);
        assertEquals(64, signature.length);

        var certificateKey = Ed25519Keys.publicKey(keyDir, PASSWORD::toCharArray, alias);
        assertTrue(ReportSigner.verify(certificateKey, report, signature));
        byte[] changed = report.clone();
        changed[3] ^= 1;
        assertFalse(ReportSigner.verify(certificateKey, changed, signature), "une modification est détectée");
        assertEquals("Ed25519Keys.Pair[****]", pair.toString(), "clé jamais affichée");
        assertTrue(signer.toString().contains("****"));
    }

    @Test
    void invalidAliasesWrongPasswordAndNonEd25519KeysAreRefused() throws Exception {
        String alias = keytool("report-refusals-" + UUID.randomUUID());
        assertThrows(java.io.IOException.class, () -> Ed25519Keys.open(keyDir, "faux"::toCharArray, alias));
        for (var invalid : new String[] {"../" + alias, ".cache", "a/b", ""}) {
            assertThrows(GeneralSecurityException.class, () -> Ed25519Keys.open(keyDir, PASSWORD::toCharArray, invalid),
                    invalid);
        }
        var keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, PASSWORD.toCharArray());
        var generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        keyStore.setEntry("aes-only", new KeyStore.SecretKeyEntry(generator.generateKey()),
                new KeyStore.PasswordProtection(PASSWORD.toCharArray()));
        try (var out = Files.newOutputStream(keyDir.resolve("aes-only.p12"))) {
            keyStore.store(out, PASSWORD.toCharArray());
        }
        assertThrows(GeneralSecurityException.class, () -> Ed25519Keys.open(keyDir, PASSWORD::toCharArray, "aes-only"));
        assertThrows(GeneralSecurityException.class,
                () -> Ed25519Keys.publicKey(keyDir, PASSWORD::toCharArray, "aes-only"));
    }

    @Test
    void aMissingVariableGives503OnThisRouteOnly() {
        var complete = Map.of("TT_KEY_DIR", keyDir.toString(), "TT_DATASET_DIR", dataDir.toString(),
                "TT_DATASET_KEYSTORE_PASSWORD", "x", "TT_MARKING_KEYSTORE_PASSWORD", "x",
                "TT_REGISTRY_KEYSTORE_PASSWORD", "x", "TT_REPORT_KEYSTORE_PASSWORD", "x");
        assertNotNull(InvestigationEnvironment.build(complete::get));
        for (var missing : complete.keySet()) {
            var partial = new java.util.HashMap<>(complete);
            partial.remove(missing);
            assertEquals(Reason.UNAVAILABLE, assertThrows(InvestigationException.class,
                    () -> InvestigationEnvironment.build(partial::get), missing).reason());
        }
        var relative = new java.util.HashMap<>(complete);
        relative.put("TT_DATASET_DIR", "relatif");
        assertThrows(InvestigationException.class, () -> InvestigationEnvironment.build(relative::get));
    }

    @Test
    void theLimiterIsPerInvestigatorAndGlobal() {
        var limiter = new InvestigationLimiter(1);
        UUID first = UUID.randomUUID();
        try (var permit = limiter.acquire(first)) {
            assertEquals(Reason.TOO_MANY_REQUESTS,
                    assertThrows(InvestigationException.class, () -> limiter.acquire(first)).reason());
            assertEquals(Reason.TOO_MANY_REQUESTS,
                    assertThrows(InvestigationException.class, () -> limiter.acquire(UUID.randomUUID())).reason());
            permit.close();
            permit.close();     // fermer deux fois ne libère qu'une fois
            try (var next = limiter.acquire(UUID.randomUUID())) {
                assertNotNull(next);
            }
        }
        assertThrows(IllegalArgumentException.class, () -> new InvestigationLimiter(0));
    }
}
