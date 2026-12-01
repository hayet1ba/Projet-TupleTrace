package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.dataset.DatasetImportException.Reason;
import tn.supcom.tupletrace.api.dataset.ImportFixtures.FormPart;
import tn.supcom.tupletrace.api.dataset.ImportFixtures.GeneratedCsv;
import tn.supcom.tupletrace.api.dataset.ImportFixtures.RecordingTransactions;
import tn.supcom.tupletrace.security.AccessTokens;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static tn.supcom.tupletrace.api.dataset.ImportFixtures.*;

/**
 * Refus de l'import, sans base de données : chaque refus 4xx est audité (DATASET_IMPORT_REJECTED,
 * même corrélation), aucun fichier ne reste dans TT_DATASET_DIR. L'import réussi, qui écrit en
 * base, est vérifié sur PostgreSQL par DatasetImportIT.
 */
class DatasetImportServiceTest {
    @TempDir Path keyDir;
    @TempDir Path dataDir;

    private final UUID organization = UUID.randomUUID();
    private final UUID owner = UUID.randomUUID();
    private final UUID correlation = UUID.randomUUID();
    private final AccessTokens.Identity who = new AccessTokens.Identity(owner, UUID.randomUUID(),
            Instant.now().plusSeconds(300), organization, null, "datasets:import");
    private final ImportLimiter limiter = new ImportLimiter(2);
    private final RecordingTransactions transactions = new RecordingTransactions();
    private DatasetImportService service;

    @BeforeEach
    void setUp() throws Exception {
        service = new DatasetImportService(new SegmentedAeadStore(dataDir, ImportFixtures.keys(keyDir, 1)), limiter);
    }

    private DatasetImportException refused(Reason expected, String contentType, InputStream body) {
        var refusal = assertThrows(DatasetImportException.class,
                () -> service.importDataset(transactions, who, correlation, contentType, body));
        assertEquals(expected, refusal.reason(), refusal.getMessage());
        return refusal;
    }

    private DatasetImportException refused(Reason expected, FormPart... parts) {
        return refused(expected, CONTENT_TYPE, new ByteArrayInputStream(multipart(parts)));
    }

    /** Le refus est audité une fois, dans sa propre transaction, avec la corrélation de la requête. */
    private void assertRejectionAudited() throws Exception {
        assertEquals(1, transactions.runs);
        assertEquals(1, transactions.executed.size());
        var audit = transactions.executed.getFirst();
        assertEquals("SELECT tt.append_audit_event(?,?,?,?,?)", audit.sql());
        assertEquals(organization, audit.parameters().get(1));
        assertEquals(owner, audit.parameters().get(2));
        assertEquals("DATASET_IMPORT_REJECTED", audit.parameters().get(3));
        assertEquals(correlation, audit.parameters().get(4));
        assertEquals("NULL", audit.parameters().get(5), "aucun jeu n'a été créé");
        assertEquals(java.util.List.of(), filesIn(dataDir), "aucun fichier ne reste");
    }

    @Test
    void configMustComeBeforeTheFile() throws Exception {
        refused(Reason.PARTS_OUT_OF_ORDER, FormPart.file("a.csv", SENSOR_CSV), FormPart.config(SENSOR_CONFIG));
        assertRejectionAudited();
    }

    @Test
    void duplicatePrimaryKeyRejectsTheWholeFile() throws Exception {
        String csv = SENSOR_CSV + "2,S9,20.00\n";
        var refusal = refused(Reason.CSV_REJECTED, FormPart.config(SENSOR_CONFIG), FormPart.file("a.csv", csv));
        assertTrue(refusal.detail().startsWith("DUPLICATE_KEY ligne 5"), refusal.detail());
        assertFalse(refusal.getMessage().contains("S9"), "aucune valeur du fichier dans le message");
        assertRejectionAudited();
    }

    @Test
    void aFileAboveFiftyMebibytesIsRejectedWithoutReadingItAll() throws Exception {
        var csv = new GeneratedCsv(2_000_000, 100); // ~230 Mo s'il était lu en entier
        var refusal = refused(Reason.TOO_LARGE, CONTENT_TYPE, multipart(SENSOR_WITH_NOTE_CONFIG, "big.csv", csv));
        assertTrue(refusal.detail().startsWith("FILE_TOO_LARGE"), refusal.detail());
        assertTrue(csv.served < 51L * 1024 * 1024, "octets lus : " + csv.served);
        assertRejectionAudited();
    }

    @Test
    void moreThanAMillionRowsIsTooLarge() throws Exception {
        var refusal = refused(Reason.TOO_LARGE, CONTENT_TYPE,
                multipart(SENSOR_CONFIG, "rows.csv", new GeneratedCsv(1_000_001)));
        assertTrue(refusal.detail().startsWith("TOO_MANY_LINES"), refusal.detail());
        assertRejectionAudited();
    }

    @Test
    void refusesBodiesAndPartsThatAreNotTheContract() throws Exception {
        refused(Reason.NOT_MULTIPART, "application/json", new ByteArrayInputStream("{}".getBytes()));
        assertEquals(1, transactions.executed.size(), "audité aussi");

        refused(Reason.UNSUPPORTED_PART_TYPE, FormPart.config(SENSOR_CONFIG),
                new FormPart("file", "a.pdf", "application/pdf", new byte[] {1}));
        refused(Reason.UNSUPPORTED_PART_TYPE, new FormPart("config", null, "image/png", new byte[] {1}));
        refused(Reason.UNEXPECTED_PART, new FormPart("organization", null, null, new byte[] {1}));
        refused(Reason.UNEXPECTED_PART, FormPart.config(SENSOR_CONFIG));
        refused(Reason.UNEXPECTED_PART, FormPart.config(SENSOR_CONFIG), FormPart.config(SENSOR_CONFIG));
        refused(Reason.UNEXPECTED_PART, FormPart.config(SENSOR_CONFIG), FormPart.file("a.csv", SENSOR_CSV),
                FormPart.file("b.csv", SENSOR_CSV));
        refused(Reason.INVALID_FILE_NAME, FormPart.config(SENSOR_CONFIG), FormPart.file("   ", SENSOR_CSV));
        refused(Reason.INVALID_FILE_NAME, FormPart.config(SENSOR_CONFIG),
                new FormPart("file", null, "text/csv", SENSOR_CSV.getBytes()));
        refused(Reason.INVALID_CONFIG, FormPart.config("{\"columns\": [], \"organization_id\": \"x\"}"),
                FormPart.file("a.csv", SENSOR_CSV));
        refused(Reason.CSV_REJECTED, FormPart.config(SENSOR_CONFIG),
                FormPart.file("a.csv", "record_id,sensor_id,temperature,extra\n1,S1,1.00,x\n"));
        assertEquals(11, transactions.executed.size(), "chaque refus est audité");
        assertEquals(java.util.List.of(), filesIn(dataDir));
    }

    @Test
    void theDatasetNameIsTheFileNameWithoutAnyPath() {
        assertEquals("mesures.csv", DatasetImportService.datasetName("C:\\Users\\x\\mesures.csv"));
        assertEquals("mesures.csv", DatasetImportService.datasetName("../../etc/mesures.csv"));
        assertEquals("é.csv", DatasetImportService.datasetName("e\u0301.csv"), "normalisé NFC");
        assertThrows(DatasetImportException.class, () -> DatasetImportService.datasetName("dossier/"));
        assertThrows(DatasetImportException.class, () -> DatasetImportService.datasetName("x".repeat(201)));
    }

    @Test
    void oneImportAtATimePerOrganization() throws Exception {
        try (var running = limiter.acquire(organization)) {
            refused(Reason.BUSY, FormPart.config(SENSOR_CONFIG), FormPart.file("a.csv", SENSOR_CSV));
        }
        assertRejectionAudited();
    }

    @Test
    void withoutAuditTheRejectionBecomesUnavailable() {
        transactions.failing = true;
        refused(Reason.UNAVAILABLE, FormPart.file("a.csv", SENSOR_CSV), FormPart.config(SENSOR_CONFIG));
    }

    @Test
    void aDatabaseFailureRemovesTheEncryptedFile() throws Exception {
        // La connexion factice refuse executeQuery : l'INSERT échoue, la transaction est annulée.
        refused(Reason.UNAVAILABLE, FormPart.config(SENSOR_CONFIG), FormPart.file("a.csv", SENSOR_CSV));
        assertEquals(1, transactions.runs, "pas d'audit de refus pour une panne serveur (503)");
        assertEquals(java.util.List.of(), filesIn(dataDir), "ni fichier temporaire ni fichier publié");
    }

    @Test
    void anUncertainCommitKeepsTheFileItMayReference() throws Exception {
        var uncertain = new BusinessTransactions() {
            @Override
            public <T> T run(Work<T> work) throws Exception {
                throw new OutcomeUnknownException(new IllegalStateException("heuristique (test)"));
            }
        };
        var refusal = assertThrows(DatasetImportException.class, () -> service.importDataset(uncertain, who,
                correlation, CONTENT_TYPE, new ByteArrayInputStream(multipart(FormPart.config(SENSOR_CONFIG),
                        FormPart.file("a.csv", SENSOR_CSV)))));
        assertEquals(Reason.UNAVAILABLE, refusal.reason());
        var files = filesIn(dataDir);
        assertEquals(1, files.size());
        assertTrue(files.getFirst().getFileName().toString().endsWith(".ttseg"));
    }

    @Test
    void thePermitIsReleasedAfterEachImport() {
        for (int i = 0; i < 3; i++) {
            refused(Reason.CSV_REJECTED, FormPart.config(SENSOR_CONFIG), FormPart.file("a.csv", "x\n"));
        }
        try (var permit = limiter.acquire(organization)) {
            assertNotNull(permit);
        }
    }
}
