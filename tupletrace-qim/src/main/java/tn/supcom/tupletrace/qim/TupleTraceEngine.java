package tn.supcom.tupletrace.qim;

import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.CopyIdentifier;
import tn.supcom.tupletrace.qim.detect.DetectionResult;
import tn.supcom.tupletrace.qim.detect.SealReader;
import tn.supcom.tupletrace.qim.detect.SealReading;
import tn.supcom.tupletrace.qim.detect.WatermarkDetector;
import tn.supcom.tupletrace.qim.engine.FingerprintEngine;
import tn.supcom.tupletrace.qim.engine.MarkingEngine;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.engine.MarkingRefusedException;
import tn.supcom.tupletrace.qim.engine.QualityReport;
import tn.supcom.tupletrace.qim.engine.SealBits;
import tn.supcom.tupletrace.qim.engine.SealCipher;
import tn.supcom.tupletrace.qim.export.CsvWriter;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.ingest.CsvStreamReader;
import tn.supcom.tupletrace.qim.ingest.ValidatedBatch;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Consumer;

/**
 * Point d'entrée du moteur : importer un CSV, le protéger par filigrane, individualiser une copie
 * par destinataire (empreinte), puis rechercher la marque et identifier la copie dans un extrait
 * suspect. Java pur : aucune base, aucun
 * réseau, aucune API REST ; les clés sont fournies par l'appelant.
 *
 * <h2>Deux passes : échec fermé</h2>
 * <ol>
 *   <li><b>Passe 1</b> — lecture complète, validation (pk non nulles et uniques sur tout le jeu,
 *       types, bornes) et marquage « à blanc » : rien n'est écrit. Un fichier invalide ou un
 *       marquage impossible (précision, tolérance) s'arrête ici, <b>sans aucun octet de copie</b>.</li>
 *   <li><b>Passe 2</b> — même lecture et même marquage, déterministes, cette fois écrits.</li>
 * </ol>
 * Le SHA-256 des octets lus est comparé entre les deux passes : si le fichier a changé entre-temps,
 * {@link MarkingRefusedException.Code#SOURCE_CHANGED} est levée. Dans ce cas seulement, des octets
 * ont pu être écrits : comme pour toute exception de {@code protect}, l'appelant doit jeter la sortie.
 *
 * <p>{@code individualize} suit exactement le même schéma en deux passes, à partir de la version
 * PROTECTED : la passe 1 vérifie aussi le filigrane de la source
 * ({@link MarkingRefusedException.Code#SOURCE_NOT_PROTECTED}).
 */
public final class TupleTraceEngine {
    /** Source qui peut être ouverte deux fois (un fichier, typiquement). */
    @FunctionalInterface
    public interface Source {
        InputStream open() throws IOException;
    }

    /**
     * @param quality      rapport de qualité du marquage
     * @param sourceSha256 SHA-256 des octets du fichier source lu
     * @param seal         sort du sceau : non demandé, inséré, ou capacité insuffisante (jeu protégé sans sceau)
     */
    public record Protection(QualityReport quality, String sourceSha256, SealOutcome seal) {
        public Protection {
            Objects.requireNonNull(seal, "sceau");
        }

        /** Protection sans sceau demandé. */
        public Protection(QualityReport quality, String sourceSha256) {
            this(quality, sourceSha256, SealOutcome.NOT_REQUESTED);
        }
    }

    /**
     * Sort du sceau lors d'une protection (cahier des charges §6.4 : « activation uniquement si le test de
     * capacité réussit »).
     *
     * @param sealCells          cellules qui portent (ou porteraient) un bit du sceau dans le jeu complet
     * @param positionsCovered   positions du sceau codé couvertes, sur 2 848
     * @param worstBlockErasures pire nombre d'octets effacés par bloc Reed-Solomon sur le jeu complet (max 44)
     */
    public record SealOutcome(Status status, long sealCells, int positionsCovered, int worstBlockErasures) {
        public enum Status {
            /** Aucun sceau demandé : couche SEAL intacte. */
            NOT_REQUESTED,
            /** Sceau inséré. */
            EMBEDDED,
            /** Jeu trop petit pour le sceau : protégé sans sceau, couche SEAL intacte. */
            INSUFFICIENT_CAPACITY
        }

        public static final SealOutcome NOT_REQUESTED = new SealOutcome(Status.NOT_REQUESTED, 0, 0, 0);
    }

    /**
     * @param quality      rapport de l'empreinte : {@code markedCells} compte les cellules d'empreinte,
     *                     les écarts sont mesurés par rapport à la version PROTECTED
     * @param sourceSha256 SHA-256 des octets de la version PROTECTED lue
     * @param copySha256   SHA-256 des octets de la copie effectivement écrits (SR-INT-04)
     */
    public record Individualization(QualityReport quality, String sourceSha256, String copySha256) {}

    private final DatasetSchema schema;
    private final CsvFormat format;
    private final CsvLimits limits;
    private final MarkingParameters parameters;

    public TupleTraceEngine(DatasetSchema schema, CsvFormat format, CsvLimits limits, MarkingParameters parameters) {
        this.schema = Objects.requireNonNull(schema, "schéma");
        this.format = Objects.requireNonNull(format, "format");
        this.limits = Objects.requireNonNull(limits, "limites");
        this.parameters = Objects.requireNonNull(parameters, "paramètres");
    }

    public Protection protect(Path source, MarkingKey key, OutputStream copy) throws IOException {
        Objects.requireNonNull(source, "source");
        return protect(() -> Files.newInputStream(source), key, copy);
    }

    public Protection protect(Source source, MarkingKey key, OutputStream copy) throws IOException {
        return protect(source, key, copy, null);
    }

    /**
     * Protection avec sceau (BF-STG-01). {@code sealContent} : 149 octets opaques préparés par l'appelant
     * (contenu signé, signature Ed25519, clé publique), ou {@code null} pour une protection sans sceau. Le
     * moteur les chiffre (AES-256-GCM, K_seal), les code (Reed-Solomon) et les insère dans la couche SEAL.
     *
     * <p>Test de capacité en passe 1 : le marquage à blanc compte, position par position, les cellules qui
     * porteraient le sceau. Si un bloc Reed-Solomon a plus de 44 octets effacés sur le jeu complet, le
     * sceau n'est pas inséré (passe 2 sans sceau) : {@link SealOutcome.Status#INSUFFICIENT_CAPACITY}.
     */
    public Protection protect(Source source, MarkingKey key, OutputStream copy, byte[] sealContent) throws IOException {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(key, "clé");
        Objects.requireNonNull(copy, "sortie");
        if (sealContent != null && sealContent.length != SealCipher.PLAINTEXT_BYTES) {
            throw new IllegalArgumentException("contenu du sceau de " + SealCipher.PLAINTEXT_BYTES + " octets attendu");
        }
        var seal = sealContent == null ? null : SealBits.prepare(key, schema, sealContent);

        // Passe 1 : tout valider et tout marquer à blanc (sceau compris), sans rien écrire.
        var dryRun = new MarkingEngine(key, schema, parameters, seal);
        var firstDigest = readAll(source, dryRun::protect);
        var outcome = SealOutcome.NOT_REQUESTED;
        if (seal != null) {
            var capacity = dryRun.sealCapacity();
            outcome = new SealOutcome(capacity.sufficient() ? SealOutcome.Status.EMBEDDED
                    : SealOutcome.Status.INSUFFICIENT_CAPACITY, capacity.sealCells(), capacity.positionsCovered(),
                    capacity.worstBlockErasures());
            if (!capacity.sufficient()) {
                seal = null;
            }
        }

        // Passe 2 : le même calcul, écrit. Il ne peut plus échouer sur le contenu, sauf si la source a changé.
        var engine = new MarkingEngine(key, schema, parameters, seal);
        var writer = new CsvWriter(copy, schema, format);
        String secondDigest;
        try {
            secondDigest = readAll(source, batch -> {
                try {
                    writer.writeAll(engine.protect(batch).tuples());
                } catch (IOException writeFailure) {
                    throw new UncheckedIOException(writeFailure);
                }
            });
        } catch (UncheckedIOException writeFailure) {
            throw writeFailure.getCause();
        }
        writer.flush();
        if (!firstDigest.equals(secondDigest)) {
            throw new MarkingRefusedException(MarkingRefusedException.Code.SOURCE_CHANGED, 0);
        }
        return new Protection(engine.report(), secondDigest, outcome);
    }

    public Individualization individualize(Path protectedSource, MarkingKey key, UUID copyId, OutputStream copy)
            throws IOException {
        Objects.requireNonNull(protectedSource, "source");
        return individualize(() -> Files.newInputStream(protectedSource), key, copyId, copy);
    }

    /**
     * Copie individualisée de la version PROTECTED pour la copie {@code copyId}, avec la même clé Km
     * que la protection. La copie est écrite avec les formules neutralisées (SR-INT-03). En cas
     * d'exception, l'appelant doit jeter la sortie (seul SOURCE_CHANGED peut survenir après écriture).
     */
    public Individualization individualize(Source protectedSource, MarkingKey key, UUID copyId, OutputStream copy)
            throws IOException {
        Objects.requireNonNull(protectedSource, "source");
        Objects.requireNonNull(key, "clé");
        Objects.requireNonNull(copyId, "id_copie");
        Objects.requireNonNull(copy, "sortie");

        // Passe 1 : tout valider, vérifier le filigrane de la source et marquer à blanc, sans rien écrire.
        var dryRun = new FingerprintEngine(key, schema, parameters, copyId);
        var firstDigest = readAll(protectedSource, dryRun::individualize);

        // Passe 2 : le même calcul, écrit et haché au fil de l'écriture.
        var engine = new FingerprintEngine(key, schema, parameters, copyId);
        var hashed = new DigestOutputStream(copy, sha256());
        var writer = new CsvWriter(hashed, schema, format, CsvWriter.Formulas.NEUTRALIZE);
        String secondDigest;
        try {
            secondDigest = readAll(protectedSource, batch -> {
                try {
                    writer.writeAll(engine.individualize(batch).tuples());
                } catch (IOException writeFailure) {
                    throw new UncheckedIOException(writeFailure);
                }
            });
        } catch (UncheckedIOException writeFailure) {
            throw writeFailure.getCause();
        }
        writer.flush();
        if (!firstDigest.equals(secondDigest)) {
            throw new MarkingRefusedException(MarkingRefusedException.Code.SOURCE_CHANGED, 0);
        }
        return new Individualization(engine.report(), secondDigest,
                HexFormat.of().formatHex(hashed.getMessageDigest().digest()));
    }

    /**
     * Identifie la copie d'origine d'un extrait suspect parmi les copies candidates du registre
     * (au plus 30), par vote par bit puis test binomial au seuil α/N.
     */
    public CopyIdentification identify(InputStream suspect, MarkingKey key, List<UUID> candidateCopies)
            throws IOException {
        return new CopyIdentifier(key, schema, parameters).identify(suspect, format, limits, candidateCopies);
    }

    /**
     * Relit le sceau dans un extrait suspect (ou un jeu complet), au même format : votes par position,
     * Reed-Solomon, puis AES-GCM. Le contenu rendu doit encore être vérifié par l'appelant (signature).
     */
    public SealReading readSeal(InputStream suspect, MarkingKey key) throws IOException {
        return new SealReader(key, schema, parameters).read(suspect, format, limits);
    }

    /** Recherche le filigrane de cette clé dans un extrait suspect, au même format. */
    public DetectionResult detect(InputStream suspect, MarkingKey key) throws IOException {
        return new WatermarkDetector(key, schema, parameters).detect(suspect, format, limits);
    }

    private String readAll(Source source, Consumer<ValidatedBatch> sink) throws IOException {
        try (var raw = source.open(); var digesting = new DigestInputStream(raw, sha256())) {
            new CsvStreamReader(schema, format, limits).read(digesting, sink);
            digesting.transferTo(OutputStream.nullOutputStream());   // aucun octet ne doit échapper au hachage
            return HexFormat.of().formatHex(digesting.getMessageDigest().digest());
        }
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 indisponible", unavailable);
        }
    }
}
