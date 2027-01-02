package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore;
import tn.supcom.tupletrace.api.distribution.ValidationFailure.Code;
import tn.supcom.tupletrace.domain.distribution.NewCopy;
import tn.supcom.tupletrace.domain.distribution.ValidationSource;
import tn.supcom.tupletrace.qim.TupleTraceEngine;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import java.io.IOException;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.UUID;

/** Écrit les copies individualisées d'une distribution, en séquence, hors transaction. */
interface CopyGenerator {

    /** Copie écrite, chiffrée et publiée ; {@code file} est son fichier définitif. */
    record Generated(NewCopy copy, Path file) {}

    /**
     * Une copie par destinataire prévu. Chaque fichier créé (temporaire puis définitif) est ajouté à
     * {@code files}, pour que l'appelant puisse tout supprimer en cas d'échec.
     *
     * @throws ValidationFailure TIMEOUT si {@code deadline} est dépassée, INTEGRITY si la source ne
     *                           correspond pas à la base
     */
    List<Generated> generate(ValidationSource source, DatasetSchema schema, MarkingKey key, Instant deadline,
                             Clock clock, List<Path> files) throws IOException, GeneralSecurityException;

    /** Production : déchiffrement en flux de la PROTECTED, individualize, chiffrement, publication atomique. */
    static CopyGenerator encrypted(SegmentedAeadStore store) {
        Objects.requireNonNull(store, "stockage");
        return (source, schema, key, deadline, clock, files) -> {
            var engine = new TupleTraceEngine(schema, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT,
                    new MarkingParameters(source.gamma()));
            var protectedObject = new SegmentedAeadStore.ObjectId(source.organizationId(), source.datasetId(),
                    source.protectedVersionId());
            TupleTraceEngine.Source protectedContent = () -> {
                try {
                    return store.open(source.storageRef(), protectedObject, source.storageKeyVersion());
                } catch (GeneralSecurityException unavailable) {
                    throw new IOException("clé de stockage indisponible", unavailable);
                }
            };
            var result = new ArrayList<Generated>(source.recipientIds().size());
            for (UUID recipient : source.recipientIds()) {
                DistributionValidationService.checkInterrupted();
                if (clock.instant().isAfter(deadline)) {
                    throw new ValidationFailure(Code.TIMEOUT, "délai dépassé pendant la génération");
                }
                UUID copyId = UUID.randomUUID();
                Path temporary = store.newTemporaryFile();
                files.add(temporary);
                TupleTraceEngine.Individualization written;
                int keyVersion;
                try (var channel = FileChannel.open(temporary, StandardOpenOption.WRITE, java.nio.file.LinkOption.NOFOLLOW_LINKS);
                     var encrypted = store.encrypt(Channels.newOutputStream(channel),
                             new SegmentedAeadStore.ObjectId(source.organizationId(), source.datasetId(), copyId))) {
                    written = engine.individualize(protectedContent, key, copyId, encrypted);
                    encrypted.finish();
                    channel.force(true);
                    keyVersion = encrypted.keyVersion();
                }
                if (!MessageDigest.isEqual(HexFormat.of().parseHex(written.sourceSha256()), source.contentSha256())) {
                    throw new ValidationFailure(Code.INTEGRITY, "empreinte de la version protégée différente de la base");
                }
                if (written.quality().tuples() != source.rowCount()) {
                    throw new ValidationFailure(Code.INTEGRITY, "nombre de lignes différent de la base");
                }
                String storageRef = UUID.randomUUID() + ".ttseg";
                Path published = store.publish(temporary, storageRef);
                files.remove(temporary);
                files.add(published);
                result.add(new Generated(new NewCopy(copyId, source.organizationId(), source.distributionId(), recipient,
                        source.datasetId(), source.protectedVersionId(), source.rowCount(),
                        HexFormat.of().parseHex(written.copySha256()), storageRef, keyVersion,
                        SegmentedAeadStore.FORMAT_VERSION, source.schemeVersion(), source.markingKeyVersion()),
                        published));
            }
            return List.copyOf(result);
        };
    }
}
