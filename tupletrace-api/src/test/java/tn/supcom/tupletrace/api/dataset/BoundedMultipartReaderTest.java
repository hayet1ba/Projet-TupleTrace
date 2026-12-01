package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.api.dataset.DatasetImportException.Reason;
import tn.supcom.tupletrace.api.dataset.ImportFixtures.FormPart;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;
import static tn.supcom.tupletrace.api.dataset.ImportFixtures.*;

class BoundedMultipartReaderTest {

    private static DatasetImportException refusal(Reason expected, Runnable action) {
        var refused = assertThrows(DatasetImportException.class, action::run);
        assertEquals(expected, refused.reason(), refused.getMessage());
        return refused;
    }

    private static String text(BoundedMultipartReader.Part part) throws IOException {
        return new String(part.body().readAllBytes(), StandardCharsets.UTF_8);
    }

    @Test
    void readsBothPartsEvenWhenTheNetworkCutsDelimitersAnywhere() throws IOException {
        // Contenu piège : des fragments du délimiteur (« \r\n-- », boundary partiel) dans le fichier.
        String tricky = "a,b\r\n--" + BOUNDARY.substring(0, 10) + "\r\n-\r\n--x\n" + "z".repeat(200_000);
        byte[] body = multipart(FormPart.config("{}"),
                new FormPart("file", "mesures é.csv", "text/csv; charset=utf-8", tricky.getBytes(StandardCharsets.UTF_8)));
        for (int chunk : new int[] {1, 3, 7, 64, 70_000}) {
            var reader = new BoundedMultipartReader(trickle(body, chunk), CONTENT_TYPE, 1_000_000);
            var config = reader.next().orElseThrow();
            assertEquals("config", config.name());
            assertNull(config.filename());
            assertEquals("{}", text(config));
            var file = reader.next().orElseThrow();
            assertEquals("file", file.name());
            assertEquals("mesures é.csv", file.filename());
            assertEquals("text/csv", file.contentType());
            assertEquals(tricky, text(file), "chunk " + chunk);
            assertTrue(reader.next().isEmpty());
            assertEquals(body.length, reader.consumed());
        }
    }

    @Test
    void skipsAnUnreadPartWhenMovingToTheNextOne() throws IOException {
        byte[] body = multipart(FormPart.config("x".repeat(100_000)), FormPart.file("a.csv", "ok"));
        var reader = new BoundedMultipartReader(new ByteArrayInputStream(body), CONTENT_TYPE, 1_000_000);
        reader.next().orElseThrow(); // on ne lit pas la config
        assertEquals("ok", text(reader.next().orElseThrow()));
    }

    @Test
    void acceptsOnlyMultipartFormDataWithAValidBoundary() {
        var empty = new ByteArrayInputStream(new byte[0]);
        refusal(Reason.NOT_MULTIPART, () -> new BoundedMultipartReader(empty, "application/json", 10));
        refusal(Reason.NOT_MULTIPART, () -> new BoundedMultipartReader(empty, null, 10));
        refusal(Reason.MALFORMED_MULTIPART, () -> new BoundedMultipartReader(empty, "multipart/form-data", 10));
        refusal(Reason.MALFORMED_MULTIPART, () -> new BoundedMultipartReader(empty, "multipart/form-data; boundary=", 10));
        refusal(Reason.MALFORMED_MULTIPART, () -> new BoundedMultipartReader(empty,
                "multipart/form-data; boundary=" + "b".repeat(71), 10));
        refusal(Reason.MALFORMED_MULTIPART, () -> new BoundedMultipartReader(empty,
                "multipart/form-data; boundary=a; boundary=b", 10));
        assertEquals("abc", BoundedMultipartReader.boundary("Multipart/Form-Data; boundary=\"abc\""));
    }

    @Test
    void refusesMalformedBodies() {
        String ok = new String(multipart(FormPart.config("{}")), StandardCharsets.UTF_8);
        String[] bodies = {
                "préambule\r\n" + ok,                                                        // préambule
                ok.replace("--\r\n", ""),                                                     // pas de fin
                ok.replace("Content-Disposition: form-data", "Content-Disposition: attachment"),
                ok.replace("name=\"config\"", "name=config"),                                // sans guillemets
                ok.replace("name=\"config\"", "name=\"config\"; size=\"3\""),                // paramètre inconnu
                ok.replace("\r\n\r\n{}", "\r\nX-Extra: 1\r\n\r\n{}"),                         // en-tête inconnu
                ok.replace("\r\n\r\n{}", "\r\nContent-Type: text/plain\r\nContent-Type: text/plain\r\n\r\n{}"),
                ok + "x".repeat(BoundedMultipartReader.MAX_EPILOGUE_BYTES + 10),           // épilogue trop long
        };
        for (String body : bodies) {
            refusal(Reason.MALFORMED_MULTIPART, () -> {
                var reader = new BoundedMultipartReader(
                        new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)), CONTENT_TYPE, 1_000_000);
                while (reader.next().isPresent()) {
                    // on parcourt tout
                }
            });
        }
    }

    @Test
    void refusesOverlongPartHeaders() {
        var part = new FormPart("config", "f".repeat(BoundedMultipartReader.MAX_HEADER_BYTES), null, new byte[0]);
        byte[] body = multipart(part);
        refusal(Reason.MALFORMED_MULTIPART, () -> new BoundedMultipartReader(
                new ByteArrayInputStream(body), CONTENT_TYPE, 1_000_000).next());
    }

    @Test
    void readSmallStopsAtItsLimit() {
        byte[] body = multipart(FormPart.config("x".repeat(20_000)));
        var reader = new BoundedMultipartReader(new ByteArrayInputStream(body), CONTENT_TYPE, 1_000_000);
        var config = reader.next().orElseThrow();
        refusal(Reason.TOO_LARGE, () -> BoundedMultipartReader.readSmall(config, ImportConfigParser.MAX_CONFIG_BYTES));
    }

    /**
     * Point 5 : un corps de 200 Mo n'est jamais lu en entier. La lecture s'arrête au plus un tampon
     * (64 Kio) après la limite, et la mémoire utilisée reste celle de ce seul tampon.
     */
    @Test
    void stopsReadingAHugeBodyRightAfterTheLimit() {
        long limit = DatasetImportService.MAX_BODY_BYTES;
        var endless = new CountingZeros(200L * 1024 * 1024);
        var body = new java.io.SequenceInputStream(
                new ByteArrayInputStream(partHeader(new FormPart("file", "big.csv", "text/csv", new byte[0]), true)),
                endless);
        var reader = new BoundedMultipartReader(body, CONTENT_TYPE, limit);
        var file = reader.next().orElseThrow();
        long before = usedHeap();
        refusal(Reason.TOO_LARGE, () -> {
            try {
                file.body().transferTo(java.io.OutputStream.nullOutputStream());
            } catch (IOException impossible) {
                throw new AssertionError(impossible);
            }
        });
        assertTrue(endless.served <= limit + BoundedMultipartReader.BUFFER_BYTES,
                "octets lus : " + endless.served);
        assertTrue(endless.served < 200L * 1024 * 1024);
        // Indicatif (le ramasse-miettes peut libérer entre-temps) : bien moins que les 50 Mio lus.
        assertTrue(usedHeap() - before < 16L * 1024 * 1024, "mémoire supplémentaire");
    }

    private static long usedHeap() {
        var runtime = Runtime.getRuntime();
        return runtime.totalMemory() - runtime.freeMemory();
    }

    /** Flux de {@code size} octets « 0 » générés à la demande, qui compte ce qu'on lui demande. */
    private static final class CountingZeros extends InputStream {
        private final long size;
        long served;

        CountingZeros(long size) {
            this.size = size;
        }

        @Override
        public int read() {
            if (served >= size) {
                return -1;
            }
            served++;
            return '0';
        }

        @Override
        public int read(byte[] target, int offset, int length) {
            if (served >= size) {
                return -1;
            }
            int count = (int) Math.min(length, size - served);
            java.util.Arrays.fill(target, offset, offset + count, (byte) '0');
            served += count;
            return count;
        }
    }
}
