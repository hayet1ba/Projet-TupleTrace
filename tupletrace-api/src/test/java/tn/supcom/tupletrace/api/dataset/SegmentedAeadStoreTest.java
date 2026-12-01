package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore.CorruptedContentException;
import tn.supcom.tupletrace.api.dataset.SegmentedAeadStore.ObjectId;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static tn.supcom.tupletrace.api.dataset.SegmentedAeadStore.*;

class SegmentedAeadStoreTest {
    private static final int RECORD = NONCE_BYTES + SEGMENT_BYTES + TAG_BYTES;

    @TempDir Path keyDir;
    @TempDir Path dataDir;

    private final ObjectId object = new ObjectId(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID());

    private SegmentedAeadStore store() throws Exception {
        return new SegmentedAeadStore(dataDir, ImportFixtures.keys(keyDir, 1));
    }

    private static byte[] plain(int size) {
        var bytes = new byte[size];
        new Random(size).nextBytes(bytes);
        return bytes;
    }

    private static byte[] encrypt(SegmentedAeadStore store, ObjectId object, byte[] plain) throws Exception {
        var out = new ByteArrayOutputStream();
        try (var encrypted = store.encrypt(out, object)) {
            encrypted.write(plain);
        }
        return out.toByteArray();
    }

    private static byte[] decrypt(SegmentedAeadStore store, ObjectId object, byte[] sealed, int keyVersion)
            throws Exception {
        try (var in = store.decrypt(new ByteArrayInputStream(sealed), object, keyVersion)) {
            return in.readAllBytes();
        }
    }

    @Test
    void roundTripsAnySizeSegmentBySegment() throws Exception {
        var store = store();
        for (int size : new int[] {0, 1, SEGMENT_BYTES - 1, SEGMENT_BYTES, SEGMENT_BYTES + 1, 3 * SEGMENT_BYTES + 17}) {
            byte[] data = plain(size);
            byte[] sealed = encrypt(store, object, data);
            // Au moins un segment (le segment final, vide pour un contenu vide) ; un dernier segment
            // plein est scellé « dernier », sans segment vide supplémentaire.
            int segments = Math.max(1, (size + SEGMENT_BYTES - 1) / SEGMENT_BYTES);
            int expected = HEADER_BYTES + segments * (NONCE_BYTES + TAG_BYTES) + size;
            assertEquals(expected, sealed.length, "taille " + size);
            assertArrayEquals(data, decrypt(store, object, sealed, 1), "taille " + size);
        }
    }

    @Test
    void neverReusesANonceOrASalt() throws Exception {
        var store = store();
        var nonces = new HashSet<String>();
        var salts = new HashSet<String>();
        for (int file = 0; file < 20; file++) {
            byte[] sealed = encrypt(store, object, plain(4 * SEGMENT_BYTES));
            salts.add(Arrays.toString(Arrays.copyOfRange(sealed, HEADER_BYTES - SALT_BYTES, HEADER_BYTES)));
            for (int at = HEADER_BYTES; at < sealed.length; at += RECORD) {
                assertTrue(nonces.add(Arrays.toString(Arrays.copyOfRange(sealed, at, at + NONCE_BYTES))));
            }
        }
        assertEquals(20, salts.size());
        assertEquals(20 * 4, nonces.size());
    }

    @Test
    void detectsAModifiedByteAnywhere() throws Exception {
        var store = store();
        byte[] sealed = encrypt(store, object, plain(2 * SEGMENT_BYTES + 100));
        for (int at : new int[] {0, 7, HEADER_BYTES - 1, HEADER_BYTES, HEADER_BYTES + 20, RECORD + HEADER_BYTES + 5,
                sealed.length - 1}) {
            byte[] altered = sealed.clone();
            altered[at] ^= 0x01;
            assertThrows(CorruptedContentException.class, () -> decrypt(store, object, altered, 1), "octet " + at);
        }
    }

    @Test
    void detectsSwappedSegments() throws Exception {
        var store = store();
        byte[] sealed = encrypt(store, object, plain(2 * SEGMENT_BYTES + 100));
        byte[] swapped = sealed.clone();
        System.arraycopy(sealed, HEADER_BYTES, swapped, HEADER_BYTES + RECORD, RECORD);
        System.arraycopy(sealed, HEADER_BYTES + RECORD, swapped, HEADER_BYTES, RECORD);
        assertThrows(CorruptedContentException.class, () -> decrypt(store, object, swapped, 1));
    }

    @Test
    void detectsTruncationEvenOnASegmentBoundary() throws Exception {
        var store = store();
        byte[] sealed = encrypt(store, object, plain(2 * SEGMENT_BYTES + 100));
        for (int length : new int[] {0, HEADER_BYTES - 1, HEADER_BYTES, HEADER_BYTES + RECORD,
                HEADER_BYTES + 2 * RECORD, sealed.length - 1}) {
            byte[] truncated = Arrays.copyOf(sealed, length);
            assertThrows(CorruptedContentException.class, () -> decrypt(store, object, truncated, 1), "longueur " + length);
        }
        byte[] extended = Arrays.copyOf(sealed, sealed.length + 1);
        assertThrows(CorruptedContentException.class, () -> decrypt(store, object, extended, 1));
    }

    @Test
    void aFileMovedToAnotherObjectCannotBeRead() throws Exception {
        var store = store();
        byte[] sealed = encrypt(store, object, plain(1000));
        for (var other : new ObjectId[] {
                new ObjectId(UUID.randomUUID(), object.datasetId(), object.versionId()),
                new ObjectId(object.organizationId(), UUID.randomUUID(), object.versionId()),
                new ObjectId(object.organizationId(), object.datasetId(), UUID.randomUUID())}) {
            assertThrows(CorruptedContentException.class, () -> decrypt(store, other, sealed, 1));
        }
    }

    @Test
    void rotationEncryptsWithTheNewestKeyAndStillReadsOldFiles() throws Exception {
        var store = store();
        byte[] old = encrypt(store, object, plain(500));
        ImportFixtures.keys(keyDir, 2);
        byte[] recent = encrypt(store, object, plain(500));
        assertEquals(1, ByteBuffer.wrap(old, MAGIC.length + 5, 4).getInt());
        assertEquals(2, ByteBuffer.wrap(recent, MAGIC.length + 5, 4).getInt());
        assertArrayEquals(plain(500), decrypt(store, object, old, 1));
        assertArrayEquals(plain(500), decrypt(store, object, recent, 2));
        // La version attendue vient de la base : un en-tête qui en annonce une autre est refusé.
        assertThrows(CorruptedContentException.class, () -> decrypt(store, object, old, 2));
    }

    @Test
    void storageNamesAreNeverPaths() throws Exception {
        var store = store();
        for (var name : new String[] {"../x.ttseg", "a/b.ttseg", UUID.randomUUID() + ".csv", "", null,
                UUID.randomUUID().toString().toUpperCase() + ".ttseg"}) {
            assertThrows(IllegalArgumentException.class, () -> store.resolve(name), name);
        }
        assertEquals(dataDir, store.resolve(UUID.randomUUID() + ".ttseg").getParent());
    }

    @Test
    void publishesTheTemporaryFileUnderItsFinalName() throws Exception {
        var store = store();
        var temporary = store.newTemporaryFile();
        assertEquals(dataDir, temporary.getParent(), "même répertoire : renommage atomique");
        String name = UUID.randomUUID() + ".ttseg";
        var published = store.publish(temporary, name);
        assertEquals(store.resolve(name), published);
        assertFalse(java.nio.file.Files.exists(temporary));
        var again = store.newTemporaryFile();
        assertThrows(java.io.IOException.class, () -> store.publish(again, name), "jamais d'écrasement");
    }

    @Test
    void keysMustBeAes256AndProtectedByAPassword() throws Exception {
        assertThrows(java.nio.file.NoSuchFileException.class, () -> new DatasetKeys(keyDir, "x"::toCharArray).current());
        ImportFixtures.keys(keyDir, 1);
        assertThrows(GeneralSecurityException.class, () -> new DatasetKeys(keyDir, () -> new char[0]).current());
        assertThrows(java.io.IOException.class, () -> new DatasetKeys(keyDir, "faux"::toCharArray).current());
        assertThrows(IllegalArgumentException.class, () -> new DatasetKeys(Path.of("relatif"), "x"::toCharArray));

        // Une clé AES-128 sous un alias valide est refusée.
        var store = java.security.KeyStore.getInstance("PKCS12");
        var file = keyDir.resolve(DatasetKeys.FILE_NAME);
        try (var in = java.nio.file.Files.newInputStream(file)) {
            store.load(in, ImportFixtures.PASSWORD);
        }
        var generator = javax.crypto.KeyGenerator.getInstance("AES");
        generator.init(128);
        store.setEntry("tt-datasets-v3", new java.security.KeyStore.SecretKeyEntry(generator.generateKey()),
                new java.security.KeyStore.PasswordProtection(ImportFixtures.PASSWORD));
        try (var out = java.nio.file.Files.newOutputStream(file)) {
            store.store(out, ImportFixtures.PASSWORD);
        }
        var keys = new DatasetKeys(keyDir, ImportFixtures.PASSWORD::clone);
        assertThrows(GeneralSecurityException.class, keys::current);
        assertEquals(32, keys.version(1).getEncoded().length);
        assertFalse(keys.toString().contains("key="), "aucune clé dans toString");
    }
}
