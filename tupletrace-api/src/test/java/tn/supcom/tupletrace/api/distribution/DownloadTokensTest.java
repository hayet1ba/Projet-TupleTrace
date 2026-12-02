package tn.supcom.tupletrace.api.distribution;

import org.junit.jupiter.api.Test;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashSet;

import static org.junit.jupiter.api.Assertions.*;

/** Jetons de lien : 256 bits aléatoires, base64url canonique, seul le SHA-256 est gardé. */
class DownloadTokensTest {

    @Test
    void issuedTokensAreDistinctCanonicalAndHashedFromTheirRawBytes() throws Exception {
        var seen = new HashSet<String>();
        for (int i = 0; i < 1_000; i++) {
            var token = DownloadTokens.issue();
            assertEquals(43, token.text().length());
            assertTrue(seen.add(token.text()));
            var raw = Base64.getUrlDecoder().decode(token.text());
            assertEquals(32, raw.length);
            assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(raw), token.sha256());
            assertArrayEquals(token.sha256(), DownloadTokens.hashOf(token.text()).orElseThrow());
            assertEquals("DownloadToken[****]", token.toString());
        }
    }

    @Test
    void malformedTokensAreRejected() {
        var valid = DownloadTokens.issue().text();
        for (var invalid : new String[] {null, "", " ", valid.substring(1), valid + "A", valid + "=",
                valid.substring(0, 42) + "+", valid.substring(0, 42) + "/", " " + valid.substring(1),
                valid.substring(0, 20) + "." + valid.substring(21)}) {
            assertTrue(DownloadTokens.hashOf(invalid).isEmpty(), String.valueOf(invalid));
        }
    }

    /** 43 caractères portent 258 bits : les 2 bits de trop du dernier caractère doivent être nuls. */
    @Test
    void aNonCanonicalLastCharacterIsRejected() {
        var alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        var valid = DownloadTokens.issue().text();
        int last = alphabet.indexOf(valid.charAt(42));
        assertEquals(0, last & 3, "écriture canonique");
        var variant = valid.substring(0, 42) + alphabet.charAt(last | 1);
        assertTrue(DownloadTokens.hashOf(variant).isEmpty());
    }
}
