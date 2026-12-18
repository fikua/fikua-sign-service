package com.fikua.dss.keys;

import com.fikua.dss.support.SoftHsm;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;

import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@EnabledIf("com.fikua.dss.support.SoftHsm#available")
class Pkcs11KeyStoreTest {

    private static Pkcs11KeyStore keys;

    @BeforeAll
    static void token() {
        keys = open();
    }

    private static Pkcs11KeyStore open() {
        return new Pkcs11KeyStore(SoftHsm.library().orElseThrow(), 0, SoftHsm.PIN.toCharArray());
    }

    private static String id() {
        return "test-" + UUID.randomUUID();
    }

    private static byte[] digest() throws Exception {
        return MessageDigest.getInstance("SHA-256").digest("data".getBytes());
    }

    private static boolean verifies(PublicKey key, byte[] signature) throws Exception {
        var verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(key);
        verifier.update("data".getBytes());
        return verifier.verify(signature);
    }

    @Test
    void generatesAKeyThatSignsAndIsFoundAfterARestart() throws Exception {
        var id = id();
        var publicKey = keys.generate(id);

        assertEquals("EC", publicKey.getAlgorithm());
        assertTrue(verifies(publicKey, keys.sign(id, digest())));
        var restarted = open();
        assertArrayEquals(publicKey.getEncoded(), restarted.publicKey(id).getEncoded());
        assertTrue(verifies(publicKey, restarted.sign(id, digest())));
    }

    @Test
    void theKeyCannotLeaveTheToken() throws Exception {
        var id = id();
        keys.generate(id);

        assertNull(privateKeyAsAnyCallerReadsIt(id).getEncoded(), "a sensitive key has no encoding");
    }

    @Test
    void destroyRemovesTheKeyForEver() throws Exception {
        var id = id();
        keys.generate(id);
        keys.destroy(id);

        var digest = digest();
        assertFalse(keys.contains(id));
        assertThrows(IllegalStateException.class, () -> keys.sign(id, digest));
        assertThrows(IllegalStateException.class, () -> keys.publicKey(id));
        keys.destroy(id);   // nothing left: does nothing
    }

    @Test
    void aKeyLeftByAFailedCreationIsReplaced() throws Exception {
        var id = id();
        var first = keys.generate(id);
        var second = keys.generate(id);

        assertFalse(Arrays.equals(first.getEncoded(), second.getEncoded()));
        assertTrue(verifies(second, keys.sign(id, digest())));
    }

    @Test
    void manyKeysLiveTogetherAndOneCanBeDestroyedAndCreatedAgain() throws Exception {
        var first = id();
        var second = id();
        var firstKey = keys.generate(first);
        keys.generate(second);

        keys.destroy(second);
        var again = keys.generate(second);

        assertTrue(verifies(again, keys.sign(second, digest())));
        assertTrue(verifies(firstKey, keys.sign(first, digest())));
        assertTrue(verifies(again, open().sign(second, digest())));
    }

    @Test
    void importsAKeyForTheMigration() throws Exception {
        var id = id();
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        var pair = generator.generateKeyPair();

        keys.importKey(id, pair.getPrivate(), pair.getPublic());

        assertArrayEquals(pair.getPublic().getEncoded(), keys.publicKey(id).getEncoded());
        assertTrue(verifies(pair.getPublic(), keys.sign(id, digest())));
        assertNull(privateKeyAsAnyCallerReadsIt(id).getEncoded(), "imported as sensitive");
    }

    @Test
    void signsOnlyADigest() {
        var id = id();
        keys.generate(id);
        assertThrows(IllegalArgumentException.class, () -> keys.sign(id, new byte[20]));
    }

    /** With a key store of its own, as any other program with the PIN could. */
    private static Key privateKeyAsAnyCallerReadsIt(String id) throws Exception {
        var provider = Security.getProvider("SunPKCS11").configure("--name = Reader\nlibrary = "
                + SoftHsm.library().orElseThrow() + "\nslotListIndex = 0\n");
        var token = KeyStore.getInstance("PKCS11", provider);
        token.load(null, SoftHsm.PIN.toCharArray());
        var key = token.getKey(id, null);
        assertNotNull(key);
        return key;
    }
}
