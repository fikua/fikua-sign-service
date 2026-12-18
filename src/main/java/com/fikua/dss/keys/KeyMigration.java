package com.fikua.dss.keys;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The one-time move of the keys from the database to the PKCS#11 token
 * (fikua-docs ADR 0023 §3 and §7), with the service stopped. For each key:
 * import it, check that the token has the same public key, sign a test value
 * and verify it, then delete it from the database. A key already in the token
 * with the same public key is only deleted from the database, so the move can
 * run again after a failure.
 */
public final class KeyMigration {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final EncryptedDbKeyStore from;
    private final Pkcs11KeyStore to;

    public KeyMigration(EncryptedDbKeyStore from, Pkcs11KeyStore to) {
        this.from = from;
        this.to = to;
    }

    /** What happened to one key. */
    public record Moved(String credentialId, boolean imported) {}

    /** Stops at the first key that fails its checks; the keys moved before stay moved. */
    public List<Moved> run() {
        var moved = new ArrayList<Moved>();
        for (var id : from.ids()) {
            var publicKey = from.publicKey(id);
            var imported = false;
            if (!to.contains(id)) {
                to.importKey(id, from.privateKey(id), publicKey);
                imported = true;
            }
            check(id, publicKey);
            from.destroy(id);
            moved.add(new Moved(id, imported));
        }
        return moved;
    }

    private void check(String id, PublicKey expected) {
        if (!Arrays.equals(to.publicKey(id).getEncoded(), expected.getEncoded())) {
            throw new IllegalStateException("The token has another key for " + id + "; nothing deleted for it");
        }
        try {
            var digest = new byte[32];
            RANDOM.nextBytes(digest);
            digest = MessageDigest.getInstance("SHA-256").digest(digest);
            var verifier = Signature.getInstance("NONEwithECDSA");
            verifier.initVerify(expected);
            verifier.update(digest);
            if (!verifier.verify(to.sign(id, digest))) {
                throw new IllegalStateException("The token's key for " + id + " does not sign; nothing deleted for it");
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to check the key of " + id, e);
        }
    }
}
