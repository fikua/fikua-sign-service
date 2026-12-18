package com.fikua.dss.keys;

import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The keys in a PKCS#11 token (SoftHSM2 today, an HSM later), through the
 * JDK's SunPKCS11 provider (fikua-docs ADR 0023). A key is generated in the
 * token as sensitive and not extractable, and only signs there.
 *
 * <p>SunPKCS11 finds a private key again only through a certificate with the
 * same CKA_ID. Each key is stored under the credential id with a placeholder
 * certificate, self-signed in the token: it only names the key. The
 * credential's real certificate stays in the database. The public key is a
 * session object, so destroying a credential leaves nothing in the token.
 *
 * <p>One instance per token in a process: it keeps a map of the token's
 * entries and is the only one that changes them.
 */
public class Pkcs11KeyStore implements CredentialKeyStore {

    private static final int SHA256_BYTES = 32;
    private static final String SIGNATURE = "NONEwithECDSA";
    private static final int SERIAL_BITS = 127;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Provider provider;
    private final KeyStore token;
    private final Map<String, PrivateKey> cache = new ConcurrentHashMap<>();

    /**
     * @param library       the PKCS#11 library, e.g. /usr/lib/softhsm/libsofthsm2.so
     * @param slotListIndex the token's position in the library's slot list
     * @param pin           the token's user PIN
     */
    public Pkcs11KeyStore(String library, int slotListIndex, char[] pin) {
        provider = Security.getProvider("SunPKCS11").configure(config(library, slotListIndex));
        try {
            token = KeyStore.getInstance("PKCS11", provider);
            token.load(null, pin);
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException("Failed to open the PKCS#11 token", e);
        }
    }

    // Private keys stay in the token, sensitive and never extractable, whether
    // generated or imported (the one-time migration). Public keys only live in
    // the session.
    private static String config(String library, int slotListIndex) {
        return """
                --name = FikuaSign
                library = %s
                slotListIndex = %d
                attributes(*, CKO_PRIVATE_KEY, *) = {
                  CKA_TOKEN = true
                  CKA_PRIVATE = true
                  CKA_SENSITIVE = true
                  CKA_EXTRACTABLE = false
                }
                attributes(generate, CKO_PUBLIC_KEY, *) = {
                  CKA_TOKEN = false
                }
                """.formatted(library, slotListIndex);
    }

    @Override
    public synchronized PublicKey generate(String credentialId) {
        // The credential is new in the database: a key with its id is one left
        // by a creation that did not finish.
        destroy(credentialId);
        try {
            var generator = KeyPairGenerator.getInstance("EC", provider);
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            var pair = generator.generateKeyPair();
            store(credentialId, pair.getPrivate(), pair.getPublic(), new TokenSigner(pair.getPrivate()));
            return pair.getPublic();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to create a key", e);
        }
    }

    /**
     * Only for the one-time migration from the database (ADR 0023 §3): imports
     * a key created outside the token, as sensitive and not extractable.
     */
    synchronized void importKey(String credentialId, PrivateKey privateKey, PublicKey publicKey) {
        try {
            store(credentialId, privateKey, publicKey, new SoftwareSigner(privateKey));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to import a key", e);
        }
    }

    synchronized boolean contains(String credentialId) {
        try {
            return token.isKeyEntry(credentialId);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to read the PKCS#11 token", e);
        }
    }

    @Override
    public byte[] sign(String credentialId, byte[] digest) {
        if (digest.length != SHA256_BYTES) {
            throw new IllegalArgumentException("Not a SHA-256 digest");
        }
        try {
            var signature = Signature.getInstance(SIGNATURE, provider);
            signature.initSign(privateKey(credentialId));
            signature.update(digest);
            return signature.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign", e);
        }
    }

    @Override
    public synchronized PublicKey publicKey(String credentialId) {
        try {
            var certificate = token.getCertificate(credentialId);
            if (certificate == null) {
                throw new IllegalStateException("No key for " + credentialId);
            }
            return certificate.getPublicKey();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to read the PKCS#11 token", e);
        }
    }

    @Override
    public synchronized void destroy(String credentialId) {
        cache.remove(credentialId);
        try {
            if (token.containsAlias(credentialId)) {
                token.deleteEntry(credentialId);
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to destroy a key", e);
        }
    }

    /** The token's handle of the key: the key itself stays in the token. */
    private PrivateKey privateKey(String credentialId) throws GeneralSecurityException {
        var cached = cache.get(credentialId);
        if (cached != null) {
            return cached;
        }
        synchronized (this) {
            if (!(token.getKey(credentialId, null) instanceof PrivateKey key)) {
                throw new IllegalStateException("No key for " + credentialId);
            }
            cache.put(credentialId, key);
            return key;
        }
    }

    private void store(String credentialId, PrivateKey privateKey, PublicKey publicKey, ContentSigner signer)
            throws GeneralSecurityException {
        token.setKeyEntry(credentialId, privateKey, null, new Certificate[]{placeholder(credentialId, publicKey, signer)});
        cache.remove(credentialId);
    }

    /**
     * Names the key in the token. Nobody trusts it, and it never leaves the
     * token. Its name is the credential's: SunPKCS11 keeps, when it deletes an
     * entry, a certificate whose subject issued another certificate, so two
     * placeholders with the same name would leave one behind.
     */
    private static X509Certificate placeholder(String credentialId, PublicKey publicKey, ContentSigner signer)
            throws GeneralSecurityException {
        var name = new X500NameBuilder(BCStyle.INSTANCE)
                .addRDN(BCStyle.CN, "Fikua Sign key placeholder")
                .addRDN(BCStyle.OU, credentialId).build();
        var from = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        var serial = new BigInteger(SERIAL_BITS, RANDOM).setBit(0);
        var builder = new JcaX509v3CertificateBuilder(name, serial, Date.from(from),
                Date.from(from.plus(36_500, ChronoUnit.DAYS)), name, publicKey);
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    /** SHA-256 here, ECDSA on the digest in the token: SoftHSM does not sign in parts. */
    private abstract static class DigestSigner implements ContentSigner {
        private final ByteArrayOutputStream content = new ByteArrayOutputStream();

        @Override
        public AlgorithmIdentifier getAlgorithmIdentifier() {
            return new DefaultSignatureAlgorithmIdentifierFinder().find("SHA256withECDSA");
        }

        @Override
        public OutputStream getOutputStream() {
            return content;
        }

        @Override
        public byte[] getSignature() {
            try {
                var signature = signature();
                signature.update(MessageDigest.getInstance("SHA-256").digest(content.toByteArray()));
                return signature.sign();
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }

        abstract Signature signature() throws GeneralSecurityException;
    }

    private final class TokenSigner extends DigestSigner {
        private final PrivateKey key;

        TokenSigner(PrivateKey key) {
            this.key = key;
        }

        @Override
        Signature signature() throws GeneralSecurityException {
            var signature = Signature.getInstance(SIGNATURE, provider);
            signature.initSign(key);
            return signature;
        }
    }

    private static final class SoftwareSigner extends DigestSigner {
        private final PrivateKey key;

        SoftwareSigner(PrivateKey key) {
            this.key = key;
        }

        @Override
        Signature signature() throws GeneralSecurityException {
            var signature = Signature.getInstance(SIGNATURE);
            signature.initSign(key);
            return signature;
        }
    }
}
