package com.fikua.dss.keys;

import com.fikua.dss.support.SoftHsm;
import com.fikua.dss.users.ManagedCredentials;
import com.fikua.dss.users.ManagedUser;
import com.fikua.dss.users.ManagedUser.Environment;
import com.fikua.dss.users.ManagedUsers;
import com.fikua.dss.users.Postgres;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.transaction.support.TransactionTemplate;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@EnabledIf("com.fikua.dss.support.SoftHsm#available")
class KeyMigrationTest {

    private static final String SCHEMA = "key_migration_test";

    private final Pkcs11KeyStore token = new Pkcs11KeyStore(SoftHsm.library().orElseThrow(), 0, SoftHsm.PIN.toCharArray());
    private EncryptedDbKeyStore database;
    private String a;
    private String b;

    @BeforeEach
    void setUp() {
        var dataSource = new DriverManagerDataSource(
                Postgres.url(SCHEMA), Postgres.SERVER.getUsername(), Postgres.SERVER.getPassword());
        var flyway = Flyway.configure().dataSource(dataSource).schemas(SCHEMA).cleanDisabled(false).load();
        flyway.clean();
        flyway.migrate();
        var jdbc = JdbcClient.create(dataSource);
        var users = new ManagedUsers(jdbc, Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(), Clock.systemUTC());
        database = new EncryptedDbKeyStore(jdbc, new MasterKeys(MasterKeysTest.key(3), null));
        var credentials = new ManagedCredentials(users, database,
                new CredentialCertificates(database, List.of(), Clock.systemUTC()),
                new TransactionTemplate(new DataSourceTransactionManager(dataSource)), _ -> false);
        users.create(new ManagedUser("altia-dev", "Altia", Environment.DEV, "", true));
        // Ids of their own: the token is shared by every test of the run.
        a = "mig-" + UUID.randomUUID();
        b = "mig-" + UUID.randomUUID();
        credentials.create(a, "altia-dev", "secret");
        credentials.create(b, "altia-dev", "secret");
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
    void movesEveryKeyWithItsPublicKeyAndEmptiesTheDatabase() throws Exception {
        var publicA = database.publicKey(a);
        var publicB = database.publicKey(b);

        var moved = new KeyMigration(database, token).run();

        assertEquals(2, moved.size());
        assertTrue(moved.stream().allMatch(KeyMigration.Moved::imported));
        assertEquals(List.of(), database.ids());
        assertTrue(verifies(publicA, token.sign(a, digest())));
        assertTrue(verifies(publicB, token.sign(b, digest())));
    }

    @Test
    void runsAgainAfterAFailureBetweenImportAndDelete() throws Exception {
        var publicA = database.publicKey(a);
        // As if the last run stopped after importing a: it is in both stores.
        token.importKey(a, database.privateKey(a), publicA);

        var moved = new KeyMigration(database, token).run();

        assertEquals(Set.of(new KeyMigration.Moved(a, false), new KeyMigration.Moved(b, true)), Set.copyOf(moved));
        assertEquals(List.of(), database.ids());
        assertTrue(verifies(publicA, token.sign(a, digest())));
    }

    @Test
    void anotherKeyInTheTokenStopsItAndDeletesNothing() throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        var other = generator.generateKeyPair();
        token.importKey(a, other.getPrivate(), other.getPublic());

        var migration = new KeyMigration(database, token);

        assertThrows(IllegalStateException.class, migration::run);
        assertTrue(database.ids().contains(a), "the database keeps the key the token does not match");
    }
}
