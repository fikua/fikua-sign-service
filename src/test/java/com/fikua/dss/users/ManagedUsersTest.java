package com.fikua.dss.users;

import com.fikua.dss.users.ManagedCredential.Status;
import com.fikua.dss.users.ManagedUser.Environment;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ManagedUsersTest {

    private static final String SCHEMA = "managed_users_test";

    private final MovingClock clock = new MovingClock();
    private JdbcClient jdbc;
    private ManagedUsers users;

    @BeforeEach
    void setUp() {
        var dataSource = new DriverManagerDataSource(
                Postgres.url(SCHEMA), Postgres.SERVER.getUsername(), Postgres.SERVER.getPassword());
        var flyway = Flyway.configure().dataSource(dataSource).schemas(SCHEMA).cleanDisabled(false).load();
        flyway.clean();
        flyway.migrate();
        jdbc = JdbcClient.create(dataSource);
        users = new ManagedUsers(jdbc, Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(), clock);
        users.create(new ManagedUser("acme-dev", "Acme", Environment.DEV, "Issuer", true));
    }

    private void activate(String id) {
        jdbc.sql("update dss_credential set status = 'active' where id = :id").param("id", id).update();
    }

    @Test
    void aUserIsReadAsItWasCreated() {
        assertEquals(new ManagedUser("acme-dev", "Acme", Environment.DEV, "Issuer", true),
                users.user("acme-dev").orElseThrow());
        assertTrue(users.user("nobody").isEmpty());
        assertEquals(1, users.users().size());
    }

    @Test
    void aClientIdIsUniqueAndWellFormed() {
        var again = new ManagedUser("acme-dev", "Other", Environment.STG, "", true);
        var malformed = new ManagedUser("Acme Dev", "Acme", Environment.DEV, "", true);
        assertThrows(DataIntegrityViolationException.class, () -> users.create(again));
        assertThrows(DataIntegrityViolationException.class, () -> users.create(malformed));
    }

    @Test
    void aUserIsDeactivatedAndActivated() {
        assertTrue(users.setActive("acme-dev", false));
        assertFalse(users.user("acme-dev").orElseThrow().active());
        assertTrue(users.setActive("acme-dev", true));
        assertTrue(users.user("acme-dev").orElseThrow().active());
        assertFalse(users.setActive("nobody", false));
    }

    @Test
    void aNewCredentialIsPendingAndItsPasswordDoesNotWorkYet() {
        users.createCredential("acme-dev-002", "acme-dev", "secret");
        assertEquals(Status.PENDING, users.credentials("acme-dev").getFirst().status());
        assertFalse(users.passwordMatches("acme-dev-002", "secret"));
    }

    @Test
    void aCredentialNeedsAUserAndAnIdOfItsOwn() {
        users.createCredential("acme-dev-002", "acme-dev", "secret");
        assertThrows(DataIntegrityViolationException.class,
                () -> users.createCredential("acme-dev-002", "acme-dev", "secret"));
        assertThrows(DataIntegrityViolationException.class,
                () -> users.createCredential("acme-dev-003", "nobody", "secret"));
    }

    @Test
    void onlyTheHashOfThePasswordIsKept() {
        users.createCredential("acme-dev-002", "acme-dev", "a-very-secret-password");
        users.rotatePassword("acme-dev-002", "another-secret-password", Duration.ofHours(1));
        var row = jdbc.sql("select row_to_json(c)::text from dss_credential c").query(String.class).single();
        assertFalse(row.contains("secret-password"), row);
        assertTrue(row.contains("$argon2id$"), row);
    }

    @Test
    void thePasswordIsCompared() {
        users.createCredential("acme-dev-002", "acme-dev", "secret");
        activate("acme-dev-002");
        assertTrue(users.passwordMatches("acme-dev-002", "secret"));
        assertFalse(users.passwordMatches("acme-dev-002", "other"));
        assertFalse(users.passwordMatches("acme-dev-002", null));
        assertFalse(users.passwordMatches("nope", "secret"));
    }

    @Test
    void theOldPasswordWorksUntilTheOverlapEnds() {
        users.createCredential("acme-dev-002", "acme-dev", "old");
        activate("acme-dev-002");
        assertTrue(users.rotatePassword("acme-dev-002", "new", Duration.ofHours(24)));
        assertTrue(users.passwordMatches("acme-dev-002", "old"));
        assertTrue(users.passwordMatches("acme-dev-002", "new"));

        clock.now = clock.now.plus(Duration.ofHours(25));
        assertFalse(users.passwordMatches("acme-dev-002", "old"));
        assertTrue(users.passwordMatches("acme-dev-002", "new"));
    }

    @Test
    void withoutOverlapTheOldPasswordStopsAtOnce() {
        users.createCredential("acme-dev-002", "acme-dev", "old");
        activate("acme-dev-002");
        users.rotatePassword("acme-dev-002", "newer", Duration.ofHours(24));
        users.rotatePassword("acme-dev-002", "newest", Duration.ZERO);
        assertFalse(users.passwordMatches("acme-dev-002", "old"));
        assertFalse(users.passwordMatches("acme-dev-002", "newer"));
        assertTrue(users.passwordMatches("acme-dev-002", "newest"));
        assertThrows(IllegalArgumentException.class,
                () -> users.rotatePassword("acme-dev-002", "x", Duration.ofSeconds(-1)));
    }

    @Test
    void aRevokedCredentialIsFinal() {
        users.createCredential("acme-dev-002", "acme-dev", "secret");
        activate("acme-dev-002");
        assertTrue(users.revoke("acme-dev-002"));
        assertFalse(users.passwordMatches("acme-dev-002", "secret"));
        assertFalse(users.rotatePassword("acme-dev-002", "again", Duration.ZERO));
        assertFalse(users.revoke("acme-dev-002"));
        assertEquals(Status.REVOKED, users.credentials("acme-dev").getFirst().status());
    }

    private static final class MovingClock extends Clock {
        private Instant now = Instant.parse("2026-11-25T10:00:00Z");

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
