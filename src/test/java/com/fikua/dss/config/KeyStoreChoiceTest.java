package com.fikua.dss.config;

import com.fikua.dss.keys.CredentialKeyStore;
import com.fikua.dss.keys.EncryptedDbKeyStore;
import com.fikua.dss.keys.KeyMigrationCommand;
import com.fikua.dss.keys.Pkcs11KeyStore;
import com.fikua.dss.support.SoftHsm;
import com.fikua.dss.users.ManagedCredentials;
import com.fikua.dss.users.ManagedUser;
import com.fikua.dss.users.ManagedUser.Environment;
import com.fikua.dss.users.Postgres;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

/** Which key store the service starts with (fikua-docs ADR 0023). */
@EnabledIf("com.fikua.dss.support.SoftHsm#available")
class KeyStoreChoiceTest {

    private static final String SCHEMA = "key_store_choice_test";
    private static final String MASTER_KEY = Base64.getEncoder().encodeToString(new byte[32]);

    @EnableConfigurationProperties(DssProperties.class)
    static class Configuration {}

    private ApplicationContextRunner runner;

    @BeforeEach
    void setUp() {
        var jdbc = JdbcClient.create(new DriverManagerDataSource(Postgres.SERVER.getJdbcUrl(),
                Postgres.SERVER.getUsername(), Postgres.SERVER.getPassword()));
        jdbc.sql("drop schema if exists " + SCHEMA + " cascade").update();
        jdbc.sql("create schema " + SCHEMA).update();
        runner = new ApplicationContextRunner()
                .withUserConfiguration(Configuration.class, DatabaseConfig.class)
                .withPropertyValues(
                        "dss.database.url=" + Postgres.url(SCHEMA),
                        "dss.database.username=" + Postgres.SERVER.getUsername(),
                        "dss.database.password=" + Postgres.SERVER.getPassword());
    }

    private String[] token() {
        return new String[]{"dss.keys.pkcs11.library=" + SoftHsm.library().orElseThrow(),
                "dss.keys.pkcs11.pin=" + SoftHsm.PIN};
    }

    @Test
    void theDatabaseWithOnlyTheMasterKey() {
        runner.withPropertyValues("dss.keys.master-key=" + MASTER_KEY).run(context -> {
            assertThat(context).hasSingleBean(CredentialKeyStore.class);
            assertThat(context.getBean(CredentialKeyStore.class)).isInstanceOf(EncryptedDbKeyStore.class);
            assertThat(context).hasSingleBean(ManagedCredentials.class);
        });
    }

    @Test
    void theTokenWhenItsLibraryIsSet() {
        runner.withPropertyValues(token()).run(context -> {
            assertThat(context).hasSingleBean(CredentialKeyStore.class);
            assertThat(context.getBean(CredentialKeyStore.class)).isInstanceOf(Pkcs11KeyStore.class);
            assertThat(context).hasSingleBean(ManagedCredentials.class);
        });
    }

    @Test
    void theTokenRefusesToStartWhileKeysAreInTheDatabase() {
        var key = "dss.keys.master-key=" + MASTER_KEY;
        runner.withPropertyValues(key).run(context ->
                context.getBean(ManagedCredentials.class).createWithUser(
                        new ManagedUser("altia-dev", "Altia", Environment.DEV, "", true),
                        "altia-dev-001", "secret"));

        runner.withPropertyValues(token()).run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause().hasMessageContaining(KeyMigrationCommand.NAME);
        });
        // The move itself starts with both.
        runner.withPropertyValues(token()).withPropertyValues(key, "dss.command=" + KeyMigrationCommand.NAME)
                .run(context -> assertThat(context).hasSingleBean(KeyMigrationCommand.class));
    }

    @Test
    void aTokenWithoutPinDoesNotStart() {
        runner.withPropertyValues("dss.keys.pkcs11.library=" + SoftHsm.library().orElseThrow())
                .run(context -> assertThat(context).hasFailed());
    }
}
