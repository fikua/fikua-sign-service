package com.fikua.dss.config;

import com.fikua.dss.keys.CredentialCertificates;
import com.fikua.dss.keys.CredentialKeyStore;
import com.fikua.dss.keys.EncryptedDbKeyStore;
import com.fikua.dss.keys.KeyMigration;
import com.fikua.dss.keys.KeyMigrationCommand;
import com.fikua.dss.keys.Pkcs11KeyStore;
import com.fikua.dss.keys.MasterKeys;
import com.fikua.dss.users.ListSignerCommand;
import com.fikua.dss.users.ListSigners;
import com.fikua.dss.users.ManagedCredentials;
import com.fikua.dss.users.ManagedUsers;
import com.zaxxer.hikari.HikariDataSource;
import org.flywaydb.core.Flyway;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.DependsOn;
import org.springframework.context.annotation.Primary;
import org.springframework.core.env.Environment;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.support.TransactionTemplate;

import javax.sql.DataSource;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.util.List;

/**
 * The database of users and credentials, only when {@code dss.database.url} is
 * set. Without it the service has the users of its configuration and nothing else.
 */
@Configuration
@ConditionalOnProperty("dss.database.url")
@EnableConfigurationProperties({DatabaseConfig.DatabaseProperties.class, DatabaseConfig.KeysProperties.class})
public class DatabaseConfig {

    private static final Logger log = LoggerFactory.getLogger(DatabaseConfig.class);

    @ConfigurationProperties(prefix = "dss.database")
    public record DatabaseProperties(String url, String username, String password, @DefaultValue("5") int poolSize) {}

    /**
     * The key store: a PKCS#11 token when {@code pkcs11.library} is set (fikua-docs
     * ADR 0023), otherwise the database with the master key. And the CAs whose
     * certificates are installed (PEM files).
     */
    @ConfigurationProperties(prefix = "dss.keys")
    public record KeysProperties(String masterKey, String previousMasterKey, List<String> acceptedCas,
                                 Pkcs11 pkcs11) {}

    /** @param slotListIndex the token's position in the library's slot list */
    public record Pkcs11(String library, @DefaultValue("0") int slotListIndex, String pin) {}

    // Conditions on the key store; an empty variable counts as unset. They read
    // the environment, so the master key is never part of an expression.
    private static final String TOKEN = "!(environment.getProperty('dss.keys.pkcs11.library') ?: '').isEmpty()";
    private static final String MASTER_KEY = "!(environment.getProperty('dss.keys.master-key') ?: '').isEmpty()";
    private static final String DATABASE_KEY_STORE = "!(" + TOKEN + ") and " + MASTER_KEY;
    private static final String ANY_KEY_STORE = TOKEN + " or " + MASTER_KEY;

    @Bean(destroyMethod = "close")
    HikariDataSource dataSource(DatabaseProperties properties) {
        var dataSource = new HikariDataSource();
        dataSource.setJdbcUrl(properties.url());
        dataSource.setUsername(properties.username());
        dataSource.setPassword(properties.password());
        dataSource.setMaximumPoolSize(properties.poolSize());
        // A request waits this long at most for the database, then answers 503.
        dataSource.setConnectionTimeout(3_000);
        return dataSource;
    }

    /** Migrated before anything reads it. */
    @Bean
    ManagedUsers managedUsers(DataSource dataSource, PasswordEncoder passwordEncoder) {
        Flyway.configure().dataSource(dataSource).load().migrate();
        return new ManagedUsers(JdbcClient.create(dataSource), passwordEncoder, Clock.systemUTC());
    }

    /** The keys in a PKCS#11 token. */
    @Bean
    @DependsOn("managedUsers")
    // The two stores are never there together; @Primary only says so to the reader and to Sonar.
    @Primary
    @ConditionalOnExpression(TOKEN)
    Pkcs11KeyStore pkcs11KeyStore(KeysProperties properties, DataSource dataSource, Environment environment) {
        var pkcs11 = properties.pkcs11();
        if (pkcs11.pin() == null || pkcs11.pin().isBlank()) {
            throw new IllegalStateException("dss.keys.pkcs11.pin is required with dss.keys.pkcs11.library");
        }
        // Keys still in the database would not sign: they move first.
        if (!KeyMigrationCommand.NAME.equals(environment.getProperty("dss.command"))) {
            var left = JdbcClient.create(dataSource).sql("select count(*) from dss_credential_key")
                    .query(Long.class).single();
            if (left > 0) {
                throw new IllegalStateException(left + " keys are still in the database: run "
                        + KeyMigrationCommand.NAME + " before starting with the PKCS#11 token");
            }
        }
        return new Pkcs11KeyStore(pkcs11.library(), pkcs11.slotListIndex(), pkcs11.pin().toCharArray());
    }

    /** Until the keys move to the token. After managedUsers, which migrates the database. */
    @Bean
    @DependsOn("managedUsers")
    @ConditionalOnExpression(DATABASE_KEY_STORE)
    CredentialKeyStore credentialKeyStore(DataSource dataSource, KeysProperties properties) {
        var store = databaseKeyStore(dataSource, properties);
        var rewrapped = store.rewrap();
        if (rewrapped > 0) {
            log.atInfo().setMessage("keys encrypted again with the current master key")
                    .addKeyValue("keys", rewrapped).log();
        }
        return store;
    }

    private static EncryptedDbKeyStore databaseKeyStore(DataSource dataSource, KeysProperties properties) {
        return new EncryptedDbKeyStore(JdbcClient.create(dataSource),
                new MasterKeys(properties.masterKey(), properties.previousMasterKey()));
    }

    /** Only while the operator moves the keys to the token: it needs both stores. */
    // To the operator's terminal and not to a log, as the list signer's command.
    @SuppressWarnings("java:S106")
    @Bean
    @ConditionalOnProperty(name = "dss.command", havingValue = KeyMigrationCommand.NAME)
    KeyMigrationCommand keyMigrationCommand(DataSource dataSource, KeysProperties properties,
                                            Pkcs11KeyStore token) {
        if (properties.masterKey() == null || properties.masterKey().isBlank()) {
            throw new IllegalStateException("The move needs dss.keys.master-key to read the database's keys");
        }
        return new KeyMigrationCommand(new KeyMigration(databaseKeyStore(dataSource, properties), token), System.out);
    }

    @Bean
    @ConditionalOnExpression(ANY_KEY_STORE)
    ManagedCredentials managedCredentials(ManagedUsers users, CredentialKeyStore keys, KeysProperties properties,
                                          DataSource dataSource, DssProperties configuration) {
        var transaction = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        return new ManagedCredentials(users, keys,
                new CredentialCertificates(keys, acceptedCas(properties), Clock.systemUTC()), transaction,
                id -> isConfigured(configuration, id));
    }

    /** Only while the operator's command runs: the service never has it. */
    // To the operator's terminal and not to a log: it prints a password.
    @SuppressWarnings("java:S106")
    @Bean
    @ConditionalOnProperty(name = "dss.command", havingValue = ListSignerCommand.NAME)
    ListSignerCommand listSignerCommand(ManagedUsers users, CredentialKeyStore keys, DataSource dataSource,
                                        DssProperties configuration, Environment environment) {
        var transaction = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
        return new ListSignerCommand(new ListSigners(users, keys, transaction,
                id -> isConfigured(configuration, id), Clock.systemUTC()), environment, System.out);
    }

    private static boolean isConfigured(DssProperties configuration, String credentialId) {
        return configuration.users() != null && configuration.users().stream()
                .flatMap(u -> u.credentials().stream()).anyMatch(c -> c.id().equals(credentialId));
    }

    private static List<X509Certificate> acceptedCas(KeysProperties properties) {
        var loader = new DefaultResourceLoader();
        var files = properties.acceptedCas() == null ? List.<String>of() : properties.acceptedCas();
        return files.stream().flatMap(file -> {
            try (var in = loader.getResource(file).getInputStream()) {
                return CredentialCertificates.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)).stream();
            } catch (IOException e) {
                throw new UncheckedIOException("Failed to read an accepted CA", e);
            }
        }).toList();
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    }
}
