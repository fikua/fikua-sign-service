package com.fikua.dss.acceptance;

import com.fikua.dss.acceptance.RunningService.Answer;
import com.fikua.dss.acceptance.RunningService.Authorize;
import com.fikua.dss.acceptance.RunningService.Sign;
import com.fikua.dss.keys.CredentialKeyStore;
import com.fikua.dss.support.FakeAuthorizationServer;
import com.fikua.dss.support.TestCa;
import com.fikua.dss.users.ListSigners;
import com.fikua.dss.users.ManagedUsers;
import com.fikua.dss.users.Postgres;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;

import javax.sql.DataSource;
import java.io.StringReader;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.MonthDay;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static com.fikua.dss.acceptance.RunningService.EXPIRED;
import static com.fikua.dss.acceptance.RunningService.NOT_YET_VALID;
import static com.fikua.dss.acceptance.RunningService.assertNoSadNorSignature;
import static com.fikua.dss.acceptance.RunningService.assertRefused;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/**
 * Acceptance of fikua-sign-service#91 with the credentials of the database:
 * examples 1 to 6, and example 7 for a list signer. The administration API
 * creates the credentials and installs their certificates; some of these live
 * a few seconds, and the tests start when they have really expired.
 */
@DisplayName("#91 A credential whose certificate is out of validity does not sign")
class CertificateOutOfValidityTest {

    private static final String SCHEMA = "certificate_validity_acceptance";
    private static final String SYSTEM = "issuing-system";
    private static final String LISTS = "lists-system";
    private static final int LIST_SIGNER_YEARS = 5;

    private static final TestCa CA = new TestCa("CN=Acceptance CA");
    private static final FakeAuthorizationServer ADMINISTRATORS = new FakeAuthorizationServer();

    @TempDir
    static Path files;

    private static RunningService service;
    private static int adminPort;

    /** A credential, and SADs obtained while its certificate was in force: one per way to sign. */
    private record Credential(String user, String id, String password, List<String> sads) {
        Credential(String user, String id, String password) {
            this(user, id, password, new ArrayList<>());
        }

        String sad(Sign sign) {
            return sads.get(sign.ordinal());
        }
    }

    private static Credential valid;
    private static X509Certificate validCertificate;
    private static Credential expired;
    private static Credential renewed;
    private static Credential notYetValid;
    private static Credential listSigner;

    @BeforeAll
    static void createTheCredentialsAndLetThemExpire() throws Exception {
        // A list signer's certificate lasts five years to the day: none expires on 29 February.
        assumeFalse(MonthDay.now(ZoneOffset.UTC).equals(MonthDay.of(2, 29)));
        start();
        for (var system : List.of(SYSTEM, LISTS)) {
            assertThat(admin("PUT", "/users/" + system, "application/json",
                    "{\"customer\":\"Sample\",\"environment\":\"local\"}").status()).isEqualTo(200);
        }

        valid = create();
        validCertificate = install(valid, Instant.now().plus(Duration.ofDays(10)));

        // The API does not install a certificate that is not in force yet: it is put in its place.
        notYetValid = create();
        install(notYetValid, Instant.now().plus(Duration.ofDays(10)));
        authorizeAll(notYetValid).forEach(a -> notYetValid.sads().add(a.text("SAD")));
        putInPlace(CA.issue(publicKey(notYetValid), false, Instant.now().plus(Duration.ofDays(5)),
                Instant.now().plus(Duration.ofDays(10)), KeyUsage.nonRepudiation), notYetValid);

        expired = create();
        renewed = create();
        obtainSadsAndWaitForTheExpiry();
    }

    private static void start() throws Exception {
        JdbcClient.create(new DriverManagerDataSource(Postgres.SERVER.getJdbcUrl(), Postgres.SERVER.getUsername(),
                Postgres.SERVER.getPassword())).sql("create schema " + SCHEMA).update();
        try (var free = new ServerSocket(0)) {
            adminPort = free.getLocalPort();
        }
        var properties = new HashMap<String, String>();
        var index = 0;
        for (var system : List.of(SYSTEM, LISTS)) {
            // A user of the deployment needs a credential there; these tests do not use it.
            var user = "dss.users[" + index++ + "].";
            properties.put(user + "client-id", system);
            properties.put(user + "client-secret", secret(system));
            properties.put(user + "credentials[0].id", system + "-deployment");
            properties.put(user + "credentials[0].password", "unused");
            properties.put(user + "credentials[0].certificate.cert-path", "file:build/test-certs/mock-eseal.crt");
            properties.put(user + "credentials[0].certificate.key-path", "file:build/test-certs/mock-eseal.key");
        }
        var ca = Files.writeString(files.resolve("ca.pem"), TestCa.pem(CA.certificate));
        properties.put("dss.database.url", Postgres.url(SCHEMA));
        properties.put("dss.database.username", Postgres.SERVER.getUsername());
        properties.put("dss.database.password", Postgres.SERVER.getPassword());
        properties.put("dss.keys.master-key", Base64.getEncoder().encodeToString(new byte[32]));
        properties.put("dss.keys.accepted-cas[0]", ca.toUri().toString());
        properties.put("dss.admin.port", String.valueOf(adminPort));
        properties.put("dss.admin.issuer", FakeAuthorizationServer.ISSUER);
        properties.put("dss.admin.jwks-uri", ADMINISTRATORS.jwksUri());
        properties.put("dss.admin.audience", FakeAuthorizationServer.AUDIENCE);
        properties.put("dss.admin.keycloak.url", "http://localhost:1");
        service = new RunningService(properties);
    }

    /** If the machine is too slow to get the SADs before the expiry, again with twice the life. */
    private static void obtainSadsAndWaitForTheExpiry() throws Exception {
        for (var life = Duration.ofSeconds(5); ; life = life.multipliedBy(2)) {
            assertThat(life).as("the service is too slow").isLessThan(Duration.ofMinutes(4));
            var expiry = Instant.now().plus(life);
            install(renewed, expiry);
            install(expired, expiry);
            listSigner = createListSigner("trusted-list-" + life.toSeconds(), expiry);

            var expiredAnswers = authorizeAll(expired);
            var listSignerAnswers = authorizeAll(listSigner);
            // The certificates have no fractions of a second.
            if (Instant.now().isBefore(expiry.minusSeconds(1))) {
                assertThat(expiredAnswers).extracting(Answer::status).containsOnly(200);
                assertThat(listSignerAnswers).extracting(Answer::status).containsOnly(200);
                expiredAnswers.forEach(a -> expired.sads().add(a.text("SAD")));
                listSignerAnswers.forEach(a -> listSigner.sads().add(a.text("SAD")));
                Thread.sleep(Duration.between(Instant.now(), expiry.plusSeconds(1)));
                return;
            }
        }
    }

    @AfterAll
    static void stop() {
        if (service != null) {
            service.close();
        }
        ADMINISTRATORS.close();
    }

    @BeforeEach
    void forgetEvents() {
        service.forgetEvents();
    }

    // -- the administration API ------------------------------------------------

    private static Answer admin(String method, String path, String contentType, String body) {
        var token = ADMINISTRATORS.sign(FakeAuthorizationServer.claims("portal").subject("admin-sub")
                .claim("groups", List.of("dss-admins")).build());
        return RunningService.send(method, adminPort, "/admin/v1" + path, "Bearer " + token, contentType, body);
    }

    private static Credential create() {
        var answer = admin("POST", "/users/" + SYSTEM + "/credentials", "application/json", null);
        assertThat(answer.status()).as("%s", answer.body()).isEqualTo(201);
        return new Credential(SYSTEM, answer.text("credentialId"), answer.text("credentialPassword"));
    }

    private static PublicKey publicKey(Credential credential) throws Exception {
        var csr = admin("GET", "/credentials/" + credential.id() + "/csr", "text/plain", null);
        assertThat(csr.status()).isEqualTo(200);
        try (var parser = new PEMParser(new StringReader(csr.body().asString()))) {
            return new JcaPKCS10CertificationRequest((PKCS10CertificationRequest) parser.readObject()).getPublicKey();
        }
    }

    /** A certificate of the CA for the key of the credential, in force now and until {@code to}. */
    private static X509Certificate install(Credential credential, Instant to) throws Exception {
        var certificate = CA.issue(publicKey(credential), false, Instant.now().minusSeconds(60), to,
                KeyUsage.nonRepudiation);
        var answer = admin("PUT", "/credentials/" + credential.id() + "/certificate", "application/x-pem-file",
                TestCa.pem(certificate));
        assertThat(answer.status()).as("%s", answer.body()).isEqualTo(200);
        return certificate;
    }

    /** In the database, without the checks of the API. */
    private static void putInPlace(X509Certificate certificate, Credential credential) {
        JdbcClient.create(service.context.getBean(DataSource.class))
                .sql("insert into dss_credential_certificate (credential_id, chain_pem, not_after) values (?, ?, ?)")
                .params(credential.id(), TestCa.pem(certificate), new Timestamp(certificate.getNotAfter().getTime()))
                .update();
    }

    /** As the operator's command does, on the day that makes its certificate expire at {@code expiry}. */
    private static Credential createListSigner(String id, Instant expiry) {
        var created = Clock.fixed(expiry.atZone(ZoneOffset.UTC).minusYears(LIST_SIGNER_YEARS).toInstant(),
                ZoneOffset.UTC);
        var signers = new ListSigners(service.context.getBean(ManagedUsers.class),
                service.context.getBean(CredentialKeyStore.class),
                new TransactionTemplate(new DataSourceTransactionManager(service.context.getBean(DataSource.class))),
                _ -> false, created);
        signers.create(id, LISTS, "password-of-" + id,
                new ListSigners.Subject("ES", "Sample Operator (TEST)", "Sample list signer (TEST)"));
        return new Credential(LISTS, id, "password-of-" + id);
    }

    // -- the clients -----------------------------------------------------------

    private static String secret(String system) {
        return "secret-of-" + system;
    }

    private static String login(Credential credential) {
        return service.login(credential.user(), secret(credential.user()));
    }

    private static Answer authorize(Authorize authorize, Credential credential) {
        return authorize.call(service, login(credential), credential.id(), credential.password());
    }

    private static List<Answer> authorizeAll(Credential credential) {
        var bearer = login(credential);
        var answers = new ArrayList<Answer>();
        for (var _ : Sign.values()) {
            answers.add(Authorize.V2.call(service, bearer, credential.id(), credential.password()));
        }
        return answers;
    }

    private static Authorize sameVersion(Sign sign) {
        return sign == Sign.V1_SIGN_HASH ? Authorize.V1 : Authorize.V2;
    }

    // -- the examples ----------------------------------------------------------

    @ParameterizedTest(name = "{0}")
    @EnumSource(Sign.class)
    @DisplayName("Example 1: with a certificate in force, the system authorizes and signs as before")
    void example1ValidCertificateSigns(Sign sign) {
        var authorized = authorize(sameVersion(sign), valid);
        assertThat(authorized.status()).isEqualTo(200);
        assertThat(authorized.text("SAD")).isNotBlank();

        sign.assertSigned(sign.call(service, login(valid), valid.id(), authorized.text("SAD")), validCertificate);
        assertThat(service.events("auth.rejected", "reason")).isEmpty();
        assertThat(service.events("credential.signed", "credential.id")).containsExactly(valid.id());
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Authorize.class)
    @DisplayName("Example 2: with an expired certificate, authorize answers 400 and gives no SAD")
    void example2ExpiredCertificateIsNotAuthorized(Authorize authorize) {
        assertRefused(authorize(authorize, expired), EXPIRED);
        service.assertRejectionAudited(expired.user(), expired.id());
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Sign.class)
    @DisplayName("Example 3: a SAD obtained before the expiry does not sign after it")
    void example3SadFromBeforeTheExpiryDoesNotSign(Sign sign) {
        assertRefused(sign.call(service, login(expired), expired.id(), expired.sad(sign)), EXPIRED);
        service.assertRejectionAudited(expired.user(), expired.id());
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Authorize.class)
    @DisplayName("Example 4: with a certificate not yet valid, authorize answers 400 and gives no SAD")
    void example4CertificateNotYetValidIsNotAuthorized(Authorize authorize) {
        assertRefused(authorize(authorize, notYetValid), NOT_YET_VALID);
        service.assertRejectionAudited(notYetValid.user(), notYetValid.id());
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Sign.class)
    @DisplayName("Example 4: with a certificate not yet valid, a valid SAD does not sign")
    void example4CertificateNotYetValidDoesNotSign(Sign sign) {
        assertRefused(sign.call(service, login(notYetValid), notYetValid.id(), notYetValid.sad(sign)), NOT_YET_VALID);
        service.assertRejectionAudited(notYetValid.user(), notYetValid.id());
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Authorize.class)
    @DisplayName("Example 5: with an expired certificate and a wrong password, the error is the password's")
    void example5WrongPasswordDoesNotTellAboutTheCertificate(Authorize authorize) {
        var usual = authorize.call(service, login(valid), valid.id(), "wrong");
        service.forgetEvents();
        var answer = authorize.call(service, login(expired), expired.id(), "wrong");

        assertThat(answer.status()).isEqualTo(401);
        assertThat(answer).isEqualTo(usual);
        assertThat(answer.text("error_description")).containsIgnoringCase("password")
                .doesNotContainIgnoringCase("certificate").doesNotContainIgnoringCase(EXPIRED);
        assertNoSadNorSignature(answer);
        assertThat(service.events("auth.rejected", "reason")).hasSize(1).doesNotContain("invalid_certificate");
    }

    @Test
    @DisplayName("Example 6: an expired credential renewed with the same key signs again, with the same password")
    void example6RenewedCredentialSignsAgain() throws Exception {
        var info = service.post("/csc/v2/credentials/info", login(renewed),
                Map.of("credentialID", renewed.id(), "certInfo", true));
        assertThat(info.body().path("cert").path("status").asString("")).isEqualTo(EXPIRED);

        var certificate = install(renewed, Instant.now().plus(Duration.ofDays(10)));

        for (var sign : Sign.values()) {
            var authorized = authorize(sameVersion(sign), renewed);
            assertThat(authorized.status()).as("%s", authorized.body()).isEqualTo(200);
            sign.assertSigned(sign.call(service, login(renewed), renewed.id(), authorized.text("SAD")), certificate);
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Authorize.class)
    @DisplayName("Example 7: a list signer with an expired certificate is not authorized")
    void example7ListSignerIsNotAuthorized(Authorize authorize) {
        assertRefused(authorize(authorize, listSigner), EXPIRED);
        service.assertRejectionAudited(listSigner.user(), listSigner.id());
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Sign.class)
    @DisplayName("Example 7: a list signer does not sign once its certificate expires")
    void example7ListSignerDoesNotSign(Sign sign) {
        assertRefused(sign.call(service, login(listSigner), listSigner.id(), listSigner.sad(sign)), EXPIRED);
        service.assertRejectionAudited(listSigner.user(), listSigner.id());
    }
}
