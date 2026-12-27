package com.fikua.dss.acceptance;

import com.fikua.dss.acceptance.RunningService.Answer;
import com.fikua.dss.acceptance.RunningService.Authorize;
import com.fikua.dss.acceptance.RunningService.Sign;
import com.fikua.dss.support.TestCa;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static com.fikua.dss.acceptance.RunningService.EXPIRED;
import static com.fikua.dss.acceptance.RunningService.assertNoSadNorSignature;
import static com.fikua.dss.acceptance.RunningService.assertRefused;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Acceptance of fikua-sign-service#91 with the credentials of the deployment
 * (PEM files): example 7 and what must never happen. Four systems share the
 * service, each with one credential; only the certificate of one is in force.
 */
@DisplayName("#91 A deployment credential whose certificate is out of validity does not sign")
class CertificateOutOfValidityInDeploymentTest {

    private static final String VALID = "valid-system";
    private static final String LONG_EXPIRED = "expired-system";
    private static final String FUTURE = "future-system";
    private static final String EXPIRING = "expiring-system";

    private static final TestCa CA = new TestCa("CN=Acceptance CA");

    @TempDir
    static Path files;

    private static RunningService service;
    private static X509Certificate validCertificate;
    /** SADs of the expiring credential, obtained while its certificate was in force. */
    private static final List<String> SADS = new ArrayList<>();

    /**
     * The certificate must outlive the start of the service, whose duration
     * depends on the machine: if it does not, again with twice the life.
     */
    @BeforeAll
    static void startAndLetACertificateExpire() throws Exception {
        for (var life = Duration.ofSeconds(12); ; life = life.multipliedBy(2)) {
            assertThat(life).as("the service takes too long to start").isLessThan(Duration.ofMinutes(4));
            var now = Instant.now();
            var past = now.minus(Duration.ofDays(20));
            var properties = new HashMap<String, String>();
            validCertificate = configure(properties, 0, VALID, past, now.plus(Duration.ofDays(10)));
            configure(properties, 1, LONG_EXPIRED, past, now.minus(Duration.ofDays(1)));
            configure(properties, 2, FUTURE, now.plus(Duration.ofDays(1)), now.plus(Duration.ofDays(10)));
            var expiry = configure(properties, 3, EXPIRING, past, now.plus(life)).getNotAfter().toInstant();
            service = new RunningService(properties);

            var answers = new ArrayList<Answer>();
            // One per way to sign and one per other format of signDoc.
            for (var i = 0; i < Sign.values().length + 3; i++) {
                answers.add(Authorize.V2.call(service, login(EXPIRING), id(EXPIRING), password(EXPIRING)));
            }
            if (Instant.now().isBefore(expiry)) {
                assertThat(answers).extracting(Answer::status).containsOnly(200);
                answers.forEach(a -> SADS.add(a.text("SAD")));
                Thread.sleep(Duration.between(Instant.now(), expiry.plusSeconds(1)));
                return;
            }
            service.close();
        }
    }

    @AfterAll
    static void stop() {
        service.close();
    }

    @BeforeEach
    void forgetEvents() {
        service.forgetEvents();
    }

    private static X509Certificate configure(Map<String, String> properties, int index, String system,
                                             Instant from, Instant to) throws Exception {
        var pair = TestCa.newPair("secp256r1");
        var certificate = CA.issue(pair.getPublic(), false, from, to, KeyUsage.nonRepudiation);
        var certFile = Files.writeString(files.resolve(system + ".crt"), TestCa.pem(certificate));
        var keyFile = Files.writeString(files.resolve(system + ".key"),
                TestCa.pem(new JcaPKCS8Generator(pair.getPrivate(), null)));
        var user = "dss.users[" + index + "].";
        properties.put(user + "client-id", system);
        properties.put(user + "client-secret", secret(system));
        properties.put(user + "credentials[0].id", id(system));
        properties.put(user + "credentials[0].password", password(system));
        properties.put(user + "credentials[0].certificate.cert-path", certFile.toUri().toString());
        properties.put(user + "credentials[0].certificate.key-path", keyFile.toUri().toString());
        return certificate;
    }

    private static String id(String system) {
        return system + "-001";
    }

    private static String secret(String system) {
        return "secret-of-" + system;
    }

    private static String password(String system) {
        return "password-of-" + system;
    }

    private static String login(String system) {
        return service.login(system, secret(system));
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Authorize.class)
    @DisplayName("Example 7: a deployment credential with an expired certificate is not authorized")
    void example7DeploymentCredentialIsNotAuthorized(Authorize authorize) {
        var answer = authorize.call(service, login(LONG_EXPIRED), id(LONG_EXPIRED), password(LONG_EXPIRED));

        assertRefused(answer, EXPIRED);
        service.assertRejectionAudited(LONG_EXPIRED, id(LONG_EXPIRED));
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Sign.class)
    @DisplayName("Example 7: a deployment credential does not sign once its certificate expires")
    void example7DeploymentCredentialDoesNotSign(Sign sign) {
        var answer = sign.call(service, login(EXPIRING), id(EXPIRING), SADS.get(sign.ordinal()));

        assertRefused(answer, EXPIRED);
        service.assertRejectionAudited(EXPIRING, id(EXPIRING));
    }

    @Test
    @DisplayName("Must never happen: a signature made with a certificate out of its validity")
    void neverASignatureOutOfValidity() {
        var answers = new ArrayList<Answer>();
        // From the start: authorize and, if that gives a SAD, sign with it.
        for (var system : List.of(LONG_EXPIRED, FUTURE)) {
            var bearer = login(system);
            for (var authorize : Authorize.values()) {
                for (var sign : Sign.values()) {
                    var authorized = authorize.call(service, bearer, id(system), password(system));
                    answers.add(authorized);
                    if (authorized.body().has("SAD")) {
                        answers.add(sign.call(service, bearer, id(system), authorized.text("SAD")));
                    }
                }
            }
        }
        // With a SAD from before the expiry, the formats of signDoc the examples do not name.
        var next = Sign.values().length;
        for (var format : new String[]{"C", "X", null}) {
            answers.add(RunningService.signDocument(service, login(EXPIRING), id(EXPIRING), SADS.get(next++), format));
        }

        assertThat(service.events("credential.signed", "credential.id")).isEmpty();
        assertThat(answers).allSatisfy(RunningService::assertNoSadNorSignature);
        assertThat(answers).extracting(Answer::status).containsOnly(400);
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Sign.class)
    @DisplayName("Must never happen: the expired certificate of one client stops the others from signing")
    void neverStopsTheOtherClients(Sign sign) {
        Authorize.V2.call(service, login(LONG_EXPIRED), id(LONG_EXPIRED), password(LONG_EXPIRED));
        var bearer = login(VALID);
        var authorize = sign == Sign.V1_SIGN_HASH ? Authorize.V1 : Authorize.V2;

        var authorized = authorize.call(service, bearer, id(VALID), password(VALID));
        assertThat(authorized.status()).isEqualTo(200);
        sign.assertSigned(sign.call(service, bearer, id(VALID), authorized.text("SAD")), validCertificate);
        assertThat(service.events("credential.signed", "credential.id")).containsExactly(id(VALID));
    }
}
