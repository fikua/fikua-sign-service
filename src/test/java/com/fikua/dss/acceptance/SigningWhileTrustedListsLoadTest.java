package com.fikua.dss.acceptance;

import com.fikua.dss.acceptance.RunningService.Authorize;
import com.fikua.dss.acceptance.RunningService.Sign;
import com.fikua.dss.acceptance.TrustedListsWeb.Country;
import com.fikua.dss.acceptance.TrustedListsWeb.Kind;
import com.fikua.dss.support.TestCa;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Acceptance of fikua-sign-service#107. A web server of the test publishes the
 * trusted lists and holds its answers, so every signature is made at a known
 * moment of the load and not by luck.
 *
 * <p>The times of the examples (2 seconds, 10 minutes) depend on the processor
 * and are not measured here. What decides them is: how many lists the service
 * loads at once, because each one takes a turn of the only processor from the
 * signatures.
 */
@DisplayName("#107 Signing works while the trusted lists are loading")
class SigningWhileTrustedListsLoadTest {

    /** With one processor, a few lists at once still leave signatures their turn; all of them do not. */
    private static final int FEW = 2;

    private static final int GOOD_LISTS = 9;
    /** Each kind of bad list has a number of keys that tells which one was trusted, if any. */
    private static final List<Country> COUNTRIES = countries(
            new Country("YA", Kind.MISSING, 0),
            new Country("YB", Kind.TAMPERED, 10),
            new Country("YC", Kind.UNANNOUNCED_SIGNER, 20));

    private static final String SYSTEM = "sample-system";
    private static final String CREDENTIAL = "sample-system-001";
    private static final String SECRET = "secret-of-sample-system";
    private static final String PASSWORD = "password-of-sample-system";

    @TempDir
    static Path files;

    private static X509Certificate certificate;
    private static TrustedListsWeb web;
    private static RunningService service;

    // What happened, in this order.
    private static String statusOnceHealthy;
    private static boolean firstSignedBeforeTheLoad;
    private static int listsAtOnceInTheLoad;
    private static int listsWaitingAfterSigningInTheLoad;
    private static String statusInTheLoad;
    private static int keysInTheLoad;
    private static List<String> requestedInTheLoad;
    private static String statusAfterTheLoad;
    private static int keysAfterTheLoad;
    private static int listsAfterTheLoad;
    private static int listsAtOnceInTheRefresh;
    private static int listsWaitingAfterSigningInTheRefresh;
    private static String statusAfterTheRefresh;
    private static int keysAfterTheRefresh;

    @BeforeAll
    static void startLoadAndRefreshWhileASystemSigns() throws Exception {
        web = new TrustedListsWeb(COUNTRIES);
        web.announceSigner(files.resolve("classpath"));
        var properties = credential();
        properties.putAll(web.properties(files.resolve("lists"), Duration.ofSeconds(1)));
        service = RunningService.inItsOwnProcess(properties, files.resolve("classpath"), files.resolve("service.log"));

        // Healthy, and nothing loaded: the first signature.
        statusOnceHealthy = trustedListsStatus();
        waitFor("the List of Trusted Lists is requested", web::lotlIsAwaited);
        sign();
        firstSignedBeforeTheLoad = web.lotlIsAwaited() && web.requested().isEmpty();

        // The load.
        web.answerLotl();
        waitFor("a list is requested", () -> web.listsAwaited() > 0);
        listsAtOnceInTheLoad = web.listsLoadedAtOnce();
        sign();
        listsWaitingAfterSigningInTheLoad = web.listsAwaited();
        statusInTheLoad = trustedListsStatus();
        keysInTheLoad = detail("trustedKeys");
        web.answerLists();

        // Loaded. The next refresh waits for its List of Trusted Lists.
        waitFor("the load ends", () -> !lastRefresh().equals("null"));
        requestedInTheLoad = web.requested();
        statusAfterTheLoad = trustedListsStatus();
        keysAfterTheLoad = detail("trustedKeys");
        listsAfterTheLoad = detail("trustedLists");
        var loaded = lastRefresh();

        // A refresh in which every list is new.
        web.publish(2);
        web.answerLotl();
        waitFor("a list is requested again", () -> web.listsAwaited() > 0);
        listsAtOnceInTheRefresh = web.listsLoadedAtOnce();
        sign();
        listsWaitingAfterSigningInTheRefresh = web.listsAwaited();
        web.answerLists();
        waitFor("the refresh ends", () -> !lastRefresh().equals(loaded));
        statusAfterTheRefresh = trustedListsStatus();
        keysAfterTheRefresh = detail("trustedKeys");
    }

    @AfterAll
    static void stop() {
        if (service != null) {
            service.close();
        }
        if (web != null) {
            web.close();
        }
    }

    @Test
    @DisplayName("Example 1: a system signs while the lists are loading, and the load leaves it its turn")
    void example1SignsWhileTheListsLoad() {
        assertThat(statusInTheLoad).isEqualTo("warn");
        assertThat(listsWaitingAfterSigningInTheLoad).as("lists still loading when it got the signature").isPositive();
        assertThat(listsAtOnceInTheLoad).as("lists loaded at once, of %d", COUNTRIES.size()).isLessThanOrEqualTo(FEW);
    }

    @Test
    @DisplayName("Example 2: the first signature after the start does not wait for the lists")
    void example2TheFirstSignatureDoesNotWaitForTheLists() {
        assertThat(statusOnceHealthy).isEqualTo("warn");
        assertThat(firstSignedBeforeTheLoad).as("signed before any list was served").isTrue();
    }

    @Test
    @DisplayName("Example 3: a system signs during a refresh of the lists, and the refresh leaves it its turn")
    void example3SignsDuringARefresh() {
        assertThat(listsWaitingAfterSigningInTheRefresh).as("lists still loading when it got the signature").isPositive();
        assertThat(listsAtOnceInTheRefresh).as("lists loaded at once, of %d", COUNTRIES.size()).isLessThanOrEqualTo(FEW);
        assertThat(statusAfterTheRefresh).isEqualTo("pass");
        assertThat(keysAfterTheRefresh).isEqualTo(GOOD_LISTS);
    }

    @Test
    @DisplayName("Example 4: when the load ends, /health goes from warn to pass, with every list and key")
    void example4HealthPassesWhenTheLoadEnds() {
        assertThat(statusInTheLoad).isEqualTo("warn");
        assertThat(statusAfterTheLoad).isEqualTo("pass");
        assertThat(requestedInTheLoad).containsExactlyInAnyOrderElementsOf(
                COUNTRIES.stream().map(Country::code).toList());
        // As today, the count of lists has those that were processed and not trusted.
        assertThat(listsAfterTheLoad).isEqualTo(COUNTRIES.size());
        assertThat(keysAfterTheLoad).isEqualTo(GOOD_LISTS);
    }

    @Test
    @DisplayName("Example 5: a list that is missing or badly signed is not trusted and does not affect signatures")
    void example5ABadListIsNotTrusted() {
        assertThat(requestedInTheLoad).contains("YA", "YB", "YC");
        assertThat(keysAfterTheLoad).as("only the keys of the good lists").isEqualTo(GOOD_LISTS);
        sign();
    }

    @Test
    @DisplayName("Must never happen: a list is trusted without a verified signature")
    void neverTrustsAListWithoutVerifyingIt() throws Exception {
        assertThat(keysInTheLoad).as("keys before any list was served").isZero();

        // Good lists, but nobody announced the signer of the List of Trusted Lists.
        try (var unannounced = new TrustedListsWeb(countries())) {
            var properties = credential();
            properties.putAll(unannounced.properties(files.resolve("unannounced"), Duration.ofHours(6)));
            unannounced.answerLotl();
            unannounced.answerLists();
            try (var other = new RunningService(properties)) {
                waitFor("the load ends", () -> !lastRefresh(other).equals("null"));

                assertThat(unannounced.requested()).hasSize(GOOD_LISTS);
                assertThat(other.healthDetails("trustedLists").path("trustedKeys").asInt(-1)).isZero();
                assertThat(trustedListsStatus(other)).isEqualTo("warn");
            }
        }
    }

    // -- the steps ---------------------------------------------------------------

    /** Authorizes and signs as a system does, and checks the signature. */
    private static void sign() {
        var bearer = service.login(SYSTEM, SECRET);
        var authorized = Authorize.V2.call(service, bearer, CREDENTIAL, PASSWORD);
        assertThat(authorized.status()).as("authorize: %s", authorized.body()).isEqualTo(200);
        Sign.V2_SIGN_HASH.assertSigned(
                Sign.V2_SIGN_HASH.call(service, bearer, CREDENTIAL, authorized.text("SAD")), certificate);
    }

    private static String trustedListsStatus() {
        return trustedListsStatus(service);
    }

    private static String trustedListsStatus(RunningService of) {
        var health = of.health();
        assertThat(health.status()).isEqualTo(200);
        return health.body().path("checks").path("trustedLists:status").path(0).path("status").asString("");
    }

    private static int detail(String name) {
        return service.healthDetails("trustedLists").path(name).asInt(-1);
    }

    private static String lastRefresh() {
        return lastRefresh(service);
    }

    private static String lastRefresh(RunningService of) {
        var value = of.healthDetails("trustedLists").path("lastRefresh").asString("");
        assertThat(value).as("lastRefresh in the health details").isNotEmpty();
        return value;
    }

    private static void waitFor(String what, BooleanSupplier condition) {
        for (var end = System.nanoTime() + Duration.ofSeconds(60).toNanos(); !condition.getAsBoolean(); ) {
            assertThat(System.nanoTime()).as("waiting until %s", what).isLessThan(end);
            RunningService.pause();
        }
    }

    private static List<Country> countries(Country... bad) {
        var all = new ArrayList<Country>();
        for (var i = 0; i < GOOD_LISTS; i++) {
            all.add(new Country("X" + (char) ('A' + i), Kind.GOOD, 1));
        }
        all.addAll(List.of(bad));
        return List.copyOf(all);
    }

    /** One system with one credential, in files as in the deployment. */
    private static Map<String, String> credential() throws Exception {
        var pair = TestCa.newPair("secp256r1");
        certificate = certificate == null ? new TestCa("CN=Acceptance CA").issue(pair.getPublic()) : certificate;
        var certFile = files.resolve("credential.crt");
        var keyFile = files.resolve("credential.key");
        if (Files.notExists(certFile)) {
            Files.writeString(certFile, TestCa.pem(certificate));
            Files.writeString(keyFile, TestCa.pem(new JcaPKCS8Generator(pair.getPrivate(), null)));
        }
        return new HashMap<>(Map.of(
                "dss.users[0].client-id", SYSTEM,
                "dss.users[0].client-secret", SECRET,
                "dss.users[0].credentials[0].id", CREDENTIAL,
                "dss.users[0].credentials[0].password", PASSWORD,
                "dss.users[0].credentials[0].certificate.cert-path", certFile.toUri().toString(),
                "dss.users[0].credentials[0].certificate.key-path", keyFile.toUri().toString()));
    }
}
