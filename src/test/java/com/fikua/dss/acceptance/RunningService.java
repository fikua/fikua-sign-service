package com.fikua.dss.acceptance;

import com.fikua.dss.DssApplication;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.sdk.autoconfigure.spi.AutoConfigurationCustomizerProvider;
import io.opentelemetry.sdk.logs.data.LogRecordData;
import io.opentelemetry.sdk.logs.export.SimpleLogRecordProcessor;
import io.opentelemetry.sdk.testing.exporter.InMemoryLogRecordExporter;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.support.GenericApplicationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.File;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The whole service on ports of its own, used over HTTP as its clients do. Its
 * audit events are kept as it emits them, through OpenTelemetry.
 */
final class RunningService implements AutoCloseable {

    static final byte[] DOCUMENT = "<contract>sample</contract>".getBytes(StandardCharsets.UTF_8);
    private static final String SHA256_OID = "2.16.840.1.101.3.4.2.1";
    private static final String ES256_OID = "1.2.840.10045.4.3.2";
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final ObjectMapper JSON = new ObjectMapper();

    final ConfigurableApplicationContext context;
    private final InMemoryLogRecordExporter records = InMemoryLogRecordExporter.create();

    private final Process process;
    private final int port;
    private final int managementPort;

    /** In this JVM. The trusted lists are off, unless {@code properties} turns them on. */
    RunningService(Map<String, String> properties) {
        var arguments = arguments(properties, 0, 0);
        context = new SpringApplicationBuilder(DssApplication.class)
                .initializers(c -> ((GenericApplicationContext) c).registerBean("keptAuditEvents",
                        AutoConfigurationCustomizerProvider.class,
                        () -> customizer -> customizer.addLoggerProviderCustomizer((builder, _) ->
                                builder.addLogRecordProcessor(SimpleLogRecordProcessor.create(records)))))
                .run(arguments.toArray(String[]::new));
        process = null;
        port = context.getEnvironment().getRequiredProperty("local.server.port", Integer.class);
        managementPort = context.getEnvironment().getRequiredProperty("local.management.port", Integer.class);
    }

    /**
     * In a JVM of its own, with the processor count, collector and heap of the
     * deployment, and with {@code firstInClasspath} before the application, to
     * replace a file the application carries. It has no {@link #context} and its
     * audit events are not kept. Returns once GET /health answers 200.
     */
    static RunningService inItsOwnProcess(Map<String, String> properties, Path firstInClasspath, Path output) {
        try (var one = new ServerSocket(0); var other = new ServerSocket(0)) {
            var command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                    "-XX:ActiveProcessorCount=1", "-XX:+UseSerialGC", "-Xmx320m",
                    "-cp", firstInClasspath + File.pathSeparator + System.getProperty("java.class.path"),
                    DssApplication.class.getName()));
            var port = one.getLocalPort();
            var managementPort = other.getLocalPort();
            command.addAll(arguments(properties, port, managementPort));
            one.close();
            other.close();
            var process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output.toFile()).start();
            var service = new RunningService(process, port, managementPort);
            service.waitUntilHealthy(output);
            return service;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private RunningService(Process process, int port, int managementPort) {
        this.context = null;
        this.process = process;
        this.port = port;
        this.managementPort = managementPort;
    }

    private static List<String> arguments(Map<String, String> properties, int port, int managementPort) {
        var all = new LinkedHashMap<>(Map.of("server.port", "" + port, "management.server.port", "" + managementPort,
                "dss.trusted-lists.enabled", "false", "dss.token-ttl-seconds", "3600", "dss.sad-ttl-seconds", "300"));
        all.putAll(properties);
        var arguments = new ArrayList<String>();
        all.forEach((name, value) -> arguments.add("--" + name + "=" + value));
        return arguments;
    }

    private void waitUntilHealthy(Path output) throws IOException {
        for (var end = System.nanoTime() + Duration.ofMinutes(2).toNanos(); System.nanoTime() < end; pause()) {
            try {
                if (health().status() == 200) {
                    return;
                }
            } catch (IllegalStateException _) {
                // Not listening yet.
            }
            if (!process.isAlive()) {
                break;
            }
        }
        close();
        throw new IllegalStateException("The service did not start:\n" + Files.readString(output));
    }

    static void pause() {
        try {
            Thread.sleep(50);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void close() {
        if (process != null) {
            process.destroyForcibly().onExit().join();
        } else {
            context.close();
        }
    }

    // -- HTTP ------------------------------------------------------------------

    record Answer(int status, JsonNode body) {
        String text(String field) {
            return body.path(field).asString("");
        }
    }

    static Answer send(String method, int port, String path, String authorization, String contentType, String body) {
        try {
            var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                    .header("Authorization", authorization).header("Content-Type", contentType)
                    .method(method, body == null ? BodyPublishers.noBody() : BodyPublishers.ofString(body)).build();
            var response = HTTP.send(request, BodyHandlers.ofString());
            var json = response.headers().firstValue("Content-Type").orElse("").contains("json");
            return new Answer(response.statusCode(),
                    json ? JSON.readTree(response.body()) : JSON.getNodeFactory().stringNode(response.body()));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    Answer post(String path, String authorization, Object body) {
        return send("POST", port, path, authorization, "application/json", JSON.writeValueAsString(body));
    }

    /** GET /health, the public one. */
    Answer health() {
        return send("GET", port, "/health", "", "application/json", null);
    }

    /** The details of a component in the health of the management port. */
    JsonNode healthDetails(String component) {
        return send("GET", managementPort, "/actuator/health", "", "application/json", null)
                .body().path("components").path(component).path("details");
    }

    /** The Authorization header of a client, with a token of POST /oauth2/token. */
    String login(String clientId, String secret) {
        var basic = Base64.getEncoder().encodeToString((clientId + ":" + secret).getBytes(StandardCharsets.UTF_8));
        var answer = send("POST", port, "/oauth2/token", "Basic " + basic, "application/x-www-form-urlencoded",
                "grant_type=client_credentials");
        assertThat(answer.status()).as("access token of %s", clientId).isEqualTo(200);
        return "Bearer " + answer.text("access_token");
    }

    // -- the CSC operations ----------------------------------------------------

    enum Authorize {
        V1, V2;

        Answer call(RunningService service, String bearer, String credentialId, String password) {
            return this == V1
                    ? service.post("/csc/v1/credentials/authorize", bearer,
                            Map.of("credentialID", credentialId, "numSignatures", 1, "PIN", password))
                    : service.post("/csc/v2/credentials/authorize", bearer,
                            Map.of("credentialID", credentialId, "numSignatures", 1,
                                    "authData", List.of(Map.of("id", "password", "value", password))));
        }
    }

    /** Every way to get a signature. */
    enum Sign {
        V1_SIGN_HASH, V2_SIGN_HASH, V2_SIGN_DOC_DOCUMENTS, V2_SIGN_DOC_DIGESTS;

        Answer call(RunningService service, String bearer, String credentialId, String sad) {
            var hash = Base64.getEncoder().encodeToString(sha256(DOCUMENT));
            return switch (this) {
                case V1_SIGN_HASH -> service.post("/csc/v1/signatures/signHash", bearer,
                        Map.of("credentialID", credentialId, "SAD", sad, "hash", List.of(hash),
                                "hashAlgo", SHA256_OID, "signAlgo", ES256_OID));
                case V2_SIGN_HASH -> service.post("/csc/v2/signatures/signHash", bearer,
                        Map.of("credentialID", credentialId, "SAD", sad, "hashes", List.of(hash),
                                "hashAlgorithmOID", SHA256_OID, "signAlgo", ES256_OID));
                case V2_SIGN_DOC_DOCUMENTS -> signDocument(service, bearer, credentialId, sad, "J");
                case V2_SIGN_DOC_DIGESTS -> service.post("/csc/v2/signatures/signDoc", bearer,
                        Map.of("credentialID", credentialId, "SAD", sad, "hashAlgorithmOID", SHA256_OID,
                                "documentDigests", List.of(Map.of("hashes", List.of(hash), "signAlgo", ES256_OID))));
            };
        }

        /** The answer has one signature of the document, made with the key of this certificate. */
        void assertSigned(Answer answer, X509Certificate certificate) {
            assertThat(answer.status()).as("%s: %s", this, answer.body()).isEqualTo(200);
            var decoder = Base64.getDecoder();
            switch (this) {
                case V1_SIGN_HASH, V2_SIGN_HASH -> assertThat(verifies("SHA256withECDSA", certificate, DOCUMENT,
                        decoder.decode(answer.body().path("signatures").path(0).asString("")))).isTrue();
                case V2_SIGN_DOC_DIGESTS -> assertThat(verifies("SHA256withECDSA", certificate, DOCUMENT,
                        decoder.decode(answer.body().path("SignatureObject").path(0).asString("")))).isTrue();
                case V2_SIGN_DOC_DOCUMENTS -> {
                    var jws = new String(decoder.decode(answer.body().path("DocumentWithSignature").path(0)
                            .asString("")), StandardCharsets.US_ASCII).split("\\.");
                    assertThat(jws).hasSize(3);
                    assertThat(Base64.getUrlDecoder().decode(jws[1])).isEqualTo(DOCUMENT);
                    assertThat(verifies("SHA256withECDSAinP1363Format", certificate,
                            (jws[0] + "." + jws[1]).getBytes(StandardCharsets.US_ASCII),
                            Base64.getUrlDecoder().decode(jws[2]))).isTrue();
                }
            }
        }
    }

    /** signDoc of a document; {@code format} is J, C, X or null (the raw signature). */
    static Answer signDocument(RunningService service, String bearer, String credentialId, String sad, String format) {
        var content = Base64.getEncoder().encodeToString(DOCUMENT);
        var document = format == null
                ? Map.of("document", content, "signAlgo", ES256_OID)
                : Map.of("document", content, "signAlgo", ES256_OID, "signature_format", format,
                        "conformance_level", "AdES-B-B");
        return service.post("/csc/v2/signatures/signDoc", bearer,
                Map.of("credentialID", credentialId, "SAD", sad, "documents", List.of(document)));
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static boolean verifies(String algorithm, X509Certificate certificate, byte[] data, byte[] signature) {
        try {
            var verifier = Signature.getInstance(algorithm);
            verifier.initVerify(certificate.getPublicKey());
            verifier.update(data);
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    // -- what the examples say -------------------------------------------------

    static final String EXPIRED = "expired";
    static final String NOT_YET_VALID = "not yet valid";

    /** 400 invalid_request that says it of the certificate, with no SAD and no signature. */
    static void assertRefused(Answer answer, String why) {
        assertThat(answer.status()).as("status of %s", answer.body()).isEqualTo(400);
        assertThat(answer.text("error")).isEqualTo("invalid_request");
        assertThat(answer.text("error_description")).containsIgnoringCase("certificate").containsIgnoringCase(why);
        assertNoSadNorSignature(answer);
    }

    static void assertNoSadNorSignature(Answer answer) {
        for (var field : List.of("SAD", "signatures", "SignatureObject", "DocumentWithSignature")) {
            assertThat(answer.body().has(field)).as("%s in %s", field, answer.body()).isFalse();
        }
    }

    void forgetEvents() {
        records.reset();
    }

    /** The values of an attribute in the audit events with this name, since they were forgotten. */
    List<String> events(String name, String attribute) {
        return events(name).stream().map(r -> r.getAttributes().get(AttributeKey.stringKey(attribute))).toList();
    }

    private List<LogRecordData> events(String name) {
        return records.getFinishedLogRecordItems().stream()
                .filter(r -> name.equals(r.getAttributes().get(AttributeKey.stringKey("event.name")))).toList();
    }

    /** One rejection since the events were forgotten: this one. */
    void assertRejectionAudited(String userId, String credentialId) {
        assertThat(events("auth.rejected", "reason")).containsExactly("invalid_certificate");
        assertThat(events("auth.rejected", "user.id")).containsExactly(userId);
        assertThat(events("auth.rejected", "credential.id")).containsExactly(credentialId);
        assertThat(events("credential.authorized")).isEmpty();
        assertThat(events("credential.signed")).isEmpty();
    }
}
