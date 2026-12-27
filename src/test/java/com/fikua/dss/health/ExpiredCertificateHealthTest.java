package com.fikua.dss.health;

import com.fikua.dss.support.TestCa;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The image's HEALTHCHECK reads GET /health and Traefik routes only to healthy containers:
 * the expired certificate of one client must not answer 503 for the others.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ExpiredCertificateHealthTest {

    @TempDir static Path files;

    @Autowired MockMvc mockMvc;

    @DynamicPropertySource
    static void anExpiredCredential(DynamicPropertyRegistry registry) throws IOException {
        var pair = TestCa.newPair("secp256r1");
        var now = Instant.now();
        var expired = new TestCa("CN=Test CA").issue(pair.getPublic(), false, now.minus(Duration.ofDays(2)),
                now.minus(Duration.ofDays(1)), KeyUsage.nonRepudiation);
        var certificate = Files.writeString(files.resolve("expired.crt"), TestCa.pem(expired));
        var key = Files.writeString(files.resolve("expired.key"), TestCa.pem(new JcaPKCS8Generator(pair.getPrivate(), null)));
        registry.add("dss.trusted-lists.enabled", () -> "false");
        registry.add("dss.token-ttl-seconds", () -> "3600");
        registry.add("dss.sad-ttl-seconds", () -> "300");
        registry.add("dss.users[0].client-id", () -> "expired-client");
        registry.add("dss.users[0].client-secret", () -> "secret");
        registry.add("dss.users[0].credentials[0].id", () -> "expired-credential");
        registry.add("dss.users[0].credentials[0].password", () -> "password");
        registry.add("dss.users[0].credentials[0].certificate.cert-path", () -> "file:" + certificate);
        registry.add("dss.users[0].credentials[0].certificate.key-path", () -> "file:" + key);
    }

    @Test
    void theServiceStaysHealthyAndTellsAboutTheCertificate() throws Exception {
        mockMvc.perform(get("/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("pass"))
                .andExpect(jsonPath("$.checks['certificate:status'][0].status").value("warn"));
    }
}
