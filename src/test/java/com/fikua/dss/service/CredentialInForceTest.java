package com.fikua.dss.service;

import com.fikua.dss.service.CredentialService.Credential;
import com.fikua.dss.support.TestCa;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The exact limits of a certificate's validity: both ends are in it. */
class CredentialInForceTest {

    private static final Instant FROM = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant TO = Instant.parse("2027-01-01T00:00:00Z");

    private final Credential credential = credential();

    @Test
    void bothEndsAreInForce() {
        assertThatCode(() -> credential.requireInForce(FROM)).doesNotThrowAnyException();
        assertThatCode(() -> credential.requireInForce(TO)).doesNotThrowAnyException();
    }

    @Test
    void afterTheEndItHasExpired() {
        var after = TO.plusMillis(1);
        assertThatThrownBy(() -> credential.requireInForce(after))
                .isInstanceOf(CertificateNotInForceException.class).hasMessageContaining("has expired");
    }

    @Test
    void beforeTheStartItIsNotYetValid() {
        var before = FROM.minusMillis(1);
        assertThatThrownBy(() -> credential.requireInForce(before))
                .isInstanceOf(CertificateNotInForceException.class).hasMessageContaining("not yet valid");
    }

    private static Credential credential() {
        var pair = TestCa.newPair("secp256r1");
        var leaf = new TestCa("CN=Test CA").issue(pair.getPublic(), false, FROM, TO, KeyUsage.nonRepudiation);
        return new Credential("cred", "user", "password", List.of(leaf), List.of(), pair.getPrivate());
    }
}
