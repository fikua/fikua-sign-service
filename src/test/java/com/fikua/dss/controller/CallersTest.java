package com.fikua.dss.controller;

import com.fikua.dss.audit.AuditEvents;
import com.fikua.dss.audit.AuditEvents.Reason;
import com.fikua.dss.controller.Callers.Caller;
import com.fikua.dss.service.AccessTokens;
import com.fikua.dss.service.CertificateNotInForceException;
import com.fikua.dss.service.CredentialService;
import com.fikua.dss.service.CredentialService.Credential;
import com.fikua.dss.service.CredentialService.User;
import com.fikua.dss.service.TokenService;
import com.fikua.dss.support.TestCa;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/** With an expired certificate, the SAD is still checked and spent first. */
class CallersTest {

    private static final String USER = "user-a";
    private static final String CREDENTIAL = "cred-1";
    private static final List<byte[]> HASHES = List.of(new byte[32]);

    private final TokenService tokens = mock(TokenService.class);
    private final CredentialService credentials = mock(CredentialService.class);
    private final AuditEvents audit = mock(AuditEvents.class);
    private final Callers callers = new Callers(tokens, mock(AccessTokens.class), credentials, audit);
    private final Caller caller = Caller.of(new User(USER, "secret", List.of()));

    @BeforeEach
    void anExpiredCredential() {
        var pair = TestCa.newPair("secp256r1");
        var now = Instant.now();
        var expired = new TestCa("CN=Test CA").issue(pair.getPublic(), false, now.minus(Duration.ofDays(2)),
                now.minus(Duration.ofDays(1)), KeyUsage.nonRepudiation);
        when(credentials.credential(USER, CREDENTIAL)).thenReturn(
                new Credential(CREDENTIAL, USER, "password", List.of(expired), List.of(), pair.getPrivate()));
    }

    @Test
    void aSadThatIsNotValidIsRefusedAsSuch() {
        when(tokens.spendSad(USER, "bogus", CREDENTIAL, 1, HASHES)).thenReturn(false);

        assertThat(callers.authorized(caller, "bogus", CREDENTIAL, 1, HASHES)).isNull();

        verify(audit).refused(USER, Reason.INVALID_SAD);
        verifyNoMoreInteractions(audit);
    }

    @Test
    void aValidSadIsSpentAndTheCertificateRefused() {
        when(tokens.spendSad(USER, "sad", CREDENTIAL, 1, HASHES)).thenReturn(true);

        assertThatThrownBy(() -> callers.authorized(caller, "sad", CREDENTIAL, 1, HASHES))
                .isInstanceOf(CertificateNotInForceException.class);

        verify(tokens).spendSad(USER, "sad", CREDENTIAL, 1, HASHES);
        verify(audit).refused(USER, CREDENTIAL, Reason.INVALID_CERTIFICATE_TO_SIGN);
        verifyNoMoreInteractions(audit);
    }
}
