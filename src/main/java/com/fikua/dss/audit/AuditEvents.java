package com.fikua.dss.audit;

import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.common.AttributesBuilder;
import io.opentelemetry.api.logs.Logger;
import io.opentelemetry.api.logs.Severity;
import io.opentelemetry.api.metrics.LongCounter;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Audit events of the signature service (fikua-docs ADR 0014, section 1).
 *
 * <p>Each event is an OpenTelemetry log record with {@code event.domain = audit},
 * a stable {@code event.name} and only the attributes of the catalogue below. The
 * platform Collector sends them to the audit stream and to the locked archive, where
 * they cannot be corrected for five years: an event or attribute is added here only
 * after the catalogue has been reviewed. Events are emitted after the action is done.
 *
 * <table>
 *   <caption>Catalogue</caption>
 *   <tr><th>event.name</th><th>When</th><th>Attributes</th></tr>
 *   <tr><td>token.issued</td><td>an access token was issued to a user</td>
 *       <td>user.id</td></tr>
 *   <tr><td>credential.authorized</td><td>a SAD was issued for a credential</td>
 *       <td>user.id, credential.id</td></tr>
 *   <tr><td>credential.signed</td><td>hashes or documents were signed</td>
 *       <td>user.id, credential.id, signature.count, csc.version</td></tr>
 *   <tr><td>auth.rejected</td><td>a client, token, SAD, authorization data or certificate out of its
 *       validity was refused</td>
 *       <td>user.id (only when it is a known user), reason; credential.id only with the reason
 *       invalid_certificate (reviewed on 2026-12-26)</td></tr>
 *   <tr><td>admin.user.created, .adopted, .activated, .deactivated, .secret_rotated</td>
 *       <td>an administrator did it to a user</td><td>admin.id, user.id</td></tr>
 *   <tr><td>admin.credential.created, .csr_downloaded, .certificate_installed, .password_rotated, .revoked</td>
 *       <td>an administrator did it to a credential</td><td>admin.id, user.id, credential.id</td></tr>
 * </table>
 *
 * <p>{@code user.id} is the OAuth2 client id of the user (CSC v2). Until 0.8.0 the
 * same value was called {@code tenant.client_id}, and the metric label {@code tenant}:
 * records archived before 0.9.0 carry the old names (reviewed on 2026-11-22).
 *
 * <p>No hash, document, IP address or personal name is ever an attribute.
 *
 * <p>Every event is also counted in {@code dss.business.operations} (fikua-docs
 * observability convention, OBS-09), labelled {@code operation}, {@code outcome},
 * {@code user} and, for a rejection, {@code error.type}. Dashboards read the counter;
 * the archive keeps the events.
 */
@Component
public class AuditEvents {

    static final String INSTRUMENTATION_SCOPE = "com.fikua.dss.audit";

    static final AttributeKey<String> EVENT_DOMAIN = AttributeKey.stringKey("event.domain");
    static final AttributeKey<String> EVENT_NAME = AttributeKey.stringKey("event.name");
    static final AttributeKey<String> USER = AttributeKey.stringKey("user.id");
    static final AttributeKey<String> ADMINISTRATOR = AttributeKey.stringKey("admin.id");
    static final AttributeKey<String> CREDENTIAL = AttributeKey.stringKey("credential.id");
    static final AttributeKey<Long> SIGNATURE_COUNT = AttributeKey.longKey("signature.count");
    static final AttributeKey<String> CSC_VERSION = AttributeKey.stringKey("csc.version");
    static final AttributeKey<String> REASON = AttributeKey.stringKey("reason");

    static final AttributeKey<String> OPERATION = AttributeKey.stringKey("operation");
    static final AttributeKey<String> OUTCOME = AttributeKey.stringKey("outcome");
    static final AttributeKey<String> ERROR_TYPE = AttributeKey.stringKey("error.type");
    static final AttributeKey<String> USER_LABEL = AttributeKey.stringKey("user");
    private static final String SUCCESS = "success";

    /** Reasons for {@code auth.rejected}, with the business operation each one refuses. */
    public enum Reason {
        INVALID_CLIENT("invalid_client", "token.issue"),
        INVALID_TOKEN("invalid_token", "request.authenticate"),
        INVALID_AUTHORIZATION_DATA("invalid_authorization_data", "credential.authorize"),
        INVALID_SAD("invalid_sad", "credential.sign"),
        INVALID_CERTIFICATE_TO_AUTHORIZE("invalid_certificate", "credential.authorize"),
        INVALID_CERTIFICATE_TO_SIGN("invalid_certificate", "credential.sign");

        private final String value;
        private final String operation;

        Reason(String value, String operation) {
            this.value = value;
            this.operation = operation;
        }
    }

    private final Logger logger;
    private final LongCounter operations;

    /** Uses the application's OpenTelemetry instance; a no-op one when there is none. */
    @Autowired
    public AuditEvents(ObjectProvider<OpenTelemetry> openTelemetry) {
        this(openTelemetry.getIfAvailable(OpenTelemetry::noop));
    }

    AuditEvents(OpenTelemetry openTelemetry) {
        this.logger = openTelemetry.getLogsBridge().loggerBuilder(INSTRUMENTATION_SCOPE).build();
        this.operations = openTelemetry.getMeter(INSTRUMENTATION_SCOPE)
                .counterBuilder("dss.business.operations")
                .setDescription("Business operations of the signature service, by operation, outcome and user")
                .setUnit("{operation}")
                .build();
    }

    public void tokenIssued(String userId) {
        emit("token.issued", Attributes.builder().put(USER, userId));
        count("token.issue", SUCCESS, userId, null);
    }

    public void credentialAuthorized(String userId, String credentialId) {
        emit("credential.authorized", Attributes.builder()
                .put(USER, userId)
                .put(CREDENTIAL, credentialId));
        count("credential.authorize", SUCCESS, userId, null);
    }

    public void credentialSigned(String userId, String credentialId, int signatureCount, String cscVersion) {
        emit("credential.signed", Attributes.builder()
                .put(USER, userId)
                .put(CREDENTIAL, credentialId)
                .put(SIGNATURE_COUNT, signatureCount)
                .put(CSC_VERSION, cscVersion));
        count("credential.sign", SUCCESS, userId, null);
    }

    /**
     * An operation of the administration API, done.
     *
     * @param administratorId the subject of the administrator's token, a pseudonym
     * @param credentialId    null when it is of the user
     */
    public void administered(String name, String administratorId, String userId, String credentialId) {
        var attributes = Attributes.builder().put(ADMINISTRATOR, administratorId).put(USER, userId);
        if (credentialId != null) {
            attributes.put(CREDENTIAL, credentialId);
        }
        emit(name, attributes);
        count(name, SUCCESS, userId, null);
    }

    /**
     * @param knownUserId the user, only when the caller is a known user;
     *                    null otherwise (never a value the caller made up)
     */
    public void refused(String knownUserId, Reason reason) {
        refused(knownUserId, null, reason);
    }

    /** @param ownCredentialId the credential, only when it is this user's; null otherwise */
    public void refused(String knownUserId, String ownCredentialId, Reason reason) {
        var attributes = Attributes.builder().put(REASON, reason.value);
        if (knownUserId != null) {
            attributes.put(USER, knownUserId);
        }
        if (ownCredentialId != null) {
            attributes.put(CREDENTIAL, ownCredentialId);
        }
        emit("auth.rejected", attributes);
        count(reason.operation, "rejected", knownUserId, reason.value);
    }

    private void count(String operation, String outcome, String userId, String errorType) {
        var labels = Attributes.builder()
                .put(OPERATION, operation)
                .put(OUTCOME, outcome)
                .put(USER_LABEL, userId != null ? userId : "unknown");
        if (errorType != null) {
            labels.put(ERROR_TYPE, errorType);
        }
        operations.add(1, labels.build());
    }

    private void emit(String name, AttributesBuilder attributes) {
        logger.logRecordBuilder()
                .setSeverity(Severity.INFO)
                .setSeverityText("INFO")
                .setBody(name)
                .setAllAttributes(attributes
                        .put(EVENT_DOMAIN, "audit")
                        .put(EVENT_NAME, name)
                        .build())
                .emit();
    }
}
