package com.aegisai.gateway.audit;

import com.aegisai.gateway.common.PolicyAction;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

/**
 * Metadata-only audit event entity (Section 11.1).
 * NEVER stores raw prompts, original PII, decrypted token mappings, or full responses.
 */
@Entity
@Table(name = "audit_events")
public class AuditEventEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "request_id", nullable = false, unique = true, length = 64)
    private String requestId;

    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(nullable = false, length = 64)
    private String username;

    @Column(name = "user_role", nullable = false, length = 32)
    private String userRole;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "provider_mode", nullable = false, length = 32)
    private String providerMode;

    @Column(name = "provider_invoked", nullable = false)
    private boolean providerInvoked;

    @Column(name = "detection_categories_json", nullable = false, columnDefinition = "TEXT")
    private String detectionCategoriesJson;

    @Column(name = "detection_count", nullable = false)
    private int detectionCount;

    @Column(name = "policy_decisions_json", nullable = false, columnDefinition = "TEXT")
    private String policyDecisionsJson;

    @Column(name = "final_verdict", nullable = false, length = 16)
    private String finalVerdict;

    @Column(name = "egress_status", nullable = false, length = 32)
    private String egressStatus;

    @Column(name = "response_status", nullable = false, length = 32)
    private String responseStatus;

    @Column(name = "response_leaks_caught", nullable = false)
    private int responseLeaksCaught;

    @Column(name = "tokenised_count", nullable = false)
    private int tokenisedCount;

    @Column(name = "restored_count", nullable = false)
    private int restoredCount;

    @Column(name = "latency_ms", nullable = false)
    private long latencyMs;

    @Column(name = "prompt_hmac_digest", length = 64)
    private String promptHmacDigest;

    @Column(name = "error_code", length = 64)
    private String errorCode;

    protected AuditEventEntity() {}

    public AuditEventEntity(
            String requestId,
            Long userId,
            String username,
            String userRole,
            String providerMode,
            boolean providerInvoked,
            String detectionCategoriesJson,
            int detectionCount,
            String policyDecisionsJson,
            String finalVerdict,
            String egressStatus,
            String responseStatus,
            int responseLeaksCaught,
            int tokenisedCount,
            int restoredCount,
            long latencyMs,
            String promptHmacDigest,
            String errorCode
    ) {
        this.requestId = requestId;
        this.userId = userId;
        this.username = username;
        this.userRole = userRole;
        this.createdAt = Instant.now();
        this.providerMode = providerMode;
        this.providerInvoked = providerInvoked;
        this.detectionCategoriesJson = detectionCategoriesJson;
        this.detectionCount = detectionCount;
        this.policyDecisionsJson = policyDecisionsJson;
        this.finalVerdict = finalVerdict;
        this.egressStatus = egressStatus;
        this.responseStatus = responseStatus;
        this.responseLeaksCaught = responseLeaksCaught;
        this.tokenisedCount = tokenisedCount;
        this.restoredCount = restoredCount;
        this.latencyMs = latencyMs;
        this.promptHmacDigest = promptHmacDigest;
        this.errorCode = errorCode;
    }

    public Long getId() { return id; }
    public String getRequestId() { return requestId; }
    public Long getUserId() { return userId; }
    public String getUsername() { return username; }
    public String getUserRole() { return userRole; }
    public Instant getCreatedAt() { return createdAt; }
    public String getProviderMode() { return providerMode; }
    public boolean isProviderInvoked() { return providerInvoked; }
    public String getDetectionCategoriesJson() { return detectionCategoriesJson; }
    public int getDetectionCount() { return detectionCount; }
    public String getPolicyDecisionsJson() { return policyDecisionsJson; }
    public String getFinalVerdict() { return finalVerdict; }
    public String getEgressStatus() { return egressStatus; }
    public String getResponseStatus() { return responseStatus; }
    public int getResponseLeaksCaught() { return responseLeaksCaught; }
    public int getTokenisedCount() { return tokenisedCount; }
    public int getRestoredCount() { return restoredCount; }
    public long getLatencyMs() { return latencyMs; }
    public String getPromptHmacDigest() { return promptHmacDigest; }
    public String getErrorCode() { return errorCode; }
}
