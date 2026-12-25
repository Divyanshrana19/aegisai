package com.aegisai.gateway.policy;

import com.aegisai.gateway.common.PolicyAction;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "restricted_terms")
public class RestrictedTermEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 200)
    private String term;

    @Enumerated(EnumType.STRING)
    @Column(name = "match_mode", nullable = false, length = 24)
    private TermMatchMode matchMode;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private PolicyAction action;

    @Column(nullable = false)
    private boolean enabled = true;

    @Column(nullable = false, length = 512)
    private String description;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    protected RestrictedTermEntity() {}

    public RestrictedTermEntity(String term, TermMatchMode matchMode, PolicyAction action, boolean enabled, String description) {
        this.term = term;
        this.matchMode = matchMode;
        this.action = action;
        this.enabled = enabled;
        this.description = description;
        this.createdAt = Instant.now();
        this.updatedAt = Instant.now();
    }

    public Long getId() {
        return id;
    }

    public String getTerm() {
        return term;
    }

    public TermMatchMode getMatchMode() {
        return matchMode;
    }

    public PolicyAction getAction() {
        return action;
    }

    public void setAction(PolicyAction action) {
        this.action = action;
        this.updatedAt = Instant.now();
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
        this.updatedAt = Instant.now();
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
        this.updatedAt = Instant.now();
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
