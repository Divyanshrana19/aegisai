package com.aegisai.gateway.admin;

import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.policy.PolicyRuleEntity;
import com.aegisai.gateway.policy.PolicyRuleRepository;
import com.aegisai.gateway.policy.RestrictedTermEntity;
import com.aegisai.gateway.policy.RestrictedTermRepository;
import com.aegisai.gateway.policy.TermMatchMode;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('SECURITY_ADMIN')")
public class AdminPolicyController {

    private final PolicyRuleRepository policyRuleRepository;
    private final RestrictedTermRepository restrictedTermRepository;

    public AdminPolicyController(
            PolicyRuleRepository policyRuleRepository,
            RestrictedTermRepository restrictedTermRepository
    ) {
        this.policyRuleRepository = policyRuleRepository;
        this.restrictedTermRepository = restrictedTermRepository;
    }

    public record PolicyRuleDto(
            Long id,
            EntityCategory category,
            PolicyAction action,
            int priority,
            boolean enabled,
            String description,
            Instant updatedAt
    ) {}

    public record CreatePolicyRuleRequest(
            @NotNull EntityCategory category,
            @NotNull PolicyAction action,
            @Min(1) @Max(1000) int priority,
            boolean enabled,
            @NotBlank @Size(max = 512) String description
    ) {}

    public record UpdatePolicyRuleRequest(
            @NotNull PolicyAction action,
            @Min(1) @Max(1000) int priority,
            boolean enabled,
            @NotBlank @Size(max = 512) String description
    ) {}

    public record RestrictedTermDto(
            Long id,
            String term,
            TermMatchMode matchMode,
            PolicyAction action,
            boolean enabled,
            String description,
            Instant createdAt,
            Instant updatedAt
    ) {}

    public record CreateRestrictedTermRequest(
            @NotBlank @Size(min = 2, max = 200) String term,
            @NotNull TermMatchMode matchMode,
            @NotNull PolicyAction action,
            boolean enabled,
            @NotBlank @Size(max = 512) String description
    ) {}

    public record UpdateRestrictedTermRequest(
            @NotNull PolicyAction action,
            boolean enabled,
            @NotBlank @Size(max = 512) String description
    ) {}

    @GetMapping("/policies")
    public List<PolicyRuleDto> listPolicies() {
        return policyRuleRepository.findAllByOrderByPriorityDescCategoryAsc().stream()
                .map(AdminPolicyController::toDto)
                .toList();
    }

    @PostMapping("/policies")
    @Transactional
    public ResponseEntity<PolicyRuleDto> createPolicy(@Valid @RequestBody CreatePolicyRuleRequest req) {
        if (policyRuleRepository.findByCategory(req.category()).isPresent()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Policy rule already exists for category: " + req.category());
        }
        PolicyRuleEntity saved = policyRuleRepository.save(new PolicyRuleEntity(
                req.category(),
                req.action(),
                req.priority(),
                req.enabled(),
                req.description().trim()
        ));
        return ResponseEntity.status(HttpStatus.CREATED).body(toDto(saved));
    }

    @PutMapping("/policies/{id}")
    @Transactional
    public PolicyRuleDto updatePolicy(@PathVariable Long id, @Valid @RequestBody UpdatePolicyRuleRequest req) {
        PolicyRuleEntity rule = policyRuleRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Policy rule not found"));
        rule.setAction(req.action());
        rule.setPriority(req.priority());
        rule.setEnabled(req.enabled());
        rule.setDescription(req.description().trim());
        return toDto(policyRuleRepository.save(rule));
    }

    @GetMapping("/restricted-terms")
    public List<RestrictedTermDto> listRestrictedTerms() {
        return restrictedTermRepository.findAllByOrderByIdAsc().stream()
                .map(AdminPolicyController::toDto)
                .toList();
    }

    @PostMapping("/restricted-terms")
    @Transactional
    public ResponseEntity<RestrictedTermDto> createRestrictedTerm(@Valid @RequestBody CreateRestrictedTermRequest req) {
        String normalizedTerm = req.term().trim();
        if (normalizedTerm.length() < 2) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Restricted term must be at least 2 characters");
        }
        if (restrictedTermRepository.existsByTermIgnoreCaseAndMatchMode(normalizedTerm, req.matchMode())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Restricted term already exists with this match mode");
        }
        RestrictedTermEntity saved = restrictedTermRepository.save(new RestrictedTermEntity(
                normalizedTerm,
                req.matchMode(),
                req.action(),
                req.enabled(),
                req.description().trim()
        ));
        return ResponseEntity.status(HttpStatus.CREATED).body(toDto(saved));
    }

    @PutMapping("/restricted-terms/{id}")
    @Transactional
    public RestrictedTermDto updateRestrictedTerm(@PathVariable Long id, @Valid @RequestBody UpdateRestrictedTermRequest req) {
        RestrictedTermEntity entity = restrictedTermRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Restricted term not found"));
        entity.setAction(req.action());
        entity.setEnabled(req.enabled());
        entity.setDescription(req.description().trim());
        return toDto(restrictedTermRepository.save(entity));
    }

    @DeleteMapping("/restricted-terms/{id}")
    @Transactional
    public ResponseEntity<Void> deleteRestrictedTerm(@PathVariable Long id) {
        if (!restrictedTermRepository.existsById(id)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Restricted term not found");
        }
        restrictedTermRepository.deleteById(id);
        return ResponseEntity.noContent().build();
    }

    private static PolicyRuleDto toDto(PolicyRuleEntity e) {
        return new PolicyRuleDto(
                e.getId(),
                e.getCategory(),
                e.getAction(),
                e.getPriority(),
                e.isEnabled(),
                e.getDescription(),
                e.getUpdatedAt()
        );
    }

    private static RestrictedTermDto toDto(RestrictedTermEntity e) {
        return new RestrictedTermDto(
                e.getId(),
                e.getTerm(),
                e.getMatchMode(),
                e.getAction(),
                e.isEnabled(),
                e.getDescription(),
                e.getCreatedAt(),
                e.getUpdatedAt()
        );
    }
}
