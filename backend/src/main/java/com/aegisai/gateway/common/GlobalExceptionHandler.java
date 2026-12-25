package com.aegisai.gateway.common;

import java.time.Instant;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.server.ResponseStatusException;

@RestControllerAdvice
public class GlobalExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    public record SafeErrorResponse(
            Instant timestamp,
            int status,
            String error,
            String message,
            String errorId
    ) {}

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<SafeErrorResponse> handleValidation(MethodArgumentNotValidException ex) {
        String fieldMsg = ex.getBindingResult().getFieldErrors().stream()
                .findFirst()
                .map(FieldError::getField)
                .map(field -> "Invalid request field: " + field)
                .orElse("Invalid request payload");
        return build(HttpStatus.BAD_REQUEST, "VALIDATION_ERROR", fieldMsg);
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<SafeErrorResponse> handleBadRequest(IllegalArgumentException ex) {
        return build(HttpStatus.BAD_REQUEST, "BAD_REQUEST", ex.getMessage());
    }

    @ExceptionHandler(ResponseStatusException.class)
    public ResponseEntity<SafeErrorResponse> handleStatus(ResponseStatusException ex) {
        HttpStatus status = HttpStatus.resolve(ex.getStatusCode().value());
        HttpStatus resolved = status != null ? status : HttpStatus.BAD_REQUEST;
        String msg = ex.getReason() != null ? ex.getReason() : resolved.getReasonPhrase();
        return build(resolved, resolved.name(), msg);
    }

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<SafeErrorResponse> handleAuth(AuthenticationException ex) {
        return build(HttpStatus.UNAUTHORIZED, "UNAUTHORIZED", "Authentication required or invalid credentials");
    }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<SafeErrorResponse> handleDenied(AccessDeniedException ex) {
        return build(HttpStatus.FORBIDDEN, "FORBIDDEN", "Insufficient permissions for this operation");
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<SafeErrorResponse> handleUnexpected(Exception ex) {
        String errorId = UUID.randomUUID().toString();
        // Never log raw prompts, request bodies, or sensitive exception payloads
        log.error("Unhandled gateway exception [errorId={}, type={}]", errorId, ex.getClass().getSimpleName());
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(
                new SafeErrorResponse(
                        Instant.now(),
                        HttpStatus.INTERNAL_SERVER_ERROR.value(),
                        "INTERNAL_ERROR",
                        "Request failed safely. Reference errorId: " + errorId,
                        errorId
                )
        );
    }

    private ResponseEntity<SafeErrorResponse> build(HttpStatus status, String code, String message) {
        return ResponseEntity.status(status).body(
                new SafeErrorResponse(Instant.now(), status.value(), code, message, UUID.randomUUID().toString())
        );
    }
}
