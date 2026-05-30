package com.enterprise.iam.dto.response;

import lombok.Builder;
import lombok.Getter;

import java.time.Instant;
import java.util.Map;

@Getter
@Builder
public class ErrorResponse {

    @Builder.Default
    private Instant timestamp = Instant.now();

    private int status;
    private String error;
    private String code;
    private String message;
    private String path;
    private String requestId;
    private Map<String, String> validationErrors;
}
