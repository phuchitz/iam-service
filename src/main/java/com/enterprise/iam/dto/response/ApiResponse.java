package com.enterprise.iam.dto.response;

import lombok.Builder;
import lombok.Getter;

import java.time.Instant;

@Getter
@Builder
public class ApiResponse<T> {

    @Builder.Default
    private Instant timestamp = Instant.now();

    private boolean success;
    private String message;
    private String requestId;
    private T data;
}
