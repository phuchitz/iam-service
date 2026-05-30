package com.enterprise.iam.exception;

import org.springframework.http.HttpStatus;

public class TokenException extends BusinessException {

    public TokenException(String message) {
        super(HttpStatus.UNAUTHORIZED, "TOKEN_INVALID", message);
    }

    public TokenException(String message, Throwable cause) {
        super(HttpStatus.UNAUTHORIZED, "TOKEN_INVALID", message);
        initCause(cause);
    }
}
