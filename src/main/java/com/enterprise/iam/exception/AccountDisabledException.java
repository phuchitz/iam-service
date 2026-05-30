package com.enterprise.iam.exception;

import org.springframework.http.HttpStatus;

public class AccountDisabledException extends BusinessException {

    public AccountDisabledException(String message) {
        super(HttpStatus.FORBIDDEN, "ACCOUNT_DISABLED", message);
    }
}
