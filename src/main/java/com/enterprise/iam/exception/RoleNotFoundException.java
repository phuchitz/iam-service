package com.enterprise.iam.exception;

public class RoleNotFoundException extends ResourceNotFoundException {

    public RoleNotFoundException(String roleName) {
        super("Role", "name", roleName);
    }
}
