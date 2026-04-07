package com.soict.auth.common.error;

public enum AuthErrorCode {

    INVALID_CREDENTIALS("AUTH_001", "Invalid username or password"),
    USER_DISABLED("AUTH_002", "User is disabled"),
    CLIENT_NOT_FOUND("AUTH_003", "Unknown OAuth2 client"),
    INVALID_REDIRECT("AUTH_004", "Redirect URI not allowed for this client"),
    TOKEN_INVALID("AUTH_005", "Token is invalid or expired");

    private final String code;
    private final String message;

    AuthErrorCode(String code, String message) {
        this.code = code;
        this.message = message;
    }

    public String getCode() {
        return code;
    }

    public String getMessage() {
        return message;
    }
}
