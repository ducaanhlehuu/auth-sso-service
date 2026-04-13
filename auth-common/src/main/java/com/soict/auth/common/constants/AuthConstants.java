package com.soict.auth.common.constants;

public final class AuthConstants {

    public static final String CLAIM_ROLES = "roles";
    public static final String CLAIM_PERMISSIONS = "permissions";
    public static final String OAUTH2_AUTH_REQUEST_COOKIE_NAME = "oauth2_auth_request";
    public static final String REDIRECT_URI_PARAM_COOKIE_NAME = "redirect_uri";
    public static final String ACCESS_TOKEN_COOKIE_NAME = "access_token";
    public static final String REFRESH_TOKEN_COOKIE_NAME = "refresh_token";
    public static final int ACCESS_TOKEN_MAX_AGE = 5 * 60; // 5 minutes
    public static final int REFRESH_TOKEN_MAX_AGE = 24 * 60 * 60; // 1 days

    private AuthConstants() {
    }
}
