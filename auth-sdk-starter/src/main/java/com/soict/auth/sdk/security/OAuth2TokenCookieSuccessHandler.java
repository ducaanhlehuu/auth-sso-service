package com.soict.auth.sdk.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Component;

import com.soict.auth.common.constants.AuthConstants;
import com.soict.auth.sdk.util.CookieUtils;

import java.io.IOException;

/**
 * Sau khi OAuth2 login thành công: 1. Extract access_token + refresh_token từ
 * OAuth2AuthorizedClient 2. Set vào HttpOnly cookie (SameSite=Lax, không Secure
 * cho local dev) 3. Xóa session → stateless từ đây 4. Redirect về trang chính
 */
@Slf4j
public class OAuth2TokenCookieSuccessHandler implements AuthenticationSuccessHandler {

    private final OAuth2AuthorizedClientService authorizedClientService;

    public OAuth2TokenCookieSuccessHandler(OAuth2AuthorizedClientService authorizedClientService) {
        this.authorizedClientService = authorizedClientService;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
            Authentication authentication) throws IOException {

        OAuth2AuthenticationToken oauthToken = (OAuth2AuthenticationToken) authentication;

        OAuth2AuthorizedClient client = authorizedClientService
                .loadAuthorizedClient(oauthToken.getAuthorizedClientRegistrationId(), oauthToken.getName());

        if (client == null) {
            log.error("OAuth2AuthorizedClient not found for principal: {}", oauthToken.getName());
            response.sendRedirect("/error");
            return;
        }

        String accessToken = client.getAccessToken().getTokenValue();
        String refreshToken = client.getRefreshToken() != null ? client.getRefreshToken().getTokenValue() : null;

        log.debug("Setting access_token cookie for: {}", oauthToken.getName());

        // Set cookie — CookieUtils.addCookie() dùng header để support SameSite=Lax
        // Không dùng Secure=true vì local dev chạy HTTP

        CookieUtils.addCookie(response, AuthConstants.ACCESS_TOKEN_COOKIE_NAME, accessToken,
                AuthConstants.ACCESS_TOKEN_MAX_AGE);
        if (refreshToken != null) {
            CookieUtils.addCookie(response, AuthConstants.REFRESH_TOKEN_COOKIE_NAME, refreshToken,
                    AuthConstants.REFRESH_TOKEN_MAX_AGE);
        }

        if (authentication.getPrincipal() instanceof OidcUser oidcUser) {
            String idTokenValue = oidcUser.getIdToken().getTokenValue();
            CookieUtils.addCookie(response, "id_token", idTokenValue, AuthConstants.REFRESH_TOKEN_MAX_AGE);
        }

        // Xóa session → stateless hoàn toàn sau bước này
        // Các request tiếp theo sẽ authenticate qua JWT cookie
        // (CookieBearerTokenResolver)
        var session = request.getSession(false); // null nếu không có session
        if (session != null) {
            log.info("auto invalidate session");
            session.invalidate();
        }

        response.sendRedirect("/blog");
    }
}