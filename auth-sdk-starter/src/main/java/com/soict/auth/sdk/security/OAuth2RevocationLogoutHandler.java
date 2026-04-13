package com.soict.auth.sdk.security;

import com.soict.auth.common.constants.AuthConstants;
import com.soict.auth.sdk.properties.SoictSecurityProperties;
import com.soict.auth.sdk.util.CookieUtils;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.*;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestTemplate;

import java.util.Optional;

/**
 * Phase 4 — Logout Handler
 *
 * Thực hiện 2 việc khi user logout:
 * 1. Gọi POST /oauth2/revoke để auth-server vô hiệu hóa refresh_token
 *    → access_token không thể được refresh nữa, tự hết hạn sau TTL
 * 2. Xóa access_token + refresh_token cookie khỏi browser
 *
 * Được wire vào http.logout() trong SecurityAutoConfiguration.
 */
@Slf4j
@RequiredArgsConstructor
public class OAuth2RevocationLogoutHandler implements LogoutHandler {

    private final SoictSecurityProperties properties;
    private final RestTemplate restTemplate;

    @Override
    public void logout(HttpServletRequest request,
                       HttpServletResponse response,
                       Authentication authentication) {

        // 1. Revoke refresh_token trên auth-server
        Optional<jakarta.servlet.http.Cookie> refreshCookie =
                CookieUtils.getCookie(request, AuthConstants.REFRESH_TOKEN_COOKIE_NAME);

        if (refreshCookie.isPresent()) {
            try {
                revokeToken(refreshCookie.get().getValue(), "refresh_token");
                log.debug("Refresh token revoked successfully");
            } catch (Exception e) {
                // Không throw — fail silently, vẫn xóa cookie phía client
                log.warn("Failed to revoke refresh token on auth-server: {}", e.getMessage());
            }
        }

        // 2. Xóa cả 2 cookie khỏi browser (Max-Age=0)
        CookieUtils.deleteCookie(request, response, AuthConstants.ACCESS_TOKEN_COOKIE_NAME);
        CookieUtils.deleteCookie(request, response, AuthConstants.REFRESH_TOKEN_COOKIE_NAME);

        log.debug("Logout cookies cleared");
    }

    /**
     * POST /oauth2/revoke
     * RFC 7009 — OAuth 2.0 Token Revocation
     * Spring Authorization Server expose endpoint này mặc định.
     */
    private void revokeToken(String token, String tokenTypeHint) {
        String revokeUri = properties.getIssuerUri() + "/oauth2/revoke";

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        headers.setBasicAuth(properties.getClientId(), properties.getClientSecret());

        MultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        body.add("token", token);
        body.add("token_type_hint", tokenTypeHint);

        ResponseEntity<Void> resp = restTemplate.exchange(
                revokeUri, HttpMethod.POST, new HttpEntity<>(body, headers), Void.class);

        log.debug("Revoke response: {}", resp.getStatusCode());
    }
}
