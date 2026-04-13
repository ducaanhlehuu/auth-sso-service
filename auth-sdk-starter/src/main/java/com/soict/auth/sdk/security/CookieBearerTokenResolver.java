package com.soict.auth.sdk.security;

import com.soict.auth.common.constants.AuthConstants;
import com.soict.auth.sdk.util.CookieUtils;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;

/**
 * Đọc Bearer token từ HttpOnly cookie thay vì Authorization header.
 *
 * Trong kiến trúc cookie-based stateless:
 * - Browser gửi access_token tự động qua cookie (không cần JS)
 * - Server đọc cookie này và authenticate qua oauth2ResourceServer(jwt)
 *
 * Nếu không có cookie, fallback về Authorization header (để support API clients / Postman).
 */
public class CookieBearerTokenResolver implements BearerTokenResolver {

    @Override
    public String resolve(HttpServletRequest request) {
        // Ưu tiên: đọc từ cookie (browser flow)
        var cookieOpt = CookieUtils.getCookie(request, AuthConstants.ACCESS_TOKEN_COOKIE_NAME);
        if (cookieOpt.isPresent()) {
            return cookieOpt.get().getValue();
        }

        // Fallback: đọc từ Authorization: Bearer header (API client / Postman)
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }

        return null;
    }
}
