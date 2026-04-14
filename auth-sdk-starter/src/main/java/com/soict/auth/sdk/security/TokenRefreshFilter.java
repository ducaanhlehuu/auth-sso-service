package com.soict.auth.sdk.security;

import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import com.soict.auth.common.constants.AuthConstants;
import com.soict.auth.sdk.properties.SoictSecurityProperties;
import com.soict.auth.sdk.util.CookieUtils;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.*;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.text.ParseException;
import java.util.Date;
import java.util.Map;
import java.util.Optional;

/**
 * Chạy TRƯỚC BearerTokenAuthenticationFilter trong mỗi request.
 *
 * Flow:
 *   access_token còn hạn? -> pass through
 *   access_token hết hạn + có refresh_token?
 *   ├── Gọi POST /oauth2/token (grant_type=refresh_token)
 *   ├── OK  → set cookie mới + wrap request với token mới
 *   └── Lỗi → xóa cookie → user sẽ bị redirect login
 *   Không có token → pass through (anonymous request)
 */
@Slf4j
@RequiredArgsConstructor
public class TokenRefreshFilter extends OncePerRequestFilter {

    private final SoictSecurityProperties properties;
    private final RestTemplate restTemplate;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        Optional<Cookie> accessCookie  = CookieUtils.getCookie(request, AuthConstants.ACCESS_TOKEN_COOKIE_NAME);
        Optional<Cookie> refreshCookie = CookieUtils.getCookie(request, AuthConstants.REFRESH_TOKEN_COOKIE_NAME);
        boolean needRefresh = (accessCookie.isEmpty() || isExpired(accessCookie.get().getValue()))
                && refreshCookie.isPresent();
        // log.info("Need refresh: {}", needRefresh);
        if (needRefresh) {
            try {
                Map<String, Object> tokenResponse = callRefreshEndpoint(refreshCookie.get().getValue());

                // log.info("Token refreshed successfully: {}", tokenResponse);

                String newAccessToken  = (String) tokenResponse.get("access_token");
                String newRefreshToken = (String) tokenResponse.get("refresh_token");

                // Cập nhật cookie trong response (browser nhận khi response về)
                CookieUtils.addCookie(response, AuthConstants.ACCESS_TOKEN_COOKIE_NAME,
                        newAccessToken, AuthConstants.ACCESS_TOKEN_MAX_AGE);

                if (newRefreshToken != null) {
                    CookieUtils.addCookie(response, AuthConstants.REFRESH_TOKEN_COOKIE_NAME,
                            newRefreshToken, AuthConstants.REFRESH_TOKEN_MAX_AGE);
                }

                // Wrap request để CookieBearerTokenResolver (filter tiếp theo)
                // có thể đọc access token MỚI trong cùng request hiện tại.
                // Nếu không wrap: request.getCookies() vẫn trả token cũ đã expired.
                request = new CookieOverrideRequest(request,
                        AuthConstants.ACCESS_TOKEN_COOKIE_NAME, newAccessToken);

                log.debug("Access token refreshed for: {}", ((HttpServletRequest) request).getRequestURI());

            } catch (Exception e) {
                log.warn("Refresh token failed ({}), clearing cookies → user will re-login", e.getMessage());
                CookieUtils.deleteCookie(request, response, AuthConstants.ACCESS_TOKEN_COOKIE_NAME);
                CookieUtils.deleteCookie(request, response, AuthConstants.REFRESH_TOKEN_COOKIE_NAME);
                // Không redirect ở đây — để BearerTokenAuthenticationFilter xử lý
                // nếu endpoint yêu cầu auth → Spring sẽ redirect /login tự động
            }
        }

        filterChain.doFilter(request, response);
    }

    /**
     * Parse JWT local (không verify signature) để đọc claim 'exp'.
     * An toàn vì: chỉ dùng để quyết định refresh, không dùng cho auth.
     * BearerTokenAuthenticationFilter vẫn verify signature đầy đủ sau đó.
     * Dev note: kể cả giả mạo thì vẫn lấy cái mới về, sợ ddos thì thêm rate limit
     *
     * @return true nếu token đã hết hạn hoặc không parse được
     */
    boolean isExpired(String token) {
        try {
            JWT jwt = JWTParser.parse(token);
            Date exp = jwt.getJWTClaimsSet().getExpirationTime();
            return exp == null || exp.before(new Date());
        } catch (ParseException e) {
            log.warn("Cannot parse JWT to check expiry, treating as expired");
            return true;
        }
    }

    /**
     * Gọi /oauth2/token với refresh_token grant.
     * Dùng HTTP Basic Auth: Authorization: Basic base64(clientId:clientSecret)
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> callRefreshEndpoint(String refreshToken) {
        String tokenUri = properties.getIssuerUri() + "/oauth2/token";

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        headers.setBasicAuth(properties.getClientId(), properties.getClientSecret());

        MultiValueMap<String, String> body = new LinkedMultiValueMap<>();
        body.add("grant_type", "refresh_token");
        body.add("refresh_token", refreshToken);

        ResponseEntity<Map> resp = restTemplate.exchange(
                tokenUri, HttpMethod.POST, new HttpEntity<>(body, headers), Map.class);

        if (!resp.getStatusCode().is2xxSuccessful() || resp.getBody() == null) {
            throw new RuntimeException("Token endpoint returned: " + resp.getStatusCode());
        }
        return resp.getBody();
    }
}