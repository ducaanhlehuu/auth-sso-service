package com.soict.auth.server.oauth;

import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.function.Function;

/**
 * Custom OIDC UserInfo mapper — được đăng ký vào OidcConfigurer để phục vụ GET /userinfo.
 *
 * <p>Chiến lược: đọc thẳng các claims từ access token JWT (đã được bake sẵn
 * bởi {@link AuthTokenCustomizer}) — không re-query DB, không tốn thêm I/O.
 *
 * <p>Spec OIDC Core §5.3: chỉ trả claims tương ứng với scopes đã granted.
 */
@Component
public class OidcUserInfoMapper implements Function<OidcUserInfoAuthenticationContext, OidcUserInfo> {

    @Override
    public OidcUserInfo apply(OidcUserInfoAuthenticationContext context) {
        OidcUserInfoAuthenticationToken authentication = context.getAuthentication();

        // Principal của /userinfo là JwtAuthenticationToken (access token đã verified)
        JwtAuthenticationToken principal = (JwtAuthenticationToken) authentication.getPrincipal();
        Map<String, Object> claims = principal.getToken().getClaims();

        return OidcUserInfo.builder()
                // Standard OIDC claims (spec §5.1)
                .subject((String) claims.get("sub"))
                .preferredUsername((String) claims.get("sub"))
                .email((String) claims.get("email"))
                .emailVerified(true)
                // Custom claims — baked vào JWT bởi AuthTokenCustomizer
                .claim("tier",  claims.get("tier"))
                .claim("roles", claims.get("roles"))
                .build();
    }
}
