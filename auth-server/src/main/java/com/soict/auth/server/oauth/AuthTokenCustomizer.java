package com.soict.auth.server.oauth;

import com.soict.auth.common.constants.AuthConstants;
import com.soict.auth.server.security.AuthUserDetails;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

import java.util.HashSet;
import java.util.Set;
import java.util.stream.Collectors;

@Component
public class AuthTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    @Override
    /**
     * custom việc thêm claims vào access token trước khi jwt được signed và return
     */
    public void customize(JwtEncodingContext context) {
        // check access token để tránh thêm nhầm vào refresh token
        if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
            return;
        }
        Authentication principal = context.getPrincipal();
        Object p = principal.getPrincipal();
        if (!(p instanceof UserDetails user)) {
            return;
        }
        Set<String> roles = user.getAuthorities().stream().map(GrantedAuthority::getAuthority)
                .collect(Collectors.toCollection(HashSet::new));
        context.getClaims().claim(AuthConstants.CLAIM_ROLES, roles);
        context.getClaims().claim(AuthConstants.CLAIM_PERMISSIONS, new HashSet<>());
        if (user instanceof AuthUserDetails aud) {
            context.getClaims().claim("email", aud.getEmail());
            context.getClaims().claim("tier", aud.getTier());
        }
    }
}
