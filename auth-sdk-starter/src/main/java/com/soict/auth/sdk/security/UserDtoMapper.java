package com.soict.auth.sdk.security;

import com.soict.auth.common.constants.AuthConstants;
import com.soict.auth.common.dto.UserDTO;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

public final class UserDtoMapper {

    private UserDtoMapper() {
    }

    public static UserDTO fromJwt(Jwt jwt) {
        String sub = jwt.getSubject();
        String username = jwt.getClaimAsString("preferred_username");
        if (username == null) {
            username = jwt.getClaimAsString("name");
        }
        if (username == null) {
            username = sub;
        }
        String email = jwt.getClaimAsString("email");
        List<String> roles = toStringList(jwt.getClaim(AuthConstants.CLAIM_ROLES));
        List<String> permissions = toStringList(jwt.getClaim(AuthConstants.CLAIM_PERMISSIONS));
        return new UserDTO(sub, username, email, roles, permissions);
    }

    public static UserDTO fromOAuth2User(OAuth2User user) {
        String sub = user.getAttribute("sub");
        String username = user.getAttribute("preferred_username");
        if (username == null) {
            username = user.getName();
        }
        String email = user.getAttribute("email");
        List<String> roles = toStringList(user.getAttribute(AuthConstants.CLAIM_ROLES));
        List<String> permissions = toStringList(user.getAttribute(AuthConstants.CLAIM_PERMISSIONS));
        return new UserDTO(sub, username, email, roles, permissions);
    }

    @SuppressWarnings("unchecked")
    private static List<String> toStringList(Object claim) {
        if (claim == null) {
            return Collections.emptyList();
        }
        if (claim instanceof Collection<?> c) {
            List<String> out = new ArrayList<>();
            for (Object o : c) {
                if (o != null) {
                    out.add(o.toString());
                }
            }
            return out;
        }
        return List.of(claim.toString());
    }
}
