package com.soict.auth.server.security;

import com.soict.auth.server.user.AppUser;
import com.soict.auth.server.user.AppUserService;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;


/**
 * Handles Google Login (or any other OAuth2 Provider).
 * Auto-registers the user if they don't exist in our DB.
 */
@Slf4j
@RequiredArgsConstructor
@Service
public class CustomOAuth2UserService extends DefaultOAuth2UserService {

    private final AppUserService appUserService;

    @Override
    public OAuth2User loadUser(OAuth2UserRequest userRequest) throws OAuth2AuthenticationException {
        // Delegate to the default implementation for loading the user from Google
        OAuth2User oAuth2User = super.loadUser(userRequest);

        String registrationId = userRequest.getClientRegistration().getRegistrationId();
        
        // Delegate business logic to Service
        AppUser user = appUserService.processOAuth2User(oAuth2User, registrationId);

        // Map the DB user back into AuthUserDetails so our Authorization Server knows the roles/claims
        AuthUserDetails authUser = AuthUserDetails.from(user);
        authUser.setAttributes(oAuth2User.getAttributes());
        return authUser;
    }
}
