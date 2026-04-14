package com.soict.auth.server.user;

import org.springframework.security.oauth2.core.user.OAuth2User;

public interface AppUserService {
    
    /**
     * Registers a new user via standard form login framework.
     */
    void registerUser(String username, String email, String password);

    /**
     * Finds an existing user or creates a new one based on OAuth2 sign in data.
     */
    AppUser processOAuth2User(OAuth2User oAuth2User, String registrationId);
}
