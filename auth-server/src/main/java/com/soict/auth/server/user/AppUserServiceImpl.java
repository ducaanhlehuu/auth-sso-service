package com.soict.auth.server.user;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class AppUserServiceImpl implements AppUserService {

    private final AppUserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public void registerUser(String username, String email, String password) {
        if (userRepository.findByUsername(username).isPresent()) {
            throw new IllegalArgumentException("Username is already taken");
        }

        AppUser user = new AppUser();
        user.setUsername(username);
        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(password));
        user.setRoles(Set.of("ROLE_USER"));
        user.setTier("FREE");
        user.setEnabled(true);

        userRepository.save(user);
        log.info("Successfully registered new user via form: {}", username);
    }

    @Override
    public AppUser processOAuth2User(OAuth2User oAuth2User, String registrationId) {
        String email = oAuth2User.getAttribute("email");
        if (email == null) {
            log.error("OAuth2 provider did not return an email address.");
            throw new OAuth2AuthenticationException("Email not found from OAuth2 provider");
        }

        String username = email; // take email as username
        Optional<AppUser> existingUser = userRepository.findByUsername(username);

        if (existingUser.isEmpty()) {
            log.info("Auto-registering new user from {}: {}", registrationId, email);
            AppUser user = new AppUser();
            user.setUsername(username);
            user.setPassword(passwordEncoder.encode(UUID.randomUUID().toString()));
            user.setEmail(email);
            user.setEnabled(true);
            user.setTier("FREE");
            user.setRoles(Set.of("ROLE_USER"));
            return userRepository.save(user);
        }

        log.debug("User already exists, proceeding with login: {}", existingUser.get().getUsername());
        return existingUser.get();
    }
}
