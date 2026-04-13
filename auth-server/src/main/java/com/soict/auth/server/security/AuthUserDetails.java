package com.soict.auth.server.security;

import com.soict.auth.server.user.AppUser;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.stream.Collectors;

public class AuthUserDetails implements UserDetails {

    private final String username;
    private final String password;
    private final String email;
    private final boolean enabled;
    private final String tier;
    private final Collection<? extends GrantedAuthority> authorities;

    private AuthUserDetails(String username, String password, String email, boolean enabled,
            Collection<? extends GrantedAuthority> authorities, String tier) {
        this.username = username;
        this.password = password;
        this.email = email;
        this.enabled = enabled;
        this.tier = tier;
        this.authorities = authorities;
    }

    public static AuthUserDetails from(AppUser user) {
        Collection<GrantedAuthority> authorities = user.getRoles().stream().map(SimpleGrantedAuthority::new)
                .collect(Collectors.toSet());
        return new AuthUserDetails(user.getUsername(), user.getPassword(), user.getEmail(), user.isEnabled(),
                authorities, user.getTier());
    }

    /**
     * Used by {@link AuthUserDetailsDeserializer} to reconstruct from JSON (same
     * package).
     */
    static AuthUserDetails fromDeserialized(String username, String password, String email, boolean enabled,
            Collection<? extends GrantedAuthority> authorities, String tier) {
        return new AuthUserDetails(username, password, email, enabled, authorities, tier);
    }

    public String getEmail() {
        return email;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    public String getPassword() {
        return password;
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return true;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    public String getTier() {
        return tier;
    }
}
