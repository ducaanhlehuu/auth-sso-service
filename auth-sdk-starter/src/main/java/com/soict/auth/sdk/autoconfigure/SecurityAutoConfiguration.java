package com.soict.auth.sdk.autoconfigure;

import com.soict.auth.common.constants.AuthConstants;
import com.soict.auth.sdk.config.SoictWebMvcConfigurer;
import com.soict.auth.sdk.properties.SoictSecurityProperties;
import com.soict.auth.sdk.security.CookieBearerTokenResolver;
import com.soict.auth.sdk.security.OAuth2RevocationLogoutHandler;
import com.soict.auth.sdk.security.OAuth2TokenCookieSuccessHandler;
import jakarta.servlet.http.Cookie;
import com.soict.auth.sdk.util.CookieUtils;
import com.soict.auth.sdk.security.TokenRefreshFilter;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrations;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

@AutoConfiguration
@EnableWebSecurity
@EnableConfigurationProperties(SoictSecurityProperties.class)
@Import(SoictWebMvcConfigurer.class)
@ConditionalOnClass(JwtDecoder.class)
@ConditionalOnProperty(prefix = "soict.security", name = "issuer-uri")
public class SecurityAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public ClientRegistrationRepository clientRegistrationRepository(SoictSecurityProperties props) {
        ClientRegistration registration = ClientRegistrations
                .fromIssuerLocation(props.getIssuerUri())
                .registrationId(props.getClientRegistrationId())
                .clientId(props.getClientId())
                .clientSecret(props.getClientSecret())
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .scope("openid", "profile", "read")
                .build();
        return new InMemoryClientRegistrationRepository(registration);
    }

    @Bean
    @ConditionalOnMissingBean
    /**
     * Decoder, gọi issuer lấy public key để mà check valid jwt
     * 
     * @param props
     * @return
     */
    public JwtDecoder jwtDecoder(SoictSecurityProperties props) {
        return JwtDecoders.fromIssuerLocation(props.getIssuerUri());
    }

    /**
     * Đọc roles từ JWT claim "roles" và thêm vào authorities.
     */
    @Bean
    @ConditionalOnMissingBean(JwtAuthenticationConverter.class)
    public JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtGrantedAuthoritiesConverter scopeConverter = new JwtGrantedAuthoritiesConverter();
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            Collection<GrantedAuthority> authorities = new ArrayList<>(scopeConverter.convert(jwt));
            System.out.println("jwt = " + jwt.toString());
            List<String> roles = jwt.getClaim(AuthConstants.CLAIM_ROLES);
            if (roles != null) {
                for (String r : roles) {
                    if (r != null && !r.isBlank()) {
                        authorities.add(new SimpleGrantedAuthority(r));
                    }
                }
            }
            return authorities;
        });
        return converter;
    }


    @Bean
    @ConditionalOnMissingBean
    public OAuth2TokenCookieSuccessHandler oAuth2TokenCookieSuccessHandler(
            OAuth2AuthorizedClientService authorizedClientService) {
        return new OAuth2TokenCookieSuccessHandler(authorizedClientService);
    }

    @Bean
    @ConditionalOnMissingBean
    public CookieBearerTokenResolver cookieBearerTokenResolver() {
        return new CookieBearerTokenResolver();
    }

    /** RestTemplate dùng riêng cho SDK, tránh xung đột với bean của host app. */
    @Bean("sdkRestTemplate")
    @ConditionalOnMissingBean(name = "sdkRestTemplate")
    public RestTemplate sdkRestTemplate() {
        return new RestTemplate();
    }

    /**
     * Phase 3 — auto refresh access token trước mỗi request.
     */
    @Bean
    @ConditionalOnMissingBean
    public TokenRefreshFilter tokenRefreshFilter(SoictSecurityProperties props,
                                                  RestTemplate sdkRestTemplate) {
        return new TokenRefreshFilter(props, sdkRestTemplate);
    }

    /**
     * Phase 4 — revoke refresh_token trên auth-server + xóa cookie khi logout.
     */
    @Bean
    @ConditionalOnMissingBean
    public OAuth2RevocationLogoutHandler oAuth2RevocationLogoutHandler(
            SoictSecurityProperties props, RestTemplate sdkRestTemplate) {
        return new OAuth2RevocationLogoutHandler(props, sdkRestTemplate);
    }

    @Bean
    public LogoutSuccessHandler oidcLogoutSuccessHandler(SoictSecurityProperties properties) {
        return (request, response, authentication) -> {
            String idTokenHint = CookieUtils.getCookie(request, "id_token")
                    .map(Cookie::getValue).orElse("");
            
            String idpLogoutUrl = properties.getIssuerUri() + "/connect/logout";
            if (!idTokenHint.isEmpty()) {
                String baseUrl = ServletUriComponentsBuilder.fromContextPath(request).build().toUriString() + "/";
                idpLogoutUrl += "?id_token_hint=" + idTokenHint + "&post_logout_redirect_uri=" + URLEncoder.encode(baseUrl, StandardCharsets.UTF_8);
            }
            response.sendRedirect(idpLogoutUrl);
        };
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE + 10)
    public SecurityFilterChain soictSecurityFilterChain(
            HttpSecurity http,
            JwtDecoder jwtDecoder,
            JwtAuthenticationConverter jwtAuthenticationConverter,
            OAuth2TokenCookieSuccessHandler successHandler,
            CookieBearerTokenResolver cookieBearerTokenResolver,
            TokenRefreshFilter tokenRefreshFilter,
            OAuth2RevocationLogoutHandler revocationLogoutHandler,
            SoictSecurityProperties properties) throws Exception {

        http.csrf(csrf -> csrf.disable());

        // OAuth2 login flow cần session tạm để lưu state parameter.
        // Sau login, successHandler invalidate session → stateless.
        // IF_REQUIRED: tạo session khi cần (OAuth2 flow), không tạo cho JWT auth.
        http.sessionManagement(session ->
                session.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED));

        // Chỉ /oauth2/redirect mới bắt buộc authenticated (trigger login).
        // Mọi trang khác: permitAll — người dùng tự chọn khi nào login.
        http.authorizeHttpRequests(auth -> auth
                .requestMatchers(new AntPathRequestMatcher("/oauth2/redirect")).authenticated()
                .anyRequest().permitAll());

        http.oauth2Login(oauth2 -> oauth2.successHandler(successHandler));
        http.addFilterBefore(tokenRefreshFilter, BearerTokenAuthenticationFilter.class);

        http.logout(logout -> logout
                .logoutUrl("/logout")
                .addLogoutHandler(revocationLogoutHandler)
                .logoutSuccessHandler(oidcLogoutSuccessHandler(properties))
                .deleteCookies(AuthConstants.ACCESS_TOKEN_COOKIE_NAME, AuthConstants.REFRESH_TOKEN_COOKIE_NAME, "id_token")
                .invalidateHttpSession(true));

        // Resource Server: đọc JWT từ cookie hoặc Authorization header
        http.oauth2ResourceServer(oauth2 -> oauth2
                .bearerTokenResolver(cookieBearerTokenResolver)
                .jwt(jwt -> jwt
                        .decoder(jwtDecoder)
                        .jwtAuthenticationConverter(jwtAuthenticationConverter)));

        return http.build();
    }
}
