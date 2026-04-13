package com.soict.auth.sdk.autoconfigure;

import com.soict.auth.common.constants.AuthConstants;
import com.soict.auth.sdk.config.SoictWebMvcConfigurer;
import com.soict.auth.sdk.properties.SoictSecurityProperties;
import com.soict.auth.sdk.security.CookieBearerTokenResolver;
import com.soict.auth.sdk.security.OAuth2TokenCookieSuccessHandler;
import com.soict.auth.sdk.security.CookieBearerTokenResolver;
import com.soict.auth.sdk.security.OAuth2TokenCookieSuccessHandler;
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
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;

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
        ClientRegistration registration = ClientRegistrations.fromIssuerLocation(props.getIssuerUri())
                .registrationId(props.getClientRegistrationId()).clientId(props.getClientId())
                .clientSecret(props.getClientSecret())
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}").scope("openid", "profile", "read").build();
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

    /**
     * Khai báo explicit @Bean thay vì @Component vì auth-sdk-starter là library
     * JAR.
     * 
     * @Component trong library không được component-scan bởi host app (blog-app).
     *            Chỉ các @Bean trong @AutoConfiguration mới được Spring Boot load.
     */
    @Bean
    @ConditionalOnMissingBean
    public OAuth2TokenCookieSuccessHandler oAuth2TokenCookieSuccessHandler(
            org.springframework.security.oauth2.client.OAuth2AuthorizedClientService authorizedClientService) {
        return new OAuth2TokenCookieSuccessHandler(authorizedClientService);
    }

    @Bean
    @ConditionalOnMissingBean
    public CookieBearerTokenResolver cookieBearerTokenResolver() {
        return new CookieBearerTokenResolver();
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE + 10)
    public SecurityFilterChain soictSecurityFilterChain(HttpSecurity http, JwtDecoder jwtDecoder,
            JwtAuthenticationConverter jwtAuthenticationConverter, OAuth2TokenCookieSuccessHandler successHandler,
            CookieBearerTokenResolver cookieBearerTokenResolver) throws Exception {

        http.csrf(Customizer.withDefaults());

        // -----------------------------------------------------------------------
        // Session strategy:
        // - OAuth2 login flow tạm thời cần session để lưu 'state' parameter
        // - Sau khi login xong, OAuth2TokenCookieSuccessHandler invalidate session
        // - Các request tiếp theo: oauth2ResourceServer đọc JWT từ cookie →
        // BearerTokenAuthenticationFilter không tạo session mới
        // - IF_REQUIRED = chỉ tạo session khi cần (OAuth2 flow), không tạo cho JWT auth
        // -----------------------------------------------------------------------
        http.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED));

        // Disable ?continue parameter để tránh lỗi redirect loop với OAuth2 callback
        // HttpSessionRequestCache requestCache = new HttpSessionRequestCache();
        // requestCache.setMatchingRequestParameterName(null);
        // http.requestCache(cache -> cache.requestCache(requestCache));

        http.authorizeHttpRequests(auth -> auth.requestMatchers(new AntPathRequestMatcher("/oauth2/redirect"))
                .authenticated().anyRequest().permitAll());

        // OAuth2 Login flow: dùng successHandler để set cookie + invalidate session
        http.oauth2Login(oauth2 -> oauth2.successHandler(successHandler));

        // Resource Server: đọc JWT từ cookie (CookieBearerTokenResolver) hoặc
        // Authorization header
        http.oauth2ResourceServer(oauth2 -> oauth2.bearerTokenResolver(cookieBearerTokenResolver)
                .jwt(jwt -> jwt.decoder(jwtDecoder).jwtAuthenticationConverter(jwtAuthenticationConverter)));

        return http.build();
    }
}
