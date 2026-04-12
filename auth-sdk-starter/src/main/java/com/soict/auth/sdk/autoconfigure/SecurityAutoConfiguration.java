package com.soict.auth.sdk.autoconfigure;

import com.soict.auth.common.constants.AuthConstants;
import com.soict.auth.sdk.config.SoictWebMvcConfigurer;
import com.soict.auth.sdk.properties.SoictSecurityProperties;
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
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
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
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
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
// Chỉ hoạt động khi có JWTDcoder của Oauth2, và có cấu hình issuer-uri tron
public class SecurityAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    /**
     * Tạo ra một client registration repository trong memory để lưu trữ thông tin
     * về client app
     * 
     * @return
     */
    public ClientRegistrationRepository clientRegistrationRepository(SoictSecurityProperties props) {
        System.out.println("props.getIssuerUri() = " + props.getIssuerUri());
        System.out.println("props.getClientRegistrationId() = " + props.getClientRegistrationId());
        System.out.println("props.getClientId() = " + props.getClientId());
        System.out.println("props.getClientSecret() = " + props.getClientSecret());
        ClientRegistration registration = ClientRegistrations.fromIssuerLocation(props.getIssuerUri())
                .registrationId(props.getClientRegistrationId()).clientId(props.getClientId())
                .clientSecret(props.getClientSecret())
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}").scope("openid", "profile", "read").build();
        return new InMemoryClientRegistrationRepository(registration);
    }

    @Bean
    @ConditionalOnMissingBean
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

    @Bean
    /**
     * Sau khi filter Chain thấp nhất thì tới cái này, mặc định sẽ oauth2 cho
     * request match "/oauth2/login/"
     * 
     * @return
     * @throws Exception
     */
    @Order(Ordered.HIGHEST_PRECEDENCE + 10)
    public SecurityFilterChain soictSecurityFilterChain(HttpSecurity http, JwtDecoder jwtDecoder,
            JwtAuthenticationConverter jwtAuthenticationConverter) throws Exception {
        http.csrf(Customizer.withDefaults());
        http.authorizeHttpRequests(
                // /oauth2/redirect là "cửa vào" để kích hoạt luồng OAuth2.
                // Người dùng bình thường truy cập các trang khác mà không cần login.
                // Chỉ khi bấm nút Login (→ /oauth2/redirect) mới trigger auth.
                auth -> auth.requestMatchers(new AntPathRequestMatcher("/oauth2/redirect")).authenticated().anyRequest()
                        .permitAll());
        http.oauth2Login(oauth2 -> oauth2
                // Sau khi login thành công, redirect về trang người dùng muốn vào trước đó.
                // Nếu không có trang trước (vd: bấm Login trực tiếp), redirect về
                // defaultSuccessUrl.
                .successHandler(new SavedRequestAwareAuthenticationSuccessHandler()));
        http.oauth2ResourceServer(oauth2 -> oauth2
                .jwt(jwt -> jwt.decoder(jwtDecoder).jwtAuthenticationConverter(jwtAuthenticationConverter)));
        return http.build();
    }

    // @Bean
    // public AuthorizationRequestRepository<OAuth2AuthorizationRequest>
    // cookieOAuth2AuthorizationRequestRepository() {
    // return new HttpCookieOAuth2AuthorizationRequestRepository();
    // }
}
