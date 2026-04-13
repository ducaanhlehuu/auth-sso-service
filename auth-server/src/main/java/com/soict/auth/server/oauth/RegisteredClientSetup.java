package com.soict.auth.server.oauth;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

import com.soict.auth.common.constants.AuthConstants;

import java.time.Duration;
import java.util.UUID;

@Component
@Order(1)
public class RegisteredClientSetup implements ApplicationRunner {

    private final RegisteredClientRepository clientRepo; // Repo để lưu trữ thông tin về client app
    private final PasswordEncoder passwordEncoder; 

    public RegisteredClientSetup(RegisteredClientRepository clientRepo, PasswordEncoder passwordEncoder) {
        this.clientRepo = clientRepo;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (clientRepo.findByClientId("blog-app") == null) {
            RegisteredClient blog = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("blog-app")
                .clientSecret(passwordEncoder.encode("blog-secret-u-cant-know-it"))
                .clientName("Blog Pet Project")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri("http://127.0.0.1:8081/login/oauth2/code/blog-app")
                .postLogoutRedirectUri("http://127.0.0.1:8081/")
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope("read")
                .clientSettings(ClientSettings.builder()
                        .requireAuthorizationConsent(false)
                        .requireProofKey(false)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofMillis(AuthConstants.ACCESS_TOKEN_TTL_MILLIS))
                        .refreshTokenTimeToLive(Duration.ofMillis(AuthConstants.REFRESH_TOKEN_TTL_MILLIS))
                        .reuseRefreshTokens(false)
                        .build())
                .build();
            clientRepo.save(blog);
        }

        if (clientRepo.findByClientId("api-gateway") == null) {
            RegisteredClient apiGateway = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("api-gateway")
                .clientSecret(passwordEncoder.encode("api-gateway-secret-u-cant-know-it"))
                .clientName("API Gateway")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri("http://127.0.0.1:9090/login/oauth2/code/api-gateway")
                .postLogoutRedirectUri("http://127.0.0.1:9090/")
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope("read")
                .clientSettings(ClientSettings.builder()
                        .requireAuthorizationConsent(false)
                        .requireProofKey(false)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofMillis(AuthConstants.ACCESS_TOKEN_TTL_MILLIS))
                        .refreshTokenTimeToLive(Duration.ofMillis(AuthConstants.REFRESH_TOKEN_TTL_MILLIS))
                        .reuseRefreshTokens(false)
                        .build())
                .build();
            clientRepo.save(apiGateway);
        }
    }
}
