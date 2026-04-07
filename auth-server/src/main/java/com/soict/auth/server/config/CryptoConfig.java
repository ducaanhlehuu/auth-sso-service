package com.soict.auth.server.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.UUID;

@Configuration
public class CryptoConfig {

    @Bean
    /**
     * Sinh key pair mỗi khi restart server  - public - private   
     * // TODO -> Dùng openssl sinh keypair để tránh bị mất khi restart. Tạm thời như này. 
     * @return
     */
    public KeyPair authorizationServerKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to generate RSA key pair", e);
        }
    }

    @Bean
    /**
     * Dùng keypair sinh ở trên -> tạo ra JWKSet - JSON Web Key Set - để public cho client app sử dụng để verify token
     * @param authorizationServerKeyPair
     * @return
     */
    public JWKSource<SecurityContext> jwkSource(KeyPair authorizationServerKeyPair) {
        RSAPublicKey publicKey = (RSAPublicKey) authorizationServerKeyPair.getPublic();
        RSAPrivateKey privateKey = (RSAPrivateKey) authorizationServerKeyPair.getPrivate();
        RSAKey rsaKey = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(UUID.randomUUID().toString())
                .build();
        JWKSet jwkSet = new JWKSet(rsaKey);
        return new ImmutableJWKSet<>(jwkSet);
    }
}
