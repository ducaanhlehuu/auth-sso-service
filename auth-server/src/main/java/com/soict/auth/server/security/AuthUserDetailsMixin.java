package com.soict.auth.server.security;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;

/**
 * Jackson Mixin để đăng ký AuthUserDetails vào SecurityJackson2Modules allowlist
 * mà không cần thêm annotation trực tiếp vào class gốc.
 *
 * Được đăng ký trong AuthorizationServerConfig thông qua ObjectMapper của JdbcOAuth2AuthorizationService.
 */
@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
@JsonAutoDetect(
        fieldVisibility = JsonAutoDetect.Visibility.ANY,
        getterVisibility = JsonAutoDetect.Visibility.NONE,
        isGetterVisibility = JsonAutoDetect.Visibility.NONE
)
@JsonIgnoreProperties(ignoreUnknown = true)
@JsonDeserialize(using = AuthUserDetailsDeserializer.class)
public abstract class AuthUserDetailsMixin {
}
