package com.soict.auth.server.security;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.deser.std.StdDeserializer;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * Custom deserializer để Jackson có thể tái tạo lại AuthUserDetails
 * từ JSON được lưu trong database (auth_authorization table).
 */
public class AuthUserDetailsDeserializer extends StdDeserializer<AuthUserDetails> {

    public AuthUserDetailsDeserializer() {
        super(AuthUserDetails.class);
    }

    @Override
    public AuthUserDetails deserialize(JsonParser p, DeserializationContext ctxt) throws IOException {
        JsonNode node = p.getCodec().readTree(p);

        String username = node.has("username") ? node.get("username").asText() : "";
        String password = node.has("password") ? node.get("password").asText() : "";
        String email    = node.has("email")    ? node.get("email").asText()    : "";
        boolean enabled = !node.has("enabled") || node.get("enabled").asBoolean(true);
        String tier     = node.has("tier")     ? node.get("tier").asText()     : null;

        Collection<SimpleGrantedAuthority> authorities = new ArrayList<>();
        if (node.has("authorities")) {
            // Jackson serializes collections with type info as a 2-element array:
            // ["java.util.Collections$UnmodifiableSet", [{...}, {...}]]
            // We need to traverse both the flat array and the nested one.
            parseAuthorities(node.get("authorities"), authorities);
        }

        return AuthUserDetails.fromDeserialized(username, password, email, enabled, authorities, tier);
    }

    /**
     * Recursively walks a JsonNode that may be:
     *   - An object with an "authority" field  → extract directly
     *   - An array whose elements are either objects or a nested typed-array
     *   - A string (Jackson class-name marker)  → skip
     */
    private void parseAuthorities(JsonNode node, Collection<SimpleGrantedAuthority> authorities) {
        if (node == null) return;

        if (node.isObject()) {
            // {"@class":"...SimpleGrantedAuthority","authority":"ROLE_USER"}
            if (node.has("authority")) {
                String authority = node.get("authority").asText(null);
                if (authority != null && !authority.isBlank()) {
                    authorities.add(new SimpleGrantedAuthority(authority));
                }
            }
        } else if (node.isArray()) {
            for (JsonNode element : node) {
                if (element.isTextual()) {
                    // This is the class-name marker, e.g. "java.util.Collections$UnmodifiableSet"
                    // Skip it.
                    continue;
                }
                // Recurse — covers both nested arrays and authority objects
                parseAuthorities(element, authorities);
            }
        }
        // Primitive nodes (numbers, booleans) are ignored
    }
}
