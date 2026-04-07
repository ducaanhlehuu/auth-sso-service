package com.soict.auth.blogapp.web;

import com.soict.auth.common.dto.UserDTO;
import com.soict.auth.sdk.security.CurrentUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
public class BlogController {

    @GetMapping("/")
    public Map<String, Object> home() {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("app", "blog-app");
        response.put("status", "running");
        response.put("next", "Open /me to trigger SSO login redirect");
        return response;
    }

    @GetMapping("/me")
    public Map<String, Object> me(@CurrentUser UserDTO currentUser) {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("message", "SSO callback success");
        response.put("user", currentUser);
        return response;
    }
}
