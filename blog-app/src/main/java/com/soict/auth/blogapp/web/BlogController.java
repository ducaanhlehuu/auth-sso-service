package com.soict.auth.blogapp.web;

import com.soict.auth.common.dto.UserDTO;
import com.soict.auth.sdk.security.CurrentUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class BlogController {

    @GetMapping("/")
    public String landing() {
        return "landing";
    }

    @GetMapping("/landing")
    public String landingAlias() {
        return "landing";
    }

    @GetMapping("/blog")
    public String blog(@CurrentUser UserDTO currentUser, Model model) {
        model.addAttribute("user", currentUser);
        return "blog";
    }

    /**
     * Endpoint "cửa vào" cho luồng OAuth2 login. Security yêu cầu authenticated() →
     * trigger OAuth2 → sau login redirect về đây → forward /blog.
     */
    @GetMapping("/oauth2/redirect")
    public String oauthRedirect() {
        return "redirect:/blog";
    }
}
