package com.soict.auth.sdk.security;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

public class CookieOverrideRequest extends HttpServletRequestWrapper {

    private final String targetName;
    private final String newValue;

    public CookieOverrideRequest(HttpServletRequest request, String targetName, String newValue) {
        super(request);
        this.targetName = targetName;
        this.newValue   = newValue;
    }

    @Override
    public Cookie[] getCookies() {
        Cookie[] original = super.getCookies();

        if (original == null) {
            return new Cookie[]{ makeCookie() };
        }

        Cookie[] result = new Cookie[original.length];
        for (int i = 0; i < original.length; i++) {
            if (original[i].getName().equals(targetName)) {
                result[i] = makeCookie();          // thay thế cookie cũ
            } else {
                result[i] = original[i];           // giữ nguyên cookie khác
            }
        }
        return result;
    }

    private Cookie makeCookie() {
        Cookie c = new Cookie(targetName, newValue);
        c.setPath("/");
        c.setHttpOnly(true);
        return c;
    }
}
