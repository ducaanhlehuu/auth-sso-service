package com.soict.auth.sdk.util;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.util.Optional;

public class CookieUtils {

    public static Optional<Cookie> getCookie(HttpServletRequest request, String name) {
        Cookie[] cookies = request.getCookies();

        if (cookies != null && cookies.length > 0) {
            for (Cookie cookie : cookies) {
                if (cookie.getName().equals(name)) {
                    return Optional.of(cookie);
                }
            }
        }
        return Optional.empty();
    }

    /**
     * Thêm cookie với SameSite=Lax (mặc định, an toàn cho web thông thường).
     * Dùng header thay vì response.addCookie() vì Jakarta Servlet API không hỗ trợ SameSite.
     */
    public static void addCookie(HttpServletResponse response, String name, String value, int maxAge) {
        addCookie(response, name, value, maxAge, false, "Lax");
    }

    /**
     * Thêm cookie với đầy đủ tùy chọn.
     *
     * @param secure   true = chỉ gửi qua HTTPS (production). false = cả HTTP (dev).
     * @param sameSite "Lax" | "Strict" | "None" (None bắt buộc secure=true + HTTPS)
     */
    public static void addCookie(HttpServletResponse response, String name, String value,
                                  int maxAge, boolean secure, String sameSite) {
        StringBuilder sb = new StringBuilder();
        sb.append(name).append("=").append(value);
        sb.append("; Max-Age=").append(maxAge);
        sb.append("; Path=/");
        sb.append("; HttpOnly");
        if (secure) sb.append("; Secure");
        sb.append("; SameSite=").append(sameSite);
        response.addHeader("Set-Cookie", sb.toString());
    }

    public static void deleteCookie(HttpServletRequest request, HttpServletResponse response, String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies != null && cookies.length > 0) {
            for (Cookie cookie : cookies) {
                if (cookie.getName().equals(name)) {
                    cookie.setValue("");
                    cookie.setPath("/");
                    cookie.setMaxAge(0);
                    response.addCookie(cookie);
                }
            }
        }
    }
}
