package com.soict.auth.server.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;

@Component
public class DebugFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        System.out.println("=== REQUEST ===");
        System.out.println(request.getMethod() + " " + request.getRequestURI());

        Collections.list(request.getHeaderNames()).forEach(name -> {
            System.out.println(name + ": " + request.getHeader(name));
        });

        filterChain.doFilter(request, response);
    }
}
