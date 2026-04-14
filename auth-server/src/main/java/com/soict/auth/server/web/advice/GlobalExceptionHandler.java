package com.soict.auth.server.web.advice;

import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.servlet.NoHandlerFoundException;

@Slf4j
@ControllerAdvice
public class GlobalExceptionHandler {

    /**
     * Handles 500 Generic Errors
     */
    @ExceptionHandler(Exception.class)
    @ResponseStatus(HttpStatus.INTERNAL_SERVER_ERROR)
    public String handleAllUncaughtException(Exception ex, Model model) {
        log.error("Unknown error occurred", ex);
        model.addAttribute("errorMessage", "An unexpected error occurred. Please try again later.");
        return "error/500";
    }

    /**
     * Handles specific illegal state / IllegalArgument exceptions gracefully 
     * without breaking the UI.
     */
    @ExceptionHandler(IllegalArgumentException.class)
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public String handleClientErrors(IllegalArgumentException ex, Model model) {
        log.warn("Client error: {}", ex.getMessage());
        model.addAttribute("errorMessage", ex.getMessage());
        // You can create a general error page or return back to a specific view
        return "error/400"; 
    }

    /**
     * Handles 404 - Not Found errors explicitly if thrown inside a controller.
     * Note: For standard URL not found, Spring Boot automatically routes to /error/404.html.
     */
    @ExceptionHandler(NoHandlerFoundException.class)
    @ResponseStatus(HttpStatus.NOT_FOUND)
    public String handleNotFoundError(NoHandlerFoundException ex, Model model) {
        return "error/404";
    }
}
