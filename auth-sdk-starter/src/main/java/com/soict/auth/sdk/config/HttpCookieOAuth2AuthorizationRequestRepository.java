// package com.soict.auth.sdk.config;

// import jakarta.servlet.http.HttpServletRequest;
// import jakarta.servlet.http.HttpServletResponse;

// import java.io.Serializable;

// import
// org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
// import
// org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

// import com.soict.auth.common.constants.AuthConstants;
// import com.soict.auth.sdk.util.CookieUtils;

// public class HttpCookieOAuth2AuthorizationRequestRepository
// implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {

// @Override
// public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest
// request) {
// return CookieUtils.getCookie(request,
// AuthConstants.OAUTH2_AUTH_REQUEST_COOKIE_NAME)
// .map(cookie -> deserialize(cookie.getValue())).orElse(null);
// }

// @Override
// public void saveAuthorizationRequest(OAuth2AuthorizationRequest
// authorizationRequest, HttpServletRequest request,
// HttpServletResponse response) {

// if (authorizationRequest == null) {
// CookieUtils.deleteCookie(request, response,
// AuthConstants.OAUTH2_AUTH_REQUEST_COOKIE_NAME);
// return;
// }

// String value = Serializable.serialize(authorizationRequest);

// CookieUtils.addCookie(response,
// AuthConstants.OAUTH2_AUTH_REQUEST_COOKIE_NAME);
// }

// @Override
// public OAuth2AuthorizationRequest
// removeAuthorizationRequest(HttpServletRequest request,
// HttpServletResponse response) {
// OAuth2AuthorizationRequest authRequest = loadAuthorizationRequest(request);
// CookieUtils.deleteCookie(request, response,
// AuthConstants.OAUTH2_AUTH_REQUEST_COOKIE_NAME);
// return authRequest;
// }
// }