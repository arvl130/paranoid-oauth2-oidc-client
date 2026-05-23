package com.ageulin.paranoid_oauth2_client.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.*;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.swing.*;
import java.io.IOException;

// Validates the OAuth2 Access Token via OIDC Introspection on every request
// to be certain that we are not using an inactive OAuth2 Access Token.
//
// If you have a lot of users, this frequent validation may be overkill,
// so consider your requirements before deploying this to production.
public class VerifyTokenValidityFilter extends OncePerRequestFilter {
    private static final Logger logger = LoggerFactory.getLogger(VerifyTokenValidityFilter.class);
    private final OAuth2AuthorizedClientService authorizedClientService;
    private final OpaqueTokenIntrospector opaqueTokenIntrospector;

    public VerifyTokenValidityFilter(OAuth2AuthorizedClientService authorizedClientService, OpaqueTokenIntrospector opaqueTokenIntrospector) {
        this.authorizedClientService = authorizedClientService;
        this.opaqueTokenIntrospector = opaqueTokenIntrospector;
    }

    private void clearSecurityContext(HttpServletRequest request) {
        SecurityContextHolder.clearContext();

        try {
            request.getSession().invalidate();
        } catch (Exception ex) {
            // Ignore exception thrown when session is already invalid.
        }
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                    @NonNull HttpServletResponse response,
                                    @NonNull FilterChain filterChain) throws ServletException, IOException {
        var authentication = SecurityContextHolder
                .getContext()
                .getAuthentication();

        if (authentication instanceof OAuth2AuthenticationToken authenticationToken) {
            var principal = authenticationToken.getPrincipal();
            OAuth2AuthorizedClient authorizedClient = this.authorizedClientService.loadAuthorizedClient(
                    authenticationToken.getAuthorizedClientRegistrationId(),
                    authenticationToken.getName());

            if (principal == null) {
                this.clearSecurityContext(request);
                logger.info("Failed token validity check, OAuth2 user is NULL.");
            } else if (authorizedClient == null) {
                this.clearSecurityContext(request);
                logger.info("Failed token validity check, OAuth2 authorized client is NULL.");
            } else {
                var accessToken = authorizedClient.getAccessToken();

                try {
                    // Ask the authorization server if the current access token is still active.
                    this.opaqueTokenIntrospector.introspect(accessToken.getTokenValue());

                    logger.info("Passed token validity check: Issued at: {}, Expires at {}",
                            accessToken.getIssuedAt(),
                            accessToken.getExpiresAt());
                } catch (BadOpaqueTokenException e) {
                    // Current access token is not active.
                    // Instantiate a new OAuth2 client using our refresh token.
                    try {
                        var authorizationContext = OAuth2AuthorizationContext
                                .withAuthorizedClient(authorizedClient)
                                .principal(authentication)
                                .build();

                        var provider = new RefreshTokenOAuth2AuthorizedClientProvider();
                        var reauthorizedClient = provider.authorize(authorizationContext);

                        if (reauthorizedClient == null) {
                            this.clearSecurityContext(request);
                            logger.info("Failed token validity check after refresh, new authorized client is still NULL.");
                        } else {
                            // Save our new OAuth2 client.
                            var refreshedAccessToken = reauthorizedClient.getAccessToken();
                            this.authorizedClientService.saveAuthorizedClient(reauthorizedClient, authenticationToken);

                            logger.info("Passed token validity check after refresh: Issued at: {}, Expires at {}",
                                    refreshedAccessToken.getIssuedAt(),
                                    refreshedAccessToken.getExpiresAt());
                        }
                    } catch (Exception ex) {
                        this.clearSecurityContext(request);
                        logger.info("Failed token validity check after refresh: {}", ex.getMessage());
                    }
                }
            }
        }

        filterChain.doFilter(request, response);
    }
}
