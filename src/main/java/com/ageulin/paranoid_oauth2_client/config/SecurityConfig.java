package com.ageulin.paranoid_oauth2_client.config;

import jakarta.servlet.Filter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;

@Configuration
public class SecurityConfig {
    public Filter tokenFilter(OAuth2AuthorizedClientService authorizedClientService, OpaqueTokenIntrospector opaqueTokenIntrospector) {
        return new VerifyTokenValidityFilter(authorizedClientService, opaqueTokenIntrospector);
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
                                           OAuth2AuthorizedClientService authorizedClientService,
                                           OpaqueTokenIntrospector opaqueTokenIntrospector) {
        http
                .authorizeHttpRequests(authorize ->
                    authorize.anyRequest().authenticated()
                )
                .addFilterBefore(this.tokenFilter(authorizedClientService, opaqueTokenIntrospector), AnonymousAuthenticationFilter.class)
                .oauth2Login(Customizer.withDefaults());

        return http.build();
    }
}
