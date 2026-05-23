# Paranoid OAuth2 Client

This is a Spring application acting as an OAuth2 Client application.

In the default OAuth2 Client configuration of Spring Security,
Spring sessions are independent of sessions inside an OAuth2 authorization 
server, like [Keycloak](https://keycloak.org/). If Keycloak decides that a
user's session is inactive,  OIDC recommends that the authorization server
should perform what is called a [Back-Channel Logout](
https://openid.net/specs/openid-connect-backchannel-1_0.html).

This mechanism works with the client registering a back-channel logout
endpoint  on the authorization server. If Keycloak decides it wants to
terminate a  user's session, it has to send a request to the back-channel
logout endpoint of the client and the client must find the user's session
on its end and also invalidate it.

This mechanism is fine if you can guarantee that the back-channel logout
endpoint will handle the authorization server's request correctly. A way to
minimize the chance of this request getting ignored is to enable retries in
your back-channel logout requests. This could be implemented in the HTTP
client itself, or by pushing the back-channel logout requests to a queue and
letting the queue workers handle retries. The latter option is obviously
more complicated.

This application demonstrates a "paranoid" approach. Instead of the
authorization server relying on the back-channel logout endpoint to work,
we simply design the client to always check if the token they are using is
still valid, or in our specific implementation "active".

To reduce the amount of requests that the authorization server has to serve,
tokens can instead be formatted as JWTs and validated through JWKS.
For our implementation, we have opted to validate tokens via introspection to
highlight the "paranoid" nature of this approach.

## License

This project is licensed under the MIT License.

Copyright © 2026 Angelo Geulin