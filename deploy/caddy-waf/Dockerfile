# The normal Caddy image with the Coraza web firewall and the OWASP rules built in.
FROM caddy:2.11.9-builder-alpine AS build
RUN xcaddy build v2.11.9 --with github.com/corazawaf/coraza-caddy/v2@v2.7.1

FROM caddy:2.11.9-alpine
# security updates that came out after the image was made
RUN apk upgrade --no-cache
COPY --from=build /usr/bin/caddy /usr/bin/caddy
COPY waf.caddy /etc/guardian/waf.caddy
