# Caddy with crlgate built in.
ARG CADDY_VERSION=2.11.9

FROM docker.io/library/caddy:${CADDY_VERSION}-builder AS builder
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    xcaddy build --output /caddy --with github.com/patte/caddy-crlgate=/src

FROM docker.io/library/caddy:${CADDY_VERSION}
COPY --from=builder /caddy /usr/bin/caddy
