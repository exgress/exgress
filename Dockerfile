# syntax=docker/dockerfile:1

# Build stage: cross-compile static Go binary on the host architecture (no CGO,
# no QEMU emulation overhead during multi-arch buildx builds).
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
      -o /out/exgress ./cmd/exgress \
 && mkdir -p /out/var-lib-exgress \
 && chown 65532:65532 /out/var-lib-exgress

# Run stage: distroless-static — no shell, no package manager, no anything
# an attacker who reaches the container could use. The binary and the config
# are the whole image.
FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="exgress" \
      org.opencontainers.image.description="Fail-closed egress gateway for AI agent sandboxes" \
      org.opencontainers.image.source="https://github.com/exgress/exgress" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/exgress /exgress
COPY --from=build --chown=65532:65532 /out/var-lib-exgress /var/lib/exgress
COPY exgress.example.yaml /etc/exgress/example.yaml
VOLUME ["/var/lib/exgress"]
ENTRYPOINT ["/exgress"]
CMD ["serve", "-config", "/etc/exgress/config.yaml"]
