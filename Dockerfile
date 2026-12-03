# Build stage: static binary, no CGO.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/exgress ./cmd/exgress \
 && mkdir -p /out/var-lib-exgress \
 && chown 65532:65532 /out/var-lib-exgress

# Run stage: distroless-static — no shell, no package manager, no anything
# an attacker who reaches the container could use. The binary and the config
# are the whole image.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/exgress /exgress
COPY --from=build --chown=65532:65532 /out/var-lib-exgress /var/lib/exgress
COPY exgress.example.yaml /etc/exgress/example.yaml
VOLUME ["/var/lib/exgress"]
ENTRYPOINT ["/exgress"]
CMD ["serve", "-config", "/etc/exgress/config.yaml"]
