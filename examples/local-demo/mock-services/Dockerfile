FROM golang:1.27-alpine AS build
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mock-services main.go

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mock-services /mock-services
ENTRYPOINT ["/mock-services"]
