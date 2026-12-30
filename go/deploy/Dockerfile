FROM golang:1.26.12-alpine AS build
WORKDIR /src
COPY . .
RUN mkdir /out /out/gateway-state
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gateway ./cmd/gateway && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/agent ./cmd/agent

FROM gcr.io/distroless/static-debian12:nonroot AS gateway
COPY --from=build --chown=65532:65532 /out/gateway-state /var/lib/securden-kube-gateway
COPY --from=build /out/gateway /gateway
ENTRYPOINT ["/gateway"]

FROM gcr.io/distroless/static-debian12:nonroot AS agent
COPY --from=build /out/agent /agent
ENTRYPOINT ["/agent"]

