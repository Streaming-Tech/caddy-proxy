FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS builder

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags='-s -w' -o /out/caddy ./cmd/caddy \
    && CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags='-s -w' -o /out/caddy-proxy ./cmd/caddy-proxy

FROM docker.io/library/golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab AS test

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN go vet ./cmd/caddy-proxy/... ./internal/... \
    && go test -v -count=1 ./internal/...

FROM docker.io/library/caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0 AS runtime

LABEL org.opencontainers.image.title="Streaming Tech Caddy DNS-01 reverse proxy" \
      org.opencontainers.image.source="https://github.com/Streaming-Tech/caddy-proxy"

ENV XDG_DATA_HOME=/data \
    XDG_CONFIG_HOME=/tmp/caddy-config

COPY --from=builder /out/caddy /usr/bin/caddy
COPY --from=builder /out/caddy-proxy /usr/local/bin/caddy-proxy

RUN chmod 0755 /usr/bin/caddy /usr/local/bin/caddy-proxy \
    && install -d -m 0755 -o 1000 -g 1000 /data /config \
    && /usr/bin/caddy list-modules | grep -q 'dns\.providers\.porkbun'

ENTRYPOINT ["/usr/local/bin/caddy-proxy"]
