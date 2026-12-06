ARG GO_IMAGE=golang:1.27-alpine
ARG ALPINE_IMAGE=alpine:3.24

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS TARGETARCH TARGETVARIANT
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
      go build -trimpath -ldflags "-s -w" -o /out/config-manager-server ./cmd/server \
    && mkdir -p /out/data/ca /out/data/db /out/data/releases /out/data/keys /out/data/dbsecret

# The agents the server signs and publishes itself. One stage for all target
# platforms. A VERSION that is not x.y.z becomes a dated 0.x version, so that a
# rebuilt image publishes a newer agent.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS agents
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN set -eu; v=${VERSION#v}; \
    echo "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' || v=0.$(date -u +%y%m%d.%H%M); \
    for arch in amd64 armv7; do \
      goarch=$arch; [ $arch = armv7 ] && goarch=arm; \
      CGO_ENABLED=0 GOOS=linux GOARCH=$goarch GOARM=7 go build -trimpath -ldflags "-s -w -X main.version=$v" \
        -o /out/config-manager-agent-linux-$arch ./cmd/agent; \
    done; \
    echo "$v" > /out/VERSION

# No RUN below: the final stage needs no emulation when cross-building.
FROM ${ALPINE_IMAGE}
COPY --from=build /out/config-manager-server /usr/local/bin/config-manager-server
COPY --from=agents /out /usr/local/share/config-manager/agents
# Named volumes take their ownership from these directories.
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENV CM_DATA_DIR=/data
EXPOSE 8443 8444
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s CMD ["/usr/local/bin/config-manager-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/config-manager-server"]
