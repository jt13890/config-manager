ARG GO_IMAGE=golang:1.27-alpine
ARG ALPINE_IMAGE=alpine:3.24

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS TARGETARCH TARGETVARIANT VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
      go build -trimpath -ldflags "-s -w" -o /out/config-manager-server ./cmd/server \
    && mkdir -p /out/data/ca /out/data/db /out/data/releases /out/data/keys

# No RUN below: the final stage needs no emulation when cross-building.
FROM ${ALPINE_IMAGE}
COPY --from=build /out/config-manager-server /usr/local/bin/config-manager-server
# Named volumes take their ownership from these directories.
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENV CM_DATA_DIR=/data
EXPOSE 8443 8444
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s CMD ["/usr/local/bin/config-manager-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/config-manager-server"]
