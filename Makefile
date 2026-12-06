VERSION ?= dev
# Base64 Ed25519 public key built into agents; empty disables self-update.
RELEASE_PUBKEY ?= $(shell cat keys/release.pub 2>/dev/null)
KEY_FILE ?= keys/release.key
IMAGE ?= ghcr.io/jt13890/config-manager
PLATFORMS ?= linux/amd64,linux/arm64,linux/arm/v7
AGENT_LDFLAGS = -s -w -X main.version=$(VERSION) -X main.updateKey=$(RELEASE_PUBKEY)
GOBUILD = CGO_ENABLED=0 GOOS=linux go build -trimpath

.PHONY: build vet lint test e2e e2e-arm userland integration agents servers keys release image smoke-arm shellcheck
build:
	go build ./...
vet:
	go vet ./...
	go vet -tags e2e ./test/...
lint:
	golangci-lint run ./...
shellcheck:
	shellcheck scripts/*.sh test/shims/shim test/userland/run.sh test/integration/run.sh test/compose/check.sh
	sh scripts/check-install-sync.sh
test:
	go test -race -cover ./...
e2e:
	go test -tags e2e -count=1 -v ./test/e2e/
e2e-arm:
	CM_E2E_QEMU=$$(command -v qemu-arm-static) go test -tags e2e -count=1 -v -run 'Delivery|DryRun|Drift|Offline' ./test/e2e/
userland:
	sh test/userland/run.sh
integration:
	bash test/integration/run.sh
agents:
	GOARCH=amd64 $(GOBUILD) -ldflags '$(AGENT_LDFLAGS)' -o dist/config-manager-agent-linux-amd64 ./cmd/agent
	GOARCH=arm GOARM=7 $(GOBUILD) -ldflags '$(AGENT_LDFLAGS)' -o dist/config-manager-agent-linux-armv7 ./cmd/agent
	echo '$(VERSION)' > dist/VERSION # for a server run with CM_AGENT_DIR=dist
servers:
	GOARCH=amd64 $(GOBUILD) -ldflags '-s -w' -o dist/config-manager-server-linux-amd64 ./cmd/server
	GOARCH=arm64 $(GOBUILD) -ldflags '-s -w' -o dist/config-manager-server-linux-arm64 ./cmd/server
	GOARCH=arm GOARM=7 $(GOBUILD) -ldflags '-s -w' -o dist/config-manager-server-linux-armv7 ./cmd/server
keys:
	go run ./cmd/release-sign keygen -out keys
release: agents
	go run ./cmd/release-sign sign -dir dist -version $(VERSION) $(if $(CM_RELEASE_PRIVATE_KEY),,-key-file $(KEY_FILE))
image:
	docker buildx build --platform $(PLATFORMS) -f deploy/docker/Dockerfile -t $(IMAGE):$(VERSION) $(BUILD_FLAGS) .
smoke-arm: agents
	qemu-arm-static dist/config-manager-agent-linux-armv7 version
