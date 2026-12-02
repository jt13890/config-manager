VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build vet test agents smoke-arm
build:
	go build ./...
vet:
	go vet ./...
test:
	go test -race -cover ./...
agents:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '$(LDFLAGS)' -o dist/config-manager-agent-linux-amd64 ./cmd/agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags '$(LDFLAGS)' -o dist/config-manager-agent-linux-armv7 ./cmd/agent
smoke-arm: agents
	qemu-arm-static dist/config-manager-agent-linux-armv7 version
