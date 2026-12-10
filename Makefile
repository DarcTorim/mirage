VERSION ?= 0.1.0
LDFLAGS := -s -w -trimpath

.PHONY: all web build release test clean

all: web build

web:
	cd web && npm install && npm run build

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o dist/mirage ./cmd/mirage

# бинари под обе архитектуры: панель раздаёт их нодам и пробам
release: web
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/mirage-linux-amd64 ./cmd/mirage
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/mirage-linux-arm64 ./cmd/mirage

test:
	go vet ./... && go test ./...

clean:
	rm -rf dist
