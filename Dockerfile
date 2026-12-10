# Сборка: docker build -t mirage .
# Демо:   docker run --rm -p 8080:8080 mirage demo
# Панель: docker run -d -p 8080:8080 -v mirage-data:/data mirage

FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json ./
RUN npm install --no-audit --no-fund
COPY web/ ./
RUN mkdir -p ../internal/web && npm run build

FROM golang:1.24-alpine AS go
WORKDIR /src
COPY go.mod ./
COPY . .
COPY --from=web /src/internal/web/dist ./internal/web/dist
ARG TARGETARCH
RUN CGO_ENABLED=0 GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" -o /out/mirage ./cmd/mirage \
 && for a in amd64 arm64; do CGO_ENABLED=0 GOARCH=$a go build -trimpath -ldflags "-s -w" -o /out/bin/mirage-linux-$a ./cmd/mirage; done

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=go /out/mirage /mirage
# бинари для установки нод (панель раздаёт их агентам)
COPY --from=go --chown=nonroot:nonroot /out/bin /data/bin
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/mirage"]
CMD ["panel", "-listen", ":8080", "-data", "/data"]
