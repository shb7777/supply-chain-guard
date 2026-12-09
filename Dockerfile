# ---------- Stage 1: build ----------
FROM golang:1-alpine AS build
ARG VERSION=official
WORKDIR /src
COPY app/go.mod app/main.go ./
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/server .

# ---------- Stage 2: minimal runtime ----------
# Distroless: no shell, no package manager -> very small attack surface
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/server /server
# numeric UID so Kubernetes can verify runAsNonRoot
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/server"]
