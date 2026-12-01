# syntax=docker/dockerfile:1

# Build on the native platform and cross-compile (no QEMU needed for multi-arch images).
FROM --platform=$BUILDPLATFORM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS build

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown

WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
    -o /out/vexr ./cmd/vexr

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

LABEL org.opencontainers.image.title="vexr" \
      org.opencontainers.image.description="Prioritizes Trivy Operator vulnerability reports using KEV, EPSS, exposure and Hubble" \
      org.opencontainers.image.source="https://github.com/sfotiadis/vexr" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /out/vexr /vexr
USER 65532:65532
EXPOSE 8080 8081
ENTRYPOINT ["/vexr"]
