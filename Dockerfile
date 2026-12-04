# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e

ARG GO_IMAGE=docker.io/library/golang:1.27.3-trixie@sha256:604106102d33b1084e37ca08adf98ac0813624ae8595bd0d7f3965ecebded09c
ARG SOURCE=https://github.com/isac322/flareway
ARG VERSION
ARG REVISION
ARG CREATED
ARG BINARY_STAGE=build

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS certs

FROM certs AS build

WORKDIR /workspace

COPY go.mod go.sum ./
RUN go mod download

COPY hack/build-manager.sh /usr/local/bin/build-manager.sh
COPY cmd/ cmd/
COPY api/ api/
COPY internal/ internal/

ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT

RUN --mount=type=cache,id=flareway-gobuild-${TARGETOS}-${TARGETARCH}-${TARGETVARIANT},target=/root/.cache/go-build,sharing=locked \
    sh /usr/local/bin/build-manager.sh /manager

FROM scratch AS prebuilt

FROM ${BINARY_STAGE} AS binary

FROM scratch

ARG SOURCE
ARG VERSION
ARG REVISION
ARG CREATED

LABEL org.opencontainers.image.title="Flareway" \
      org.opencontainers.image.description="Kubernetes operator for Cloudflare connectivity and Zero Trust resources" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.created="${CREATED}" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=binary /manager /manager

USER 65532:65532

ENTRYPOINT ["/manager"]
