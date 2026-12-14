# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=5.0.0
ARG COMMIT=dev
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w -X github.com/aBITnav/csql-data/internal/version.Version=${VERSION} -X github.com/aBITnav/csql-data/internal/version.Commit=${COMMIT} -X github.com/aBITnav/csql-data/internal/version.Date=${BUILD_DATE}" \
    -o /out/csql-data ./cmd/csql-data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/csql-data /usr/local/bin/csql-data
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/csql-data"]
