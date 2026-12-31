# Candidate packaging for the read-only operator CLI, not a Sandbox executor.
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/sandboxctl ./cmd/sandboxctl
COPY internal ./internal
COPY journal ./journal
COPY lease ./lease
RUN go build -trimpath -buildvcs=false -o /sandboxctl ./cmd/sandboxctl

FROM scratch
COPY --from=build /sandboxctl /sandboxctl
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
USER 65532:65532
ENTRYPOINT ["/sandboxctl"]
