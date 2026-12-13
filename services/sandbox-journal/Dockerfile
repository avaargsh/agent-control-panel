# Candidate packaging for the read-only operator CLI, not a Sandbox executor.
FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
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
