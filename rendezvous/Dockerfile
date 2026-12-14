# Pinned to the go.mod minimum (1.26.11): the official image runs with
# GOTOOLCHAIN=local, so an older cached 1.26.x would refuse to build. Bump both together.
FROM golang:1.26.11-alpine AS build
WORKDIR /src
COPY go.mod ./
# Every source file: copying only main.go left out auth.go, so this image
# did not build.
COPY *.go ./
RUN CGO_ENABLED=0 go build -o /rendezvous .

FROM alpine:3.21
COPY --from=build /rendezvous /rendezvous
# Unprivileged, like apgo-rendezvous.containerfile: port 8080 needs no
# capabilities and the server keeps no state on disk.
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/rendezvous"]
