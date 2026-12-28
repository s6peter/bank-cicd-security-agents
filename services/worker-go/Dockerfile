FROM golang:1.26.12-alpine3.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go .
RUN go test ./... && CGO_ENABLED=0 go build -o /season-worker .

# Static binary does not require Alpine OS packages. Preserve CA roots for TLS.
FROM scratch
WORKDIR /app
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /season-worker /app/season-worker
USER 65532:65532
CMD ["/app/season-worker"]
