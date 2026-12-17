FROM golang:1.25-alpine AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -o /bin/asre-server ./cmd/asre-server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /bin/asre-server /bin/asre-server

EXPOSE 8080
ENTRYPOINT ["/bin/asre-server"]
