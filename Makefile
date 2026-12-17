.PHONY: run build test lint migrate-up migrate-down sqlc docker-up docker-down seed clean

APP_NAME := asre-server
BUILD_DIR := bin
DATABASE_URL ?= postgres://postgres:postgres@localhost:5432/risk_engine?sslmode=disable

run:
	go run ./cmd/asre-server

build:
	go build -o $(BUILD_DIR)/$(APP_NAME) ./cmd/asre-server

test:
	go test ./... -v -race -count=1

lint:
	golangci-lint run ./...

migrate-up:
	migrate -path migrations -database "$(DATABASE_URL)" up

migrate-down:
	migrate -path migrations -database "$(DATABASE_URL)" down 1

sqlc:
	sqlc generate

docker-up:
	docker compose -f deployments/docker-compose.yml up --build -d

docker-down:
	docker compose -f deployments/docker-compose.yml down

seed:
	go run ./scripts/seed

clean:
	rm -rf $(BUILD_DIR)
