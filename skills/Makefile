COMPOSE ?= docker compose

.PHONY: build install-deps generate generate-check migrate-up migrate-down \
	images prepare up down backend frontend preview-worker postgres status logs help

build: ## Build the Go backend
	$(MAKE) -C backend build

install-deps: ## Download Go modules and install code generators
	$(MAKE) -C backend install-deps

generate: ## Regenerate the API, SQL, and dependency wiring
	$(MAKE) -C backend generate

generate-check: ## Check generated code for drift
	$(MAKE) -C backend generate-check

migrate-up: ## Apply PostgreSQL migrations
	$(MAKE) -C backend migrate-up

migrate-down: ## Roll back the latest PostgreSQL migration
	$(MAKE) -C backend migrate-down

images: ## Pull PostgreSQL and build service images
	$(COMPOSE) pull postgres
	$(COMPOSE) build backend preview-worker frontend

prepare: images ## Build images and start the service
	$(COMPOSE) up -d --no-build --pull never --wait

up: ## Start the service from existing images
	$(COMPOSE) up -d --no-build --pull never --wait

down: ## Stop the service
	$(COMPOSE) down

backend: ## Rebuild and restart the backend
	$(COMPOSE) build backend
	$(COMPOSE) up -d --no-build --pull never --wait postgres
	$(COMPOSE) up -d --no-deps --no-build --pull never --force-recreate --wait backend

frontend: ## Rebuild and restart the frontend
	$(COMPOSE) build frontend
	$(COMPOSE) up -d --no-build --pull never --wait postgres backend preview-worker
	$(COMPOSE) up -d --no-deps --no-build --pull never --force-recreate --wait frontend

preview-worker: ## Rebuild and restart the preview worker
	$(COMPOSE) build preview-worker
	$(COMPOSE) up -d --no-deps --no-build --pull never --force-recreate --wait preview-worker

postgres: ## Pull and restart PostgreSQL
	$(COMPOSE) pull postgres
	$(COMPOSE) up -d --no-deps --no-build --pull never --force-recreate --wait postgres

status: ## Show service status
	$(COMPOSE) ps

logs: ## Show recent service logs
	$(COMPOSE) logs --tail=100

help: ## Show available targets
	@awk '/^[a-z][a-z0-9-]*:.*##[[:space:]]*/ { target = $$0; sub(/:.*/, "", target); description = $$0; sub(/^.*##[[:space:]]*/, "", description); printf "%-16s %s\n", target, description }' $(MAKEFILE_LIST)
