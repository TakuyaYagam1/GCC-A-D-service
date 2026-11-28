COMPOSE ?= docker compose

.PHONY: build install-deps generate generate-check migrate-up migrate-down \
	images prepare up down backend frontend preview-worker postgres status logs

build:
	$(MAKE) -C backend build

install-deps:
	$(MAKE) -C backend install-deps

generate:
	$(MAKE) -C backend generate

generate-check:
	$(MAKE) -C backend generate-check

migrate-up:
	$(MAKE) -C backend migrate-up

migrate-down:
	$(MAKE) -C backend migrate-down

images:
	$(COMPOSE) pull postgres
	$(COMPOSE) build backend preview-worker frontend

prepare: images
	$(COMPOSE) up -d --no-build --pull never --wait

up:
	$(COMPOSE) up -d --no-build --pull never --wait

down:
	$(COMPOSE) down

backend:
	$(COMPOSE) build backend
	$(COMPOSE) up -d --no-build --pull never --wait postgres
	$(COMPOSE) up -d --no-deps --no-build --pull never --force-recreate --wait backend

frontend:
	$(COMPOSE) build frontend
	$(COMPOSE) up -d --no-build --pull never --wait postgres backend preview-worker
	$(COMPOSE) up -d --no-deps --no-build --pull never --force-recreate --wait frontend

preview-worker:
	$(COMPOSE) build preview-worker
	$(COMPOSE) up -d --no-deps --no-build --pull never --force-recreate --wait preview-worker

postgres:
	$(COMPOSE) pull postgres
	$(COMPOSE) up -d --no-deps --no-build --pull never --force-recreate --wait postgres

status:
	$(COMPOSE) ps

logs:
	$(COMPOSE) logs --tail=100

