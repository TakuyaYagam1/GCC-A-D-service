COMPOSE ?= docker compose

COMPONENTS := backend frontend preview
SELECTED := $(filter $(COMPONENTS),$(MAKECMDGOALS))
SERVICES := $(subst preview,preview-worker,$(if $(SELECTED),$(SELECTED),$(COMPONENTS)))

.PHONY: generate up rebuild restart down status logs $(COMPONENTS)

generate:
	$(MAKE) -C backend generate

up:
	$(COMPOSE) up -d --build --wait $(SERVICES)

rebuild:
	$(COMPOSE) build $(SERVICES)
	$(COMPOSE) up -d --no-deps --no-build --pull never --force-recreate --wait $(SERVICES)

restart:
	$(COMPOSE) restart $(SERVICES)
	$(COMPOSE) up -d --no-build --pull never --wait $(SERVICES)

down:
	$(COMPOSE) down

status:
	$(COMPOSE) ps $(subst preview,preview-worker,$(SELECTED))

logs:
	$(COMPOSE) logs --tail=100 $(subst preview,preview-worker,$(SELECTED))

$(COMPONENTS):
	@:
