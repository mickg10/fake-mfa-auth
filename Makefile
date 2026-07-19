.DEFAULT_GOAL := help
.PHONY: help test run docker_build docker_run docker_stop

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN{FS=":.*?## "}{printf "  \033[1m%-14s\033[0m %s\n", $$1, $$2}'

test: ## Run the test suite (uv + pytest)
	uv run pytest -q

run: ## Run the server locally (DB in ./data so it works without root)
	uv run python fake_mfa_server.py --db ./data/mfa_vault.db

docker_build: ## Build the image via docker compose
	docker compose build

docker_run: ## Start the container via docker compose (detached, port 8000)
	docker compose up -d

docker_stop: ## Stop and remove the container via docker compose
	docker compose down
