.PHONY: up down test lint logs

up:
	docker compose up --build -d

down:
	docker compose down -v

test:
	docker compose exec api pytest -v

lint:
	docker compose exec api ruff check app/ && docker compose exec api mypy app/

logs:
	docker compose logs -f
