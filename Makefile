.PHONY: up down scan test logs
up:
	docker compose up -d --build
	@echo "PQ-Sentinel: http://localhost:8443"
down:
	docker compose down
scan:
	python3 -m collectors.tls.probe $(TARGET)
test:
	python3 -m pytest tests/ -q
logs:
	docker compose logs -f server
