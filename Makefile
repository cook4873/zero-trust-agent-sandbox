.PHONY: test test-sanitizer build run clean

test:
	python3 -m unittest discover -s tests -v

test-sanitizer:
	@mkdir -p .sandbox-staging
	@python3 scripts/sanitize_inputs.py examples/mock-sbom-triage/sample-cyclonedx.json .sandbox-staging/test-out.json
	@cat .sandbox-staging/test-out.json
	@rm -rf .sandbox-staging

build:
	docker compose build

run:
	./scripts/run-sandbox.sh

clean:
	docker compose down --remove-orphans
	rm -rf .sandbox-staging output/*
