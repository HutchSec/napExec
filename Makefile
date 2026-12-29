.PHONY: install dev lint test build clean

install:
	pip install .

dev:
	pip install -e ".[dev]"

lint:
	ruff check .

test:
	pytest -q

build:
	python -m build

clean:
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache napexec-out
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
