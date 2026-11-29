.PHONY: test lint integration

test:
	go test -race ./...

lint:
	test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	go vet ./...
	shellcheck test/integration/*.sh

integration:
	test/integration/run.sh
