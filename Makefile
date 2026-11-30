.PHONY: build check demo

build:
	go build -trimpath -o bin/remediation ./cmd/remediation

check:
	@test -z "$$(gofmt -l cmd internal demo/fixture)" || { gofmt -l cmd internal demo/fixture; exit 1; }
	python3 -B -m unittest discover -s demo/fixture -p 'test_*.py'
	go vet ./...
	go test -race -count=1 ./...

demo: build
	./scripts/install-tools.sh kind kubectl syft
	PATH="$(CURDIR)/bin/tools:$$PATH" ./demo/run.sh
