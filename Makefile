.PHONY: build check demo

build:
	go build -trimpath -o bin/remediation ./cmd/remediation

check:
	@test -z "$$(gofmt -l cmd internal demo/fixture)" || { gofmt -l cmd internal demo/fixture; exit 1; }
	go vet ./...
	go test -race -count=1 ./...

demo: build
	./demo/run.sh
