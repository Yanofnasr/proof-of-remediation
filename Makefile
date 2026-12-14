.PHONY: build check check-kubernetes demo

build:
	go build -trimpath -o bin/remediation ./cmd/remediation

check-kubernetes:
	@modules=$$(go list -mod=readonly -m k8s.io/api k8s.io/apimachinery k8s.io/client-go) || exit 1; \
	printf '%s\n' "$$modules" | awk 'NR == 1 { version = $$2 } NF != 2 || $$2 != version { exit 1 }' || \
	{ echo "Kubernetes modules must use the same release. Update k8s.io/client-go first." >&2; echo "$$modules" >&2; exit 1; }

check: check-kubernetes
	@test -z "$$(gofmt -l cmd internal demo/fixture)" || { gofmt -l cmd internal demo/fixture; exit 1; }
	python3 -B -m unittest discover -s demo/fixture -p 'test_*.py'
	go vet ./...
	go test -race -count=1 ./...

demo: build
	./scripts/install-tools.sh kind kubectl syft
	PATH="$(CURDIR)/bin/tools:$$PATH" ./demo/run.sh
