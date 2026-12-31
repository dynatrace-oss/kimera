.PHONY: markdownlint markdownlint-fix

MD_LINT_CLI_IMAGE := "ghcr.io/igorshubovych/markdownlint-cli:v0.31.1"

markdownlint:
	docker run -v $(CURDIR):/workdir --rm  $(MD_LINT_CLI_IMAGE)  "**/*.md"

markdownlint-fix:
	docker run -v $(CURDIR):/workdir --rm  $(MD_LINT_CLI_IMAGE)  "**/*.md" --fix

.PHONY: docs docs-check docs-clean

docs:
	cd docs && npm ci && npm run build

docs-check: docs
	node docs/scripts/docs-check.mjs

docs-clean:
	rm -rf docs/dist docs/.astro

.PHONY: go-provision go-check go-advisory

go-provision:
	bash tools/go-checks.sh $@

go-check:
	bash tools/go-checks.sh $@

go-advisory:
	bash tools/go-checks.sh $@

.PHONY: test-kind-provision test-kind-create test-kind test-kind-clean test-kind-all test-kind-sweep

# KUBE_VERSION (1.30|1.35) and CLUSTER select the kind runtime; both reach every recipe.
export KUBE_VERSION CLUSTER

HARNESSCTL := tmp/kind-harness/bin/harnessctl

$(HARNESSCTL): FORCE
	cd controller && GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOFLAGS=-mod=readonly go build -o $(CURDIR)/$@ ./cmd/harnessctl

.PHONY: FORCE
FORCE:

test-kind-provision: $(HARNESSCTL)
	cd controller && GOTOOLCHAIN=local GOWORK=off go mod download k8s.io/apiserver@v0.35.0
	$(HARNESSCTL) provision

test-kind-create: $(HARNESSCTL)
	$(HARNESSCTL) create

test-kind:
	bash tools/kind-harness/test.sh

test-kind-clean:
	bash tools/kind-harness/clean.sh

test-kind-all:
	bash tools/kind-harness/run.sh

test-kind-sweep: $(HARNESSCTL)
	$(HARNESSCTL) sweep --all
