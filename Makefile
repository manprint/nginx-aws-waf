SHELL := /bin/bash
.PHONY: help fetch wafctl test-unit

help: ## list targets
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/' | sort

fetch: ## download vendor sources, IP lists, AWS docs
	./scripts/fetch-all.sh

wafctl: ## build wafctl into wafctl/bin
	cd wafctl && go build -o bin/wafctl ./cmd/wafctl

test-unit: ## go unit tests (-count=1: the test cache does not see changes to ../waf and ../profiles)
	cd wafctl && go test -count=1 ./...

VECTOR_IMAGE := timberio/vector:0.64.0-alpine
.PHONY: test-vector check-copies lint
test-vector: ## unit test della redazione in vector/node.yaml (Docker)
	docker run --rm -v $(CURDIR)/deploy/vector/node.yaml:/c/node.yaml:ro -v $(CURDIR)/tests/vector:/t:ro $(VECTOR_IMAGE) test /c/node.yaml /t/node-redaction.yaml

check-copies: ## i file duplicati tra le cartelle deploy* sono identici
	./scripts/check-copies.sh

lint: ## golangci-lint, govulncheck, shellcheck
	cd wafctl && golangci-lint run && govulncheck ./...
	git ls-files -z | xargs -0 grep -lZ '^#!.*\(ba\)\?sh' | xargs -0 shellcheck -S warning

.PHONY: release
release: ## release tarball build/nginx-aws-waf-$(VERSION).tar.gz (make release VERSION=x.y.z)
	@[ -n "$(VERSION)" ] || { echo "usage: make release VERSION=x.y.z" >&2; exit 2; }
	./scripts/build-release.sh $(VERSION)

TF_IMAGE := hashicorp/terraform:1.17.3
.PHONY: tf-validate
tf-validate: ## terraform init (no backend) + validate of deploy/terraform in Docker (never applied)
	docker run --rm -u $$(id -u):$$(id -g) -e HOME=/tmp -v $(CURDIR)/deploy/terraform:/tf -w /tf $(TF_IMAGE) init -backend=false -input=false >/dev/null
	docker run --rm -u $$(id -u):$$(id -g) -e HOME=/tmp -v $(CURDIR)/deploy/terraform:/tf -w /tf $(TF_IMAGE) validate
	docker run --rm -u $$(id -u):$$(id -g) -e HOME=/tmp -v $(CURDIR)/deploy/terraform:/tf -w /tf $(TF_IMAGE) fmt -check -diff

.PHONY: aws-export-check
aws-export-check: wafctl ## T-EXP7: export-aws JSON of every lab site + offline AWS CLI validation
	@mkdir -p build/aws; rc=0; for f in lab/config/sites/*.yaml; do s=$$(basename $$f .yaml); \
	  ./wafctl/bin/wafctl export-aws --config lab/config --site $$s --allow-lossy --acl-only -o build/aws/$$s.json 2>/dev/null || rc=1; \
	  r=$$(./scripts/aws-validate-acl.sh build/aws/$$s.json | tail -1); echo "$$s $$r"; [ "$$r" = VALID ] || rc=1; done; exit $$rc

.PHONY: final-check
final-check: wafctl ## G-FINAL: reference scenario steps 1-8 (lab up, corpus, legit, ClickHouse, report, export, bypass, alert, terraform)
	./scripts/final-check.sh

.PHONY: lists
lists: ## prepare .run/lists for lab renders and nginx -t
	mkdir -p .run/lists && cp data/ip-reputation/*.txt .run/lists/ && cp data/ip-reputation/custom-test.txt .run/lists/custom-reputation.txt && printf '2001:db8:bad::/48\n' >> .run/lists/custom-reputation.txt && printf '# placeholder\n' > .run/lists/HostingProviderIPList.txt

export WAF_HOME := $(CURDIR)
export WAF_CONFIG_DIR ?= $(CURDIR)/lab/config
export WAF_DATA_DIR ?= $(CURDIR)/.run
export WAF_COMPOSE_EXTRA ?= deploy/compose/lab-min.yml
export WAF_CENTRAL_DIR ?= $(WAF_DATA_DIR)/central
export WAF_NODE_ID ?= lab-node-1
# lab: start the compose profile "test" services (alert-sink)
export COMPOSE_PROFILES ?= test
# lab node.yaml: role all-in-one, network bridge → node + central compose files (same as wafctl apply)
export WAF_HTTP_PORT ?= $(shell sed -n 's/^listen:.*http: *\([0-9]*\).*/\1/p' $(WAF_CONFIG_DIR)/node.yaml)
export WAF_HTTPS_PORT ?= $(shell sed -n 's/^listen:.*https: *\([0-9]*\).*/\1/p' $(WAF_CONFIG_DIR)/node.yaml)
COMPOSE_NODE = docker compose -p waf --env-file $(WAF_CONFIG_DIR)/secrets.env -f deploy/compose/node.yml -f deploy/compose/node.bridge.yml -f deploy/compose/central.yml -f deploy/compose/central.bridge.yml -f deploy/compose/lab-min.yml

.PHONY: dashboards
dashboards: ## regenerate deploy/grafana/dashboards/*.json from deploy/grafana/panels.py
	python3 scripts/gen-dashboards.py
	python3 scripts/gen-dashboards.py --check

.PHONY: geoip-test
geoip-test: ## MaxMind test databases as $(WAF_DATA_DIR)/geoip/GeoLite2-{Country,ASN}.mmdb (lab only)
	mkdir -p $(WAF_DATA_DIR)/geoip
	curl -sSfL -o $(WAF_DATA_DIR)/geoip/GeoLite2-Country.mmdb https://github.com/maxmind/MaxMind-DB/raw/main/test-data/GeoIP2-Country-Test.mmdb
	curl -sSfL -o $(WAF_DATA_DIR)/geoip/GeoLite2-ASN.mmdb https://github.com/maxmind/MaxMind-DB/raw/main/test-data/GeoLite2-ASN-Test.mmdb

.PHONY: lab-min-up lab-min-down
lab-min-up: wafctl lists ## start the minimal lab (WAF node + echo + central ClickHouse/Vector)
	mkdir -p .run/runtime .run/logs .run/certs .run/geoip .run/raw .run/vector $(WAF_CENTRAL_DIR)/clickhouse $(WAF_CENTRAL_DIR)/vector $(WAF_CENTRAL_DIR)/prometheus/data $(WAF_CENTRAL_DIR)/grafana/data $(WAF_CENTRAL_DIR)/apprise
	./wafctl/bin/wafctl secrets init
	@[ -s $(WAF_CONFIG_DIR)/pki/ca.pem ] || ./wafctl/bin/wafctl pki init --name lab
	@[ -s $(WAF_DATA_DIR)/geoip/GeoLite2-Country.mmdb ] || $(MAKE) geoip-test
	./wafctl/bin/wafctl apply
	$(COMPOSE_NODE) up -d --build --wait

lab-min-down: ## stop the minimal lab
	$(COMPOSE_NODE) down

COMPOSE_LAB = $(COMPOSE_NODE) -f deploy/compose/lab.yml

.PHONY: lab-up lab-down lab-reset
lab-up: export WAF_COMPOSE_EXTRA = deploy/compose/lab-min.yml:deploy/compose/lab.yml
lab-up: lab-min-up ## start the full lab (WAF node + Odoo 12/14/16/18)
	$(COMPOSE_LAB) up -d pg12 pg13 pg15 pg16
	./scripts/lab-init-odoo.sh
	./wafctl/bin/wafctl apply

lab-down: ## stop the full lab (volumes kept)
	$(COMPOSE_LAB) down

lab-reset: ## stop the full lab and delete its volumes (Odoo databases)
	@if [ "$(FORCE)" != 1 ]; then read -p "Delete all lab volumes (Odoo databases)? [y/N] " a; [ "$$a" = y ]; fi
	$(COMPOSE_LAB) down -v

.PHONY: lab-legit
lab-legit: ## Playwright legit Odoo flows through the WAF (G-U23)
	tests/legit/run.sh shop12,shop14,shop16,shop18

.PHONY: lab-attack
lab-attack: ## nuclei + nikto against the Odoo sites (G-U24)
	scripts/lab-attack.sh shop12,shop14,shop16,shop18

.PHONY: lab-matrix
lab-matrix: ## lab matrix (clickhouse local over today's raw logs) → build/lab/matrix.md
	scripts/lab-matrix.sh

.PHONY: test-odoo
test-odoo: ## run the demo corpus against the four Odoo sites (G-U22)
	@rc=0; for v in 12 14 16 18; do echo "== shop$$v"; ./wafctl/bin/wafctl test run --suite tests/corpus --filter-site demo --retarget demo=shop$$v --exceptions tests/odoo-exceptions.yaml || rc=1; done; exit $$rc

.PHONY: test-e2e
test-e2e: lab-min-up ## run the request corpus against the lab node (G-U16)
	./wafctl/bin/wafctl test run --suite tests/corpus
