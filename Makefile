CONTROLLER_GEN ?= go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.23.0

.PHONY: all
all: generate manifests build test

## generate: generate DeepCopy implementations
.PHONY: generate
generate:
	$(CONTROLLER_GEN) object:headerFile=hack/boilerplate.go.txt paths=./api/... paths=./internal/trivy/...

## manifests: generate CRD and RBAC manifests into config/
.PHONY: manifests
manifests:
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:artifacts:config=config/crd
	$(CONTROLLER_GEN) rbac:roleName=vexr paths=./cmd/... paths=./internal/... output:rbac:artifacts:config=config/rbac

## build: build the controller and the kubectl plugin
.PHONY: build
build:
	go build -o bin/vexr ./cmd/vexr
	go build -o bin/kubectl-vexr ./cmd/kubectl-vexr

## test: run unit tests
.PHONY: test
test:
	go test ./...

## vet: run go vet
.PHONY: vet
vet:
	go vet ./...

## run: run locally against the current kubeconfig
.PHONY: run
run:
	go run ./cmd/vexr --config=hack/config.local.yaml
