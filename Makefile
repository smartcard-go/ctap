OSES := darwin linux windows

.PHONY: vet build test tidy

vet:
	@for os in $(OSES); do CGO_ENABLED=0 GOOS=$$os go vet ./... || exit 1; done

build:
	@for os in $(OSES); do CGO_ENABLED=0 GOOS=$$os go build ./... || exit 1; done

test:
	go test -count=1 -race ./...

tidy:
	go mod tidy
