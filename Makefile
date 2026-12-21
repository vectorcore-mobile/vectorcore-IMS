VERSION ?= 0.1.0
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS = -X main.version=$(VERSION) -X main.buildDate=$(BUILD_DATE)

.PHONY: build web test fuzz check clean distclean

build: web
	go build -ldflags "$(LDFLAGS)" -o bin/pcscf ./cmd/pcscf
	go build -ldflags "$(LDFLAGS)" -o bin/icscf ./cmd/icscf
	go build -ldflags "$(LDFLAGS)" -o bin/scscf ./cmd/scscf
	go build -ldflags "$(LDFLAGS)" -o bin/ecscf ./cmd/ecscf
	go build -ldflags "$(LDFLAGS)" -o bin/lrf ./cmd/lrf
	go build -ldflags "$(LDFLAGS)" -o bin/bgcf ./cmd/bgcf
	go build -ldflags "$(LDFLAGS)" -o bin/ibcf ./cmd/ibcf
	go build -ldflags "$(LDFLAGS)" -o bin/mgcf ./cmd/mgcf

# Go types -> OpenAPI -> TypeScript types -> web/dist (committed).
web:
	go run ./cmd/pcscf -openapi > web/openapi.json
	go run ./cmd/icscf -openapi > web/openapi-icscf.json
	go run ./cmd/scscf -openapi > web/openapi-scscf.json
	go run ./cmd/ecscf -openapi > web/openapi-ecscf.json
	go run ./cmd/bgcf -openapi > web/openapi-bgcf.json
	go run ./cmd/ibcf -openapi > web/openapi-ibcf.json
	cd web && npm install --no-fund --no-audit && npm run types && npm run build

test:
	test -z "$$(gofmt -l api cmd internal roles web/embed.go)"
	go vet ./...
	go test -race ./...

fuzz:
	for f in FuzzParse FuzzURI FuzzURIHeaderFields FuzzVia FuzzNameAddr FuzzSessionExpires; do go test -run xxx -fuzz "^$$f$$" -fuzztime 30s ./internal/sip || exit 1; done
	go test -run xxx -fuzz FuzzHeaders -fuzztime 30s ./roles/pcscf
	go test -run xxx -fuzz FuzzMedia -fuzztime 30s ./roles/pcscf
	go test -run xxx -fuzz FuzzReginfo -fuzztime 30s ./roles/pcscf
	go test -run xxx -fuzz FuzzEmergencyMatch -fuzztime 30s ./roles/pcscf
	go test -run xxx -fuzz FuzzRestorationIMSI -fuzztime 30s ./roles/pcscf
	go test -run xxx -fuzz FuzzParse -fuzztime 30s ./internal/sdp
	go test -run xxx -fuzz FuzzParse -fuzztime 30s ./internal/secagree
	go test -run xxx -fuzz FuzzParse -fuzztime 30s ./internal/multipart
	go test -run xxx -fuzz FuzzProfile -fuzztime 30s ./internal/cx
	go test -run xxx -fuzz FuzzParse -fuzztime 30s ./internal/cx
	go test -run xxx -fuzz FuzzServerParse -fuzztime 30s ./internal/cx
	go test -run xxx -fuzz FuzzRestorationInfo -fuzztime 30s ./internal/cx
	go test -run xxx -fuzz FuzzHeaders -fuzztime 30s ./roles/icscf
	go test -run xxx -fuzz FuzzMatch -fuzztime 30s ./roles/ecscf
	go test -run xxx -fuzz FuzzParseEmeLIA -fuzztime 30s ./roles/lrf
	go test -run xxx -fuzz FuzzNumber -fuzztime 30s ./roles/bgcf
	go test -run xxx -fuzz FuzzScreen -fuzztime 30s ./roles/ibcf
	go test -run xxx -fuzz FuzzCalls -fuzztime 30s ./roles/mgcf
	go test -run xxx -fuzz FuzzDecode -fuzztime 30s ./internal/m3ua
	go test -run xxx -fuzz FuzzDecode -fuzztime 30s ./internal/isup
	go test -run xxx -fuzz FuzzParams -fuzztime 30s ./internal/isup
	go test -run xxx -fuzz FuzzReceive -fuzztime 30s ./internal/circuit
	go test -run xxx -fuzz FuzzParse -fuzztime 30s ./internal/h248
	go test -run xxx -fuzz FuzzSave -fuzztime 30s ./internal/config
	go test -run xxx -fuzz FuzzMerge -fuzztime 30s ./internal/sdp
	go test -run xxx -fuzz FuzzDecode -fuzztime 30s ./internal/rtpengine
	go test -run xxx -fuzz FuzzAnswer -fuzztime 30s ./internal/stun
	go test -run xxx -fuzz FuzzSplitTarget -fuzztime 30s ./internal/sbi
	go test -run xxx -fuzz FuzzProblemOf -fuzztime 30s ./internal/sbi
	go test -run xxx -fuzz FuzzTerminate -fuzztime 30s ./internal/n5
	go test -run xxx -fuzz FuzzFeatures -fuzztime 30s ./internal/n5
	go test -run xxx -fuzz FuzzDecodeAVPs -fuzztime 30s ./internal/diameter/codec
	go test -run xxx -fuzz FuzzDecodeMessage -fuzztime 30s ./internal/diameter/codec

# For CI: fails if the committed UI does not match its source.
check: web test
	git diff --exit-code -- web/dist web/openapi*.json web/src/*.gen.ts
	test -z "$$(git ls-files --others --exclude-standard web/dist)"

# Built programs only. The generated UI (web/dist, openapi*.json, *.gen.ts) is
# committed and stays.
clean:
	rm -rf bin

# Also the UI's downloaded packages; make web installs them again.
distclean: clean
	rm -rf web/node_modules
