.PHONY: ui build app test helper run open-app scan bench clean

ui:
	cd web && pnpm build

test:
	go test -count=1 -race ./...

helper:
	mkdir -p bin
	go build -o ./bin/vaultnet-helper ./cmd/vaultnet-helper

build: ui helper
	go build -o ./vaultnet ./cmd/vaultnet

app:
	chmod +x ./scripts/package-macos-app.sh
	./scripts/package-macos-app.sh

open-app: app
	open ./dist/VaultNet.app

run: build
	./vaultnet serve --open

scan: build
	./vaultnet scan --hide-ip

bench: build
	./vaultnet bench --samples 24

clean:
	rm -rf ./vaultnet ./bin/vaultnet-helper ./dist/VaultNet.app
