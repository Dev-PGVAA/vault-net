.PHONY: ui build app dmg release-linux release-windows release-all test helper run open-app scan bench clean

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

dmg:
	chmod +x ./scripts/package-macos-app.sh ./scripts/package-macos-dmg.sh
	./scripts/package-macos-dmg.sh

release-linux:
	chmod +x ./scripts/build-release-artifacts.sh
	TARGETS="linux/amd64 linux/arm64" ./scripts/build-release-artifacts.sh

release-windows:
	chmod +x ./scripts/build-release-artifacts.sh
	TARGETS="windows/amd64 windows/arm64" ./scripts/build-release-artifacts.sh

release-all:
	chmod +x ./scripts/package-macos-app.sh ./scripts/package-macos-dmg.sh ./scripts/build-release-artifacts.sh
	BUILD_MACOS_DMG=1 MACOS_ARCHES="arm64 amd64" ./scripts/build-release-artifacts.sh

open-app: app
	open ./dist/VaultNet.app

run: build
	./vaultnet serve --open

scan: build
	./vaultnet scan --hide-ip

bench: build
	./vaultnet bench --samples 24

clean:
	rm -rf ./vaultnet ./bin/vaultnet-helper ./dist/VaultNet.app ./dist/*.dmg ./dist/*.tar.gz ./dist/*.zip ./dist/SHA256SUMS.txt
