#!/bin/sh
# Builds the files that people download, for every system, into out/download.
cd "$(dirname "$0")/.." || exit 1
version=$(sed -n 's/^const version = "\(.*\)"$/\1/p' main.go); [ -n "$version" ] || exit 1
rm -rf out/download; mkdir -p out/download || exit 1
for x in windows/amd64/windows-x64.exe windows/arm64/windows-arm64.exe darwin/arm64/macos-arm64 darwin/amd64/macos-x64 \
  linux/amd64/linux-x64 linux/arm64/linux-arm64 android/arm64/android-arm64; do
  os=${x%%/*}; rest=${x#*/}
  CGO_ENABLED=0 GOOS=$os GOARCH=${rest%%/*} go build -trimpath -ldflags='-s -w' -o "out/download/ruvrel-${rest#*/}" . || exit 1
done
go run ./tools/pack "$version" out/download/ruvrel-linux-x64 amd64 out/download/ruvrel-linux-x64 || exit 1
go run ./tools/pack "$version" out/download/ruvrel-linux-arm64 arm64 out/download/ruvrel-linux-arm64 || exit 1
cd out/download && sha256sum ruvrel-* > SHA256SUMS.txt && ls -l
