#!/bin/sh
# Builds ruvrel for the phone (Termux), this Linux, macOS and Windows, into out/.
cd "$(dirname "$0")/.." && mkdir -p out || exit 1
export CGO_ENABLED=0
GOOS=android GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o out/ruvrel-phone . &&
go build -trimpath -ldflags='-s -w' -o out/ruvrel-here . &&
for x in darwin/arm64 windows/amd64; do
  end=; [ "${x%/*}" = windows ] && end=.exe
  GOOS=${x%/*} GOARCH=${x#*/} go build -trimpath -ldflags='-s -w' -o "out/ruvrel-${x%/*}$end" . || exit 1
done &&
ls -l out && sha256sum out/ruvrel-*
