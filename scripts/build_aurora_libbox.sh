#!/bin/bash
set -euo pipefail
AURORA_PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AURORA_CORE_ROOT="${RUNNER_TEMP:-/tmp}/aurora-sing-box-1.14.8"
AURORA_CORE_COMMIT="b5576563db0e9cd475f2140d40c269e99dab0085"
AURORA_CORE_TAGS="with_gvisor,with_low_memory,with_clash_api,badlinkname,tfogo_checklinkname0"
if [[ ! -d "$AURORA_CORE_ROOT/.git" ]]; then
  git clone --depth 1 --branch v1.14.8 https://github.com/SagerNet/sing-box.git "$AURORA_CORE_ROOT"
fi
AURORA_ACTUAL_COMMIT="$(git -C "$AURORA_CORE_ROOT" rev-parse HEAD)"
test "$AURORA_ACTUAL_COMMIT" = "$AURORA_CORE_COMMIT"
mkdir -p "$AURORA_PROJECT_ROOT/Vendor"
go version
xcodebuild -version
cd "$AURORA_CORE_ROOT"
go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.12
go install github.com/sagernet/gomobile/cmd/gobind@v0.1.12
export PATH="$(go env GOPATH)/bin:$PATH"
go run -tags "$AURORA_CORE_TAGS" -ldflags '-checklinkname=0' ./cmd/sing-box check -c "$AURORA_PROJECT_ROOT/VPN/config.json"
if [[ ! -d "$AURORA_PROJECT_ROOT/Vendor/Libbox.xcframework" ]]; then
  gomobile bind -v -target=ios -iosversion=16.0 -trimpath \
    -tags "$AURORA_CORE_TAGS" \
    -ldflags '-s -w -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=1.14.8' \
    -o "$AURORA_PROJECT_ROOT/Vendor/Libbox.xcframework" ./experimental/libbox
fi
cp LICENSE "$AURORA_PROJECT_ROOT/Legal/sing-box-LICENSE.txt"
cp "$(go env GOROOT)/LICENSE" "$AURORA_PROJECT_ROOT/Legal/Go-LICENSE.txt"
AURORA_HEADER="$(find "$AURORA_PROJECT_ROOT/Vendor/Libbox.xcframework" -name Libbox.objc.h -print -quit)"
if [[ -z "$AURORA_HEADER" ]]; then
  AURORA_HEADER="$(find "$AURORA_PROJECT_ROOT/Vendor/Libbox.xcframework" -path '*/Headers/Libbox.h' -print -quit)"
fi
test -n "$AURORA_HEADER"
cp "$AURORA_HEADER" "$AURORA_PROJECT_ROOT/Vendor/Libbox-api.h"
echo "Libbox built from pinned source $AURORA_CORE_COMMIT"

AURORA_BINARY="$(find "$AURORA_PROJECT_ROOT/Vendor/Libbox.xcframework" -path '*/Libbox.framework/Libbox' -print -quit)"
file "$AURORA_BINARY"
