#!/bin/bash

# Ayabird Build Script for Linux/macOS

set -e

echo "========================================"
echo "  Ayabird Build Script"
echo "========================================"
echo ""

# Color codes
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

VERSION=${VERSION:-"1.0.0"}
CORE_REF=${CORE_REF:-"v1.13.0-alpha.27"}
OUTPUT_DIR="dist"
CORE_REPO="https://github.com/qr243vbi/sing-box.git"
HOST_GOOS=""
HOST_GOARCH=""
EXE_SUFFIX=""

# Functions
print_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

check_dependencies() {
    print_info "Checking dependencies..."

    if ! command -v go &> /dev/null; then
        print_error "Go is not installed. Please install Go 1.21 or later."
        exit 1
    fi

    if ! command -v git &> /dev/null; then
        print_error "git is not installed."
        exit 1
    fi

    if ! command -v yarn &> /dev/null && ! command -v npm &> /dev/null; then
        print_error "Neither yarn nor npm is installed. Please install one of them."
        exit 1
    fi

    print_info "All dependencies are satisfied."
}

ensure_core() {
    print_info "Ensuring core source at fixed ref ${CORE_REF}..."

    if [[ -d .git ]] && [[ -f .gitmodules ]] && [[ ! -f core/go.mod ]]; then
        git submodule update --init --recursive core
    fi

    if [[ ! -f core/go.mod ]]; then
        rm -rf core
        git clone --depth 1 --branch "${CORE_REF}" "${CORE_REPO}" core
    fi

    if [[ ! -d core/cmd/sing-box ]]; then
        print_error "core/cmd/sing-box not found, can not build ayabird_core"
        exit 1
    fi

    if [[ -d core/.git ]]; then
        git -C core fetch --depth 1 origin "refs/tags/${CORE_REF}:refs/tags/${CORE_REF}" >/dev/null 2>&1 || true
        git -C core checkout "${CORE_REF}" >/dev/null 2>&1 || print_warn "Failed to checkout exact core ref, using current core content."
    else
        print_warn "core has no git metadata, using local pinned source snapshot."
    fi
}

build_frontend() {
    print_info "Building frontend..."

    cd web

    if command -v yarn &> /dev/null; then
        yarn install
        yarn build
    else
        npm install
        npm run build
    fi

    cd ..

    print_info "Frontend build completed."
}

build_backend() {
    print_info "Building ayabird and ayabird_core..."

    mkdir -p "$OUTPUT_DIR"

    rm -f "$OUTPUT_DIR/ayabird" "$OUTPUT_DIR/ayabird.exe" "$OUTPUT_DIR/ayabird_core" "$OUTPUT_DIR/ayabird_core.exe"

    go mod tidy

    unset GOOS
    unset GOARCH
    HOST_GOOS=$(go env GOOS)
    HOST_GOARCH=$(go env GOARCH)

    if [ "$HOST_GOOS" = "windows" ]; then
        EXE_SUFFIX=".exe"
    else
        EXE_SUFFIX=""
    fi

    GOOS="$HOST_GOOS" GOARCH="$HOST_GOARCH" CGO_ENABLED=0 go build -ldflags "-s -w -X main.version=$VERSION" -o "$OUTPUT_DIR/ayabird$EXE_SUFFIX" .
    GOOS="$HOST_GOOS" GOARCH="$HOST_GOARCH" CGO_ENABLED=0 go build -C core -ldflags "-s -w" -o "../$OUTPUT_DIR/ayabird_core$EXE_SUFFIX" ./cmd/sing-box

    print_info "Host target: $HOST_GOOS/$HOST_GOARCH"
    print_info "Built $OUTPUT_DIR/ayabird$EXE_SUFFIX"
    print_info "Built $OUTPUT_DIR/ayabird_core$EXE_SUFFIX"
}

package_release() {
    print_info "Packaging release..."

    tar -czf "ayabird-${HOST_GOOS:-$(go env GOOS)}-release.tar.gz" -C "$OUTPUT_DIR" "ayabird$EXE_SUFFIX" "ayabird_core$EXE_SUFFIX" -C .. web/dist

    print_info "Packaging completed."
}

main() {
    print_info "Starting build process..."
    echo ""

    check_dependencies
    echo ""

    ensure_core
    echo ""

    build_frontend
    echo ""

    build_backend
    echo ""

    if [ "$1" = "release" ]; then
        package_release
        echo ""
    fi

    print_info "Build process completed successfully!"
    print_info "Output directory: $OUTPUT_DIR"
}

# Run main
main "$@"
