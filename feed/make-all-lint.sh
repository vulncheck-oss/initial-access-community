#!/bin/bash

###
# Used to test linting of all projects and used by github actions
###

# Pass 1: pre-warm the Go module cache so the lint/build pass doesn't
# spend time downloading per module.
function warm_cache_recursive() {
    for dir in "$1"/*; do
        if [ -d "$dir" ] && [ "$(basename "$dir")" != "build" ]; then
            if [ -e "$dir/Makefile" ] && [ -f "$dir/go.mod" ]; then
                echo "Caching modules: $dir"
                (cd "$dir" && go mod download) || true
            fi
            warm_cache_recursive "$dir"
        fi
    done
}

# Pass 2: format, lint, and compile. golangci-lint caches analysis
# results so unchanged source files get a fast path.
function run_make_recursive() {
    local status=0
    for dir in "$1"/*; do
        if [ -d "$dir" ] && [ "$(basename "$dir")" != "build" ]; then
            if [ -e "$dir/Makefile" ]; then
                if [ -f "$dir/go.mod" ]; then
                    echo "Entering directory: $dir"
                    (cd "$dir" && make compile && make clean) || status=1
                fi
            fi
            run_make_recursive "$dir" || status=1
        fi

        if [ "$status" -eq 1 ]; then
            return $status
        fi

    done
    return $status
}

echo "=== Pass 1: warming module cache ==="
warm_cache_recursive .
echo "=== Pass 2: format, lint, compile ==="
run_make_recursive .
