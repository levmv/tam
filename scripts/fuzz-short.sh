#!/bin/sh
set -eu

go_cmd=${GO:-go}
fuzz_time=${FUZZTIME:-2s}
fuzz_workers=${FUZZWORKERS:-2}
targets=0

tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT INT TERM

gocache=$("$go_cmd" env GOCACHE 2>/dev/null || true)
if [ -n "$gocache" ] && [ "$gocache" != "off" ]; then
    fuzz_cache_root="$gocache/fuzz"
else
    fuzz_cache_root="$tmp_dir/cache"
fi

tab=$(printf '\t')
# Do not hide a failed package listing behind a pipeline.
packages=$("$go_cmd" list -f "{{.ImportPath}}${tab}{{.Dir}}${tab}{{range .TestGoFiles}}{{.}} {{end}}{{range .XTestGoFiles}}{{.}} {{end}}" ./...)
printf '%s\n' "$packages" > "$tmp_dir/packages"

while IFS="$tab" read -r pkg dir files; do
    [ -n "$pkg" ] || continue
    has_fuzz=0
    for file in $files; do
        if grep -Eq '^func Fuzz[A-Za-z0-9_]*\(' "$dir/$file"; then
            has_fuzz=1
            break
        fi
    done
    [ "$has_fuzz" -eq 1 ] || continue

    bin="$tmp_dir/fuzz.test"
    rm -f "$bin"
    # Compile each fuzz package once with coverage instrumentation so multi-target
    # packages do not relink for every fuzz function.
    "$go_cmd" test -c -fuzz=. -o "$bin" "$pkg"
    listing=$(cd "$dir" && "$bin" -test.list '^Fuzz')
    package_targets=$(printf '%s\n' "$listing" | sed -n '/^Fuzz[A-Za-z0-9_]*$/p')
    for target in $package_targets; do
        targets=$((targets + 1))
        cache_dir="$fuzz_cache_root/$pkg/$target"
        mkdir -p "$cache_dir"
        printf 'Fuzzing %s/%s\n' "$pkg" "$target"
        (cd "$dir" && "$bin" -test.run '^$' -test.fuzz "^${target}$" \
            -test.fuzztime "$fuzz_time" -test.parallel "$fuzz_workers" \
            -test.fuzzcachedir "$cache_dir")
    done
done < "$tmp_dir/packages"

if [ "$targets" -eq 0 ]; then
    echo 'No fuzz targets found' >&2
    exit 1
fi
