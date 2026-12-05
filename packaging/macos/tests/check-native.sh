#!/usr/bin/env bash
# Tests for packaging/macos/check-native.mjs, run by
# .github/workflows/installer-macos.yml and safe to run anywhere: it only
# builds small made-up artifacts in a temporary folder.
#
#   bash packaging/macos/tests/check-native.sh
#
# An artifact matching its manifest and the recipe passes; one with a
# changed, extra or missing library, source archive or recipe file, a link
# out of lib/, a library without a checksum, or a folder in sources/ other
# than the recipe, is refused. The Windows check's tests are
# packaging/windows/tests/check-native.sh.
set -euo pipefail

root=$(cd "$(dirname "$0")/../../.." && pwd)
check="$root/packaging/macos/check-native.mjs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

sha() { node -e "process.stdout.write(require('crypto').createHash('sha256').update(require('fs').readFileSync(process.argv[1])).digest('hex'))" "$1"; }

# make <folder>: an artifact laid out as native/macos/bundle.sh writes it,
# with two components, three libraries, the link for the linker,
# pkgconfig/, a header and a licence text, all listed in its manifest; and in <folder>.recipe the recipe
# as the repository has it, with a README.md that is not shipped.
make() {
  local a=$1
  mkdir -p "$a/lib/pkgconfig" "$a/include" "$a/licenses/one" "$a/sources/recipe/patches/one"
  printf 'library one\n' >"$a/lib/libone.5.dylib"
  printf 'library two\n' >"$a/lib/libtwo.1.dylib"
  printf 'library three\n' >"$a/lib/libthree.2.dylib"
  ln -s libone.5.dylib "$a/lib/libone.dylib"
  printf 'prefix=x\n' >"$a/lib/pkgconfig/one.pc"
  printf 'header\n' >"$a/include/one.h"
  printf 'licence\n' >"$a/licenses/one/COPYING"
  printf 'source one\n' >"$a/sources/one-1.0.tar.gz"
  printf 'source two\n' >"$a/sources/two-2.0.tar.xz"
  printf 'a patch\n' >"$a/sources/recipe/patches/one/0001-fix.patch"
  printf 'a script\n' >"$a/sources/recipe/build.sh"
  cp -R "$a/sources/recipe" "$a.recipe"
  printf 'not shipped\n' >"$a.recipe/README.md"
  cat >"$a/manifest.json" <<EOF
{
  "target": "macos-arm64",
  "recipe": {"commit": "$(printf '0%.0s' {1..40})", "files": "sources/recipe/"},
  "components": [
    {
      "name": "one",
      "libraries": ["lib/libone.5.dylib"],
      "files": [{"name": "lib/libone.5.dylib", "sha256": "$(sha "$a/lib/libone.5.dylib")"}],
      "source": "sources/one-1.0.tar.gz",
      "source_sha256": "$(sha "$a/sources/one-1.0.tar.gz")"
    },
    {
      "name": "two",
      "libraries": ["lib/libtwo.1.dylib", "lib/libthree.2.dylib"],
      "files": [
        {"name": "lib/libtwo.1.dylib", "sha256": "$(sha "$a/lib/libtwo.1.dylib")"},
        {"name": "lib/libthree.2.dylib", "sha256": "$(sha "$a/lib/libthree.2.dylib")"}
      ],
      "source": "sources/two-2.0.tar.xz",
      "source_sha256": "$(sha "$a/sources/two-2.0.tar.xz")"
    }
  ],
  "other_files": [
    {"name": "include/one.h", "sha256": "$(sha "$a/include/one.h")"},
    {"name": "licenses/one/COPYING", "sha256": "$(sha "$a/licenses/one/COPYING")"}
  ]
}
EOF
}

failed=0
# expect <pass|refuse> <what> <folder> [<message>]: a refusal counts only if
# the check printed <message>, so a check that stops for another reason, such
# as a crash, does not pass for one.
expect() {
  local want=$1 what=$2 folder=$3 got
  if node "$check" "$folder" "$folder.recipe" >"$work/out" 2>&1; then
    got=pass
  elif [ -n "${4:-}" ] && ! grep -q -- "$4" "$work/out"; then
    got="a refusal that does not say \"$4\""
  else
    got=refuse
  fi
  if [ "$got" = "$want" ]; then
    echo "ok: $what ($want)"
  else
    echo "FAILED: $what: wanted $want, got $got" >&2
    cat "$work/out" >&2
    failed=1
  fi
}

# case_ <name>: a fresh copy of the good artifact, in $work/<name>.
case_() {
  make "$work/$1"
  echo "$work/$1"
}

a=$(case_ good)
expect pass 'an artifact matching its manifest' "$a"

a=$(case_ changed-lib)
printf 'changed\n' >>"$a/lib/libthree.2.dylib"
expect refuse 'a library changed after the manifest was written' "$a" 'lib/libthree.2.dylib: SHA-256 '

a=$(case_ extra-lib)
printf 'extra\n' >"$a/lib/libextra.1.dylib"
expect refuse 'a library the manifest does not list' "$a" 'lib/libextra.1.dylib is not listed'

a=$(case_ missing-lib)
rm "$a/lib/libtwo.1.dylib"
expect refuse 'a listed library that is missing' "$a" 'lib/libtwo.1.dylib is listed in manifest.json but missing'

a=$(case_ lib-as-link)
rm "$a/lib/libtwo.1.dylib"
ln -s libone.5.dylib "$a/lib/libtwo.1.dylib"
expect refuse 'a listed library replaced by a link to another' "$a" 'lib/libtwo.1.dylib: SHA-256 '

a=$(case_ link-out)
rm "$a/lib/libone.dylib"
ln -s ../../libone.5.dylib "$a/lib/libone.dylib"
expect refuse 'a link to a library outside the folder' "$a" 'lib/libone.dylib links to ..'

a=$(case_ link-unlisted)
rm "$a/lib/libone.dylib"
ln -s libother.1.dylib "$a/lib/libone.dylib"
expect refuse 'a link to a library the manifest does not list' "$a" 'lib/libone.dylib links to libother.1.dylib'

a=$(case_ no-lib-checksum)
node -e "const fs=require('fs');const p=process.argv[1];const m=JSON.parse(fs.readFileSync(p));m.components[1].files.pop();fs.writeFileSync(p,JSON.stringify(m))" "$a/manifest.json"
expect refuse 'a library the manifest names without a checksum' "$a" 'lib/libthree.2.dylib is not listed'

a=$(case_ empty-checksum)
sed -i.bak 's/"sha256": "[0-9a-f]*"}]/"sha256": ""}]/' "$a/manifest.json" && rm "$a/manifest.json.bak"
expect refuse 'a listed library with an empty checksum' "$a" 'a file without a name or a SHA-256'

a=$(case_ changed-source)
printf 'changed\n' >>"$a/sources/two-2.0.tar.xz"
expect refuse 'a source archive changed after the manifest was written' "$a" 'sources/two-2.0.tar.xz: SHA-256 '

a=$(case_ extra-source)
printf 'extra\n' >"$a/sources/three-3.0.tar.gz"
expect refuse 'a source archive the manifest does not list' "$a" 'sources/three-3.0.tar.gz is not listed'

a=$(case_ missing-source)
rm "$a/sources/one-1.0.tar.gz"
expect refuse 'a listed source archive that is missing' "$a" 'sources/one-1.0.tar.gz is listed in manifest.json but missing'

a=$(case_ changed-recipe)
printf 'changed\n' >>"$a/sources/recipe/patches/one/0001-fix.patch"
expect refuse 'a recipe file that differs from the repository' "$a" 'sources/recipe/patches/one/0001-fix.patch differs from native/macos'

a=$(case_ extra-recipe)
printf 'extra\n' >"$a/sources/recipe/patches/one/0002-extra.patch"
expect refuse 'a recipe file the repository does not have' "$a" 'sources/recipe/patches/one/0002-extra.patch is not in native/macos'

a=$(case_ missing-recipe)
rm "$a/sources/recipe/build.sh"
expect refuse 'a recipe file that is missing' "$a" 'sources/recipe/build.sh is missing: native/macos has it'

a=$(case_ no-recipe)
rm -r "$a/sources/recipe"
expect refuse 'no recipe at all' "$a" 'sources/recipe/ is missing'

a=$(case_ extra-folder)
mkdir "$a/sources/more"
printf 'hidden\n' >"$a/sources/more/hidden.tar.gz"
expect refuse 'a folder in sources/ other than the recipe' "$a" 'sources/more is not listed'

a=$(case_ changed-header)
printf 'changed\n' >>"$a/include/one.h"
expect refuse 'a header changed after the manifest was written' "$a" 'include/one.h: SHA-256 '

a=$(case_ changed-licence)
printf 'changed\n' >>"$a/licenses/one/COPYING"
expect refuse 'a licence text changed after the manifest was written' "$a" 'licenses/one/COPYING: SHA-256 '

a=$(case_ extra-licence)
mkdir "$a/licenses/two"
printf 'extra\n' >"$a/licenses/two/COPYING"
expect refuse 'a licence text the manifest does not list' "$a" 'licenses/two/COPYING is not listed'

a=$(case_ extra-header)
printf 'extra\n' >"$a/include/two.h"
expect refuse 'a header the manifest does not list' "$a" 'include/two.h is not listed'

a=$(case_ missing-header)
rm "$a/include/one.h"
expect refuse 'a listed header that is missing' "$a" 'include/one.h is listed in manifest.json but missing'

a=$(case_ no-licences)
rm -r "$a/licenses"
expect refuse 'no licences folder at all' "$a" 'licenses/ is missing'

# stage.sh runs the check first: it stops on a changed library, saying so,
# before it builds or stages anything.
a=$(case_ staged)
printf 'changed\n' >>"$a/lib/libone.5.dylib"
if "$root/packaging/macos/stage.sh" "$a" 1 "$a.recipe" "$work/sources.tar.gz" >"$work/out" 2>&1; then
  echo 'FAILED: stage.sh staged a changed library' >&2
  failed=1
elif ! grep -q '^lib/libone.5.dylib: SHA-256 ' "$work/out"; then
  echo 'FAILED: stage.sh stopped, but not at the checksum check:' >&2
  cat "$work/out" >&2
  failed=1
else
  echo 'ok: stage.sh stops at a changed library'
fi

exit $failed
