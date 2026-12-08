#!/usr/bin/env bash
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
export RUSTUP_TOOLCHAIN="$(rustup show active-toolchain | cut -d' ' -f1)"
temp="$(mktemp -d)"
trap 'rm -rf -- "$temp"' EXIT
mkdir "$temp/fixture"
cd "$temp/fixture"

git init -q
git config user.name "Trivzor test fixture"
git config user.email "fixture@example.invalid"
printf '[package]\nname = "format_fixture"\nversion = "0.0.0"\nedition = "2024"\n' > Cargo.toml
mkdir src
printf 'fn main(){println!("fixture");}\n' > src/main.rs
git add Cargo.toml src/main.rs
git commit -qm fixture

if cargo fmt --all -- --check; then
  echo "Fixture unexpectedly formatted" >&2
  exit 1
fi
bash "$root/scripts/rustfmt-patch.sh" "$temp/format.patch"
test -s "$temp/format.patch"
git restore --worktree -- src/main.rs
git apply --check "$temp/format.patch"
git apply "$temp/format.patch"
cargo fmt --all -- --check

if bash "$root/scripts/rustfmt-patch.sh" "$temp/dirty.patch"; then
  echo "Dirty checkout accepted" >&2
  exit 1
fi
test ! -e "$temp/dirty.patch"
git add src/main.rs
git commit -qm formatted
bash "$root/scripts/rustfmt-patch.sh" "$temp/clean.patch"
test -f "$temp/clean.patch"
test ! -s "$temp/clean.patch"
test -z "$(git status --porcelain)"
echo "Rustfmt patch round trip and clean/dirty controls passed"
