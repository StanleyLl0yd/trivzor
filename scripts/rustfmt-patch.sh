#!/usr/bin/env bash
set -euo pipefail

patch=${1:?patch output path required}
if [[ -n "$(git status --porcelain)" ]]; then
  echo "Formatting requires a clean checkout" >&2
  exit 1
fi

printf 'Rustfmt source SHA: %s\n' "$(git rev-parse HEAD)"
rustc -Vv
cargo fmt --version
cargo fmt --all
cargo fmt --all -- --check

git diff --cached --quiet
if [[ -n "$(git ls-files --others --exclude-standard)" ]]; then
  echo "Unexpected untracked files" >&2
  exit 1
fi
while IFS= read -r -d '' path; do
  if [[ "$path" != *.rs ]]; then
    echo "Unexpected non-Rust change" >&2
    exit 1
  fi
done < <(git diff --name-only -z)
git diff --check
git diff --no-ext-diff --no-textconv --binary -- '*.rs' > "$patch"

token="$(python -c 'import secrets; print(secrets.token_hex(16))')"
printf '::stop-commands::%s\n' "$token"
printf '%s\n' 'BEGIN RUSTFMT PATCH'
cat "$patch"
printf '%s\n' 'END RUSTFMT PATCH'
printf '::%s::\n' "$token"
