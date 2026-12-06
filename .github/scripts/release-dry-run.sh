#!/usr/bin/env bash
# The release without secrets and without the repository's remote (checks.yml, «Release dry run»): the three steps of
# release.sh as release.yml runs them, with a key made here, of epoch 0, and a bare repository in a temporary
# directory as the remote. It tests what the real run does (the version, the refusals, the signature, the release
# commit, the tag and its read-back) and pushes nothing anywhere else. Run from the root of a checkout, which it
# leaves as it found it. Needs minisign, jq and Go.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
scripts="$root/.github/scripts"
tmp="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/release-dry-run.XXXXXX")"
# the tags of epoch 0 are the dry run's: none is left in the checkout, before or after
cleanup() { rm -rf "$tmp"; git tag -l 'r0.*' | xargs -r git tag -d > /dev/null; }
trap cleanup EXIT
git tag -l 'r0.*' | xargs -r git tag -d > /dev/null
head="$(git rev-parse HEAD)"

fail() { echo "release dry run: $*" >&2; exit 1; }

# throwaway keys, with a password so that the password path is the one the real run takes
mkkey() { # name
  printf 'dry-run\ndry-run\n' | minisign -G -f -p "$tmp/$1.pub" -s "$tmp/$1.key" > /dev/null
}
mkkey key
mkkey other
git init -q --bare "$tmp/remote.git"

rel() { # step
  EPOCH=0 WORK="$tmp/work" REMOTE="file://$tmp/remote.git" PUB="${PUB:-$tmp/key.pub}" "$scripts/release.sh" "$@"
}
sign() { MINISIGN_KEY="${KEY-$(cat "$tmp/key.key")}" MINISIGN_PASSWORD=dry-run rel sign; }
# the step must fail, and say $1
refuses() {
  local want="$1" out
  shift
  if out="$("$@" 2>&1)"; then fail "did not refuse: $want"; fi
  grep -Fq -- "$want" <<< "$out" || { printf '%s\n' "$out" >&2; fail "refused, but not with: $want"; }
}

# the first release: r0.1
rel build
sign
rel publish
[ "$(git ls-remote --tags "file://$tmp/remote.git" | wc -l)" -eq 2 ] || fail "r0.1 is not the remote's one tag (and its peeled line)"

# the same lists again are refused, and with force are r0.2
refuses "byte-identical" rel build
FORCE=true rel build
sign
rel publish

# what the release commit is: the built commit and four files at the root, a tag and no branch
r="$(git -C "$tmp/remote.git" rev-parse "refs/tags/r0.2^{commit}")"
[ "$(git -C "$tmp/remote.git" cat-file -t refs/tags/r0.2)" = tag ] || fail "r0.2 is not an annotated tag"
[ "$(git -C "$tmp/remote.git" rev-parse "$r^")" = "$head" ] || fail "r0.2's parent is not the built commit"
want="$(printf '%s\n' manifest.json manifest.json.minisig resolvers.json "manifest.json.$("$scripts/minisign-keyid.sh" "$tmp/key.pub").minisig" | sort)"
[ "$(git -C "$tmp/remote.git" diff --name-only "$head" "$r" | sort)" = "$want" ] || fail "r0.2 differs from the built commit by other files"
[ -z "$(git -C "$tmp/remote.git" for-each-ref refs/heads)" ] || fail "the remote has a branch"
[ "$(git rev-parse HEAD)" = "$head" ] && [ -z "$(git status --porcelain)" ] || fail "the checkout was changed"

# a key that is not the pinned one, and no key at all, sign nothing
FORCE=true rel build
PUB="$tmp/other.pub" refuses "is not the key of" sign
KEY= refuses "is not set" sign

# an empty release: lists with no measurement bring in no resolver
mkdir "$tmp/empty"
git archive HEAD | tar -x -C "$tmp/empty"
find "$tmp/empty/measurements" -type f -delete
ROOT="$tmp/empty" refuses "no resolver is in this release" rel build

echo "release dry run: ok"
