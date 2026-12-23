#!/usr/bin/env bash
# The release without secrets and without the repository's remote (checks.yml, «Release dry run»): the steps of
# release.sh as release.yml runs them, with keys made here, of epoch 0, and a bare repository in a temporary
# directory as the remote. It tests what the real run does (the version, the refusals, the signature, the release
# commit, the tag and its read-back) and pushes nothing anywhere else. Run from the root of a checkout, which it
# leaves as it found it. Needs minisign, jq and Go; SIGTOOL: build-sigtool.sh's program, built here where it is not set.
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
# the ML-DSA-65 ones (hybrid-sig-v1)
if [ -z "${SIGTOOL:-}" ]; then
  SIGTOOL="$tmp/sigtool"
  "$scripts/build-sigtool.sh" "$SIGTOOL"
fi
export SIGTOOL
for name in key other; do "$SIGTOOL" keygen -seed "$tmp/$name.seed" -pub "$tmp/$name.mldsa65.pub" > /dev/null; done
git init -q --bare "$tmp/remote.git"

rel() { # step
  EPOCH=0 WORK="$tmp/work" REMOTE="file://$tmp/remote.git" PUB="${PUB:-$tmp/key.pub}" \
    MLDSA_PUB="${MLDSA_PUB:-$tmp/key.mldsa65.pub}" "$scripts/release.sh" "$@"
}
sign() { MINISIGN_KEY="${KEY-$(cat "$tmp/key.key")}" MINISIGN_PASSWORD=dry-run rel sign; }
mldsa() { MLDSA_SEED="${SEED-$(cat "$tmp/key.seed")}" rel mldsa; }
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
mldsa
rel publish
[ "$(git ls-remote --tags "file://$tmp/remote.git" | wc -l)" -eq 2 ] || fail "r0.1 is not the remote's one tag (and its peeled line)"

# the same lists again are refused, and with force are r0.2
refuses "byte-identical" rel build
FORCE=true rel build
sign
mldsa
rel publish

# what the release commit is: the built commit and five files at the root, a tag and no branch
r="$(git -C "$tmp/remote.git" rev-parse "refs/tags/r0.2^{commit}")"
[ "$(git -C "$tmp/remote.git" cat-file -t refs/tags/r0.2)" = tag ] || fail "r0.2 is not an annotated tag"
[ "$(git -C "$tmp/remote.git" rev-parse "$r^")" = "$head" ] || fail "r0.2's parent is not the built commit"
want="$(printf '%s\n' manifest.json manifest.json.minisig resolvers.json "manifest.json.$("$scripts/minisign-keyid.sh" "$tmp/key.pub").minisig" \
  "manifest.json.$(base64 -d < "$tmp/key.mldsa65.pub" | sha256sum | cut -c1-16).mldsa65" | sort)"
[ "$(git -C "$tmp/remote.git" diff --name-only "$head" "$r" | sort)" = "$want" ] || fail "r0.2 differs from the built commit by other files"
[ -z "$(git -C "$tmp/remote.git" for-each-ref refs/heads)" ] || fail "the remote has a branch"
[ "$(git rev-parse HEAD)" = "$head" ] && [ -z "$(git status --porcelain)" ] || fail "the checkout was changed"

# a key that is not the pinned one, and no key at all, sign nothing
FORCE=true rel build
PUB="$tmp/other.pub" refuses "is not the key of" sign
KEY='' refuses "is not set" sign

# the same of the ML-DSA-65 key; and a release it did not sign is not published
sign
refuses "has no ML-DSA-65 signature" rel publish
SEED="$(cat "$tmp/other.seed")" refuses "is not the seed of" mldsa
SEED='' refuses "is not set" mldsa
MLDSA_PUB="$tmp/none.pub" refuses "is not there" mldsa
refuses "has no ML-DSA-65 signature" rel publish

# an empty release: lists with no measurement bring in no resolver
mkdir "$tmp/empty"
git archive HEAD | tar -x -C "$tmp/empty"
find "$tmp/empty/measurements" -type f -delete
ROOT="$tmp/empty" refuses "no resolver is in this release" rel build

echo "release dry run: ok"
