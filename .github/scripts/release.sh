#!/usr/bin/env bash
# The release's steps (docs/RELEASES.md §8.2), shared by .github/workflows/release.yml and the dry run of
# checks.yml, so that the dry run tests the code that signs and tags:
#
#   release.sh build    the next version, the files, and the refusals (an empty release, one the last repeats)
#   release.sh sign     manifest.json signed with the key from MINISIGN_KEY and MINISIGN_PASSWORD
#   release.sh mldsa    manifest.json signed with ML-DSA-65 too (hybrid-sig-v1), with the seed from MLDSA_SEED
#   release.sh publish  the signatures checked against the pinned key, the release commit, the annotated tag pushed
#                       and read back
#
# Steps, not one process: each key is in the environment of its own step alone, so the Go build and everything else
# runs without them. The script never prints a key, the password or the token, and never runs with `set -x`.
#
# Environment (what is not named here is not read):
#   EPOCH       the key's epoch: 1 for a release; 0 only in the dry run, with a key made on the spot
#   WORK        a directory outside the checkout for the files and the state between steps
#   REMOTE      where the tags are listed and the tag pushed: the repository's URL; the dry run's is a local file URL
#   PUB         the pinned public key: keys/resolvers.pub (the dry run's is its own)
#   MLDSA_PUB   the ML-DSA-65 one paired with it: keys/resolvers.mldsa65.pub (the dry run's is its own)
#   SIGTOOL     (mldsa, publish) build-sigtool.sh's program
#   ROOT        the checkout nrcheck builds from (default .)
#   FORCE       "true" to release lists byte-identical to the last release's
#   MINISIGN_KEY, MINISIGN_PASSWORD   (sign) the secret key file, whole, and its password (empty for no password)
#   MLDSA_SEED  (mldsa) the seed file sigtool keygen wrote, whole
#   PUSH_TOKEN  (publish) the token that pushes the tag; empty for a remote that needs none
set -euo pipefail

: "${EPOCH:?EPOCH is not set}" "${WORK:?WORK is not set}" "${REMOTE:?REMOTE is not set}"
PUB="${PUB:-keys/resolvers.pub}"
MLDSA_PUB="${MLDSA_PUB:-keys/resolvers.mldsa65.pub}"
ROOT="${ROOT:-.}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "release: $*" >&2; exit 1; }

# a canonical decimal, as docs/RELEASES.md §1 names tags
[[ "$EPOCH" =~ ^(0|[1-9][0-9]{0,15})$ ]] || die "EPOCH is not a canonical decimal"

# the state `build` leaves for the later steps
state() { cat "$WORK/$1"; }

release_commit_identity=(-c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com")

# the signature of manifest.json $1, in file $2, is the pinned key's, of the prehashed ED form, with the trusted
# comment of this release
verify_signature() {
  local manifest="$1" sig="$2" out
  [ "$(sed -n 2p "$sig" | base64 -d | head -c 2)" = "ED" ] || die "$sig is not a prehashed (ED) signature"
  out="$(minisign -Vm "$manifest" -x "$sig" -P "$(sed -n 2p "$PUB")")" || die "$sig does not verify against $PUB"
  printf '%s\n' "$out" | grep -Fqx "Trusted comment: niko-resolvers manifest r${EPOCH}.$(state version)" ||
    die "$sig: the trusted comment is not this release's"
}

# both signatures of manifest.json $1, the minisign one in file $2, the ML-DSA-65 one in file $3, by the pinned keys. A
# release without the second would be read on minisign alone, and nobody would hear of it: its absence is an error
verify_mldsa() {
  "${SIGTOOL:?SIGTOOL is not set}" verify -minisign-pub "$PUB" -pub "$MLDSA_PUB" -require -minisig "$2" -mldsa65 "$3" "$1"
}

# the ID of the key that made the ML-DSA-65 signature $1: its second line, which the signature covers
mldsa_id() {
  local id
  id="$(sed -n '2s/^key: //p' "$1")"
  [[ "$id" =~ ^[0-9a-f]{16}$ ]] || die "$1 names no key ID"
  printf '%s' "$id"
}

cmd_build() {
  [ "$(git rev-parse HEAD)" = "${GITHUB_SHA:-$(git rev-parse HEAD)}" ] || die "the checkout is not the commit of the run"
  rm -rf "$WORK"
  mkdir -p "$WORK"
  # the next version: one above the largest canonical tag of this epoch (no leading zeros); 1 if there is none
  local last version
  last="$(git ls-remote --tags "$REMOTE" "refs/tags/r${EPOCH}.*" |
    sed -n "s|^[0-9a-f]*\trefs/tags/r${EPOCH}\.\([1-9][0-9]*\)\$|\1|p" | sort -n | tail -n 1)"
  version=$((${last:-0} + 1))
  echo "last r${EPOCH}.${last:-none}, this one r${EPOCH}.${version}"

  go run ./cmd/nrcheck build -root "$ROOT" -o "$WORK/dist" -epoch "$EPOCH" -version "$version" \
    -built "$(git log -1 --format=%ct HEAD)"

  jq -e '(.resolvers | length) > 0' "$WORK/dist/resolvers.json" > /dev/null ||
    die "no resolver is in this release: an empty release changes nothing, so none is made"

  if [ -n "$last" ] && [ "${FORCE:-}" != true ]; then
    local tag="r${EPOCH}.${last}"
    git fetch -q --no-tags --depth 1 "$REMOTE" "refs/tags/${tag}:refs/tags/${tag}"
    git show "refs/tags/${tag}^{commit}:resolvers.json" > "$WORK/last-resolvers.json" ||
      die "cannot read resolvers.json of $tag"
    git tag -d "$tag" > /dev/null
    if cmp -s "$WORK/last-resolvers.json" "$WORK/dist/resolvers.json"; then
      die "resolvers.json is byte-identical to that of $tag: nothing new to release (run with force to release it anyway)"
    fi
  fi
  printf '%s' "$version" > "$WORK/version"
  git rev-parse HEAD > "$WORK/commit"
}

# what `build` left is this checkout's and whole: in release.yml it comes from another job, as an artifact
check_built() {
  local version dist
  version="$(state version)" dist="$WORK/dist"
  [[ "$version" =~ ^[1-9][0-9]{0,15}$ ]] || die "the version is not a canonical decimal"
  [ "$(git rev-parse HEAD)" = "$(state commit)" ] || die "the checkout moved since the build"
  [ "$(jq -r .epoch "$dist/manifest.json")" = "$EPOCH" ] || die "the manifest's epoch is not $EPOCH"
  [ "$(jq -r .version "$dist/manifest.json")" = "$version" ] || die "the manifest's version is not $version"
  [ "$(jq -r '.files[0].sha256' "$dist/manifest.json")" = "$(sha256sum "$dist/resolvers.json" | cut -d' ' -f1)" ] ||
    die "the manifest does not hash resolvers.json"
}

cmd_sign() {
  [ -n "${MINISIGN_KEY:-}" ] || die "RESOLVERS_MINISING_KEY is not set in the environment resolvers-release: nothing signed"
  check_built
  local version dist id pinned
  version="$(state version)"
  dist="$WORK/dist"
  umask 077
  # not local: the trap runs when the script exits, after this function has returned
  key="$WORK/secret.key" pw="$WORK/secret.pw"
  trap 'rm -f "$key" "$key.pub" "$pw"' EXIT
  # the key as a file: without CR or trailing blanks or empty lines; a key pasted as its one base64 line gets the
  # comment line minisign wants
  printf '%s\n' "$MINISIGN_KEY" | tr -d '\r' | sed -e 's/[[:space:]]*$//' -e '/^$/d' > "$key"
  if [ "$(wc -l < "$key")" -eq 1 ]; then
    sed -i '1i untrusted comment: minisign secret key' "$key"
  fi
  # the password goes in on stdin, from a file: minisign reads it from there when stdin is not a terminal, and a
  # file cannot break a pipe
  printf '%s\n' "${MINISIGN_PASSWORD:-}" > "$pw"
  pinned="$(sed -n 2p "$PUB")"
  minisign -R -s "$key" -p "$key.pub" < "$pw" > /dev/null
  if [ "$(sed -n 2p "$key.pub")" != "$pinned" ]; then
    die "RESOLVERS_MINISING_KEY is not the key of $PUB: nothing signed"
  fi
  # manifest.json.<key ID>.minisig is what readers read; manifest.json.minisig is a byte copy for a person with the
  # minisign CLI (docs/RELEASES.md §3.1)
  id="$("$here/minisign-keyid.sh" "$PUB")"
  minisign -S -s "$key" -m "$dist/manifest.json" -x "$dist/manifest.json.$id.minisig" \
    -t "niko-resolvers manifest r${EPOCH}.${version}" < "$pw"
  cp "$dist/manifest.json.$id.minisig" "$dist/manifest.json.minisig"
  echo "signed manifest.json as r${EPOCH}.${version} with key $id"
}

cmd_mldsa() {
  [ -n "${MLDSA_SEED:-}" ] || die "RESOLVERS_MLDSA_SEED is not set in the environment resolvers-release: nothing signed"
  [ -f "$MLDSA_PUB" ] || die "$MLDSA_PUB is not there: nothing says which ML-DSA-65 key Niko pins"
  local dist id
  dist="$WORK/dist"
  id="$("$here/minisign-keyid.sh" "$PUB")"
  umask 077
  # not local: the trap runs when the script exits
  seed="$WORK/secret.seed" made="$WORK/manifest.mldsa65"
  trap 'rm -f "$seed" "$made"' EXIT
  printf '%s\n' "$MLDSA_SEED" > "$seed"
  unset MLDSA_SEED
  "${SIGTOOL:?SIGTOOL is not set}" sign -seed "$seed" -minisig "$dist/manifest.json.$id.minisig" -o "$made" "$dist/manifest.json"
  # against the pinned key before it is one of the release's files
  verify_mldsa "$dist/manifest.json" "$dist/manifest.json.$id.minisig" "$made" ||
    die "RESOLVERS_MLDSA_SEED is not the seed of $MLDSA_PUB: nothing signed"
  id="$(mldsa_id "$made")"
  install -m 644 "$made" "$dist/manifest.json.$id.mldsa65"
  printf '%s' "$id" > "$WORK/mldsa-id"
  echo "signed manifest.json with ML-DSA-65 key $id"
}

cmd_publish() {
  local version dist id mldsa tag rel files f
  version="$(state version)" dist="$WORK/dist"
  # not local: the trap runs when the script exits
  commit="$(state commit)"
  tag="r${EPOCH}.${version}"
  id="$("$here/minisign-keyid.sh" "$PUB")"
  [ -s "$WORK/mldsa-id" ] || die "manifest.json has no ML-DSA-65 signature"
  mldsa="manifest.json.$(state mldsa-id).mldsa65"
  files=(resolvers.json manifest.json "manifest.json.$id.minisig" manifest.json.minisig "$mldsa")

  # the signature and the manifest, checked before anything is committed
  check_built
  [ -z "$(git status --porcelain)" ] || die "the checkout is not clean"
  verify_signature "$dist/manifest.json" "$dist/manifest.json.$id.minisig"
  cmp "$dist/manifest.json.minisig" "$dist/manifest.json.$id.minisig"
  verify_mldsa "$dist/manifest.json" "$dist/manifest.json.$id.minisig" "$dist/$mldsa"

  # the release is the built commit plus the files at its root; main never holds them. It is made on a detached
  # HEAD, never on a branch, and the checkout goes back to the built commit however this ends
  git checkout -q --detach
  trap 'git checkout -q -f --detach "$commit" 2> /dev/null || true' EXIT
  for f in "${files[@]}"; do
    [ -z "$(git ls-files -- "$f")" ] || die "$f is in the built commit: a release's files are not main's"
    cp "$dist/$f" "$f"
    git add -f -- "$f"
  done
  git "${release_commit_identity[@]}" commit -q -m "release ${tag}" -m "Built from ${commit}, run ${GITHUB_RUN_ID:-local}."
  rel="$(git rev-parse HEAD)"
  git "${release_commit_identity[@]}" tag -a "$tag" -m "niko-resolvers ${tag}" "$rel"
  # leave the checkout as it was: the release is reachable only from its tag
  git checkout -q --detach "$commit"

  # only the tag is pushed, never forced: an existing tag stays what it is
  local auth=()
  if [ -n "${PUSH_TOKEN:-}" ]; then
    local header
    header="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$PUSH_TOKEN" | base64 -w0)"
    [ "${GITHUB_ACTIONS:-}" != true ] || echo "::add-mask::${header#AUTHORIZATION: basic }"
    auth=(env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraheader "GIT_CONFIG_VALUE_0=$header")
  fi
  "${auth[@]}" git push -q "$REMOTE" "refs/tags/${tag}:refs/tags/${tag}"

  # read back what a reader finds: the tag is annotated and peels to the commit, no branch holds the commit, and
  # the tag's files carry a signature that verifies
  local ls tagobj peeled rb heads
  ls="$(git ls-remote "$REMOTE" "refs/tags/${tag}" "refs/tags/${tag}^{}")"
  tagobj="$(printf '%s\n' "$ls" | sed -n "s|^\([0-9a-f]*\)\trefs/tags/${tag}\$|\1|p")"
  peeled="$(printf '%s\n' "$ls" | sed -n "s|^\([0-9a-f]*\)\trefs/tags/${tag}^{}\$|\1|p")"
  [ -n "$tagobj" ] && [ "$tagobj" != "$rel" ] || die "the tag $tag is not on the remote as an annotated tag"
  [ "$peeled" = "$rel" ] || die "the tag $tag does not point at the release commit"
  heads="$(git ls-remote --heads "$REMOTE")"
  ! grep -q "^$rel" <<< "$heads" || die "a branch holds the release commit"
  rb="$WORK/readback"
  git init -q "$rb"
  git -C "$rb" fetch -q --no-tags --depth 1 "$REMOTE" "refs/tags/${tag}:refs/tags/${tag}"
  [ "$(git -C "$rb" rev-parse "refs/tags/${tag}^{commit}")" = "$rel" ] || die "the fetched tag is not the release commit"
  [ "$(git -C "$rb" cat-file -p "$rel" | sed -n 's/^parent //p')" = "$commit" ] || die "the release commit's parent is not the built commit"
  for f in manifest.json "manifest.json.$id.minisig" "$mldsa"; do
    git -C "$rb" show "${rel}:${f}" > "$WORK/rb-$f"
  done
  verify_signature "$WORK/rb-manifest.json" "$WORK/rb-manifest.json.$id.minisig"
  verify_mldsa "$WORK/rb-manifest.json" "$WORK/rb-manifest.json.$id.minisig" "$WORK/rb-$mldsa"
  git tag -d "$tag" > /dev/null
  echo "released ${tag}: ${rel}, built from ${commit}"
}

case "${1:-}" in
  build) cmd_build ;;
  sign) cmd_sign ;;
  mldsa) cmd_mldsa ;;
  publish) cmd_publish ;;
  *) die "usage: release.sh build|sign|mldsa|publish" ;;
esac
