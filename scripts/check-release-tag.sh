#!/usr/bin/env bash
# Is this tag a release of ours? Run with the code of main (release-sign.yml), never with the code of the tag: whoever makes a tag
# decides what its files say.
#   scripts/check-release-tag.sh v1.2.3 [allowed signers]      prints the commit
# It must be signed by one of .github/release-signers, made for this very name, and point to a commit that is on main.
set -euo pipefail
tag="${1:-}"; signers="${2:-$(cd "$(dirname "$0")/.." && pwd)/.github/release-signers}"
die() { echo "Not a release: $*" >&2; exit 1; }
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "the tag must look like v1.2.3"
grep -qE '^[^#[:space:]]' "$signers" 2>/dev/null || die "nobody may sign releases yet. Put the public key of whoever does into .github/release-signers (the file says how)"
ref="refs/tags/$tag"
git rev-parse -q --verify "$ref" >/dev/null || die "there is no tag $tag here"
[[ "$(git cat-file -t "$ref")" == tag ]] || die "$tag is not signed (a plain pointer to a commit). Make it with: git tag -s $tag"
# An older, really signed tag could be put under a new name.
[[ "$(git cat-file tag "$ref" | sed -n '/^$/q; s/^tag //p')" == "$tag" ]] || die "the signed name is not $tag"
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$signers" -c gpg.ssh.revocationFile= -c gpg.minTrustLevel=fully verify-tag "$ref" >&2 || die "the signature of $tag is missing, or not of somebody in $signers"
commit=$(git rev-parse "$ref^{commit}")
main=$(git rev-parse -q --verify refs/remotes/origin/main || git rev-parse --verify refs/heads/main)
git merge-base --is-ancestor "$commit" "$main" || die "the commit of $tag ($commit) is not on main"
echo "$commit"
