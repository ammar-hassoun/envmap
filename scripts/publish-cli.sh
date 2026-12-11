#!/usr/bin/env bash
# Publish one release's emsh to the places people install command lines from:
# the public mirror's GitHub release (the files every channel downloads), the
# Homebrew tap, the Scoop bucket, and the signed apt and dnf/yum repositories
# that envmap.tech serves under /packages. Chocolatey and winget are printed
# as the commands to run, because both go out under the publisher's own
# account (an API key, a pull request).
#
#   scripts/publish-cli.sh 0.7.90                 # a dry run: fetch, check, render, show
#   scripts/publish-cli.sh 0.7.90 --yes           # publish
#   scripts/publish-cli.sh 0.7.90 --yes --create  # ...creating the tap and bucket repos,
#                                                 # and the packages' signing key
#
# NOTHING IS PUBLISHED WITHOUT --yes. Everything here is public the moment it
# is pushed, so the default is to do every step that can be undone by
# deleting a folder, and to print the rest.
#
# The files come from the PRIVATE release the release workflow made, which
# copied them out of the signed image: so the archive a brew user installs is
# byte for byte the one every portal of that version serves at /cli/download.
# They are checked against that release's SHA256SUMS before anything else.
#
# The Linux repositories are written into the docs site's packages/ folder
# ($EMSH_DOCS_DIR, default ../envmap-docs beside this checkout) and go live
# with the site's next deploy, which is the release's. They are signed with
# the key in $EMSH_SIGNING_HOME (default ~/.envmap-packages): back that folder
# up. Every machine that added the repository trusts that key and no other,
# and a lost key means everyone adds the repository again.
#
# Needs: gh (signed in as the publishing account), git, python3, gpg, shasum or
# sha256sum.
set -euo pipefail

PRIVATE_REPO="ammar-hassoun/devops-envmap"
PUBLIC_REPO="ammar-hassoun/envmap"
TAP_REPO="ammar-hassoun/homebrew-envmap"
BUCKET_REPO="ammar-hassoun/scoop-envmap"
GH_USER="${EMSH_GH_USER:-ammar-hassoun}"
PACKAGES_URL="https://envmap.tech/packages"

V="${1:-}"; shift || true
YES=0; CREATE=0
for arg in "$@"; do
  case "$arg" in
    --yes) YES=1 ;;
    --create) CREATE=1 ;;
    *) echo "unknown option $arg" >&2; exit 2 ;;
  esac
done
[[ "$V" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: $0 X.Y.Z [--yes] [--create]" >&2; exit 2; }

here="$(cd "$(dirname "$0")/.." && pwd)"
DOCS="${EMSH_DOCS_DIR:-$here/../envmap-docs}"
SIGNING="${EMSH_SIGNING_HOME:-$HOME/.envmap-packages}"
WORK="${TMPDIR:-/tmp}/emsh-publish-$V"
rm -rf "$WORK"; mkdir -p "$WORK/dist"
# One token per command, never `gh auth switch`: another account may be the
# active one in this shell, and switching it would change it for everything.
TOKEN="$(gh auth token --user "$GH_USER")"
gh_() { GH_TOKEN="$TOKEN" gh "$@"; }
git_() { GH_TOKEN="$TOKEN" git -c credential.helper= -c credential.helper='!gh auth git-credential' "$@"; }

echo "── 1. the release's own files ($PRIVATE_REPO v$V)"
gh_ release download "v$V" --repo "$PRIVATE_REPO" --dir "$WORK/dist" \
  --pattern "emsh_${V}_*" --pattern SHA256SUMS
( cd "$WORK/dist"
  if command -v sha256sum >/dev/null; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi )
n=$(grep -c "emsh_${V}_" "$WORK/dist/SHA256SUMS")
[ "$n" -eq 6 ] || { echo "SHA256SUMS lists $n archives of $V, not 6" >&2; exit 1; }

URL="https://github.com/$PUBLIC_REPO/releases/download/v$V"
echo "── 2. the package descriptions"
python3 "$here/cli/packaging/render.py" --version "$V" --sums "$WORK/dist/SHA256SUMS" \
  --url "$URL" --out "$WORK/pkg"

echo "── 3. .deb and .rpm, and the apt and dnf/yum repositories"
# The shell completions come from an emsh of this release that runs here.
case "$(uname -s)/$(uname -m)" in
  Darwin/arm64) host=darwin_arm64 ;; Darwin/x86_64) host=darwin_amd64 ;;
  Linux/x86_64) host=linux_amd64 ;; Linux/aarch64|Linux/arm64) host=linux_arm64 ;; *) host="" ;;
esac
comp=()
if [ -n "$host" ]; then
  mkdir -p "$WORK/host" && tar -xzf "$WORK/dist/emsh_${V}_${host}.tar.gz" -C "$WORK/host" emsh
  comp=(--completions-from "$WORK/host/emsh")
fi
if [ ! -d "$SIGNING" ]; then
  if [ "$YES" -eq 1 ] && [ "$CREATE" -eq 1 ]; then
    python3 "$here/cli/packaging/linuxpkg.py" key --gnupghome "$SIGNING"
    echo "   created the signing key in $SIGNING — back this folder up"
  elif [ "$YES" -eq 1 ]; then
    echo "no signing key in $SIGNING — add --create to make it (once)" >&2; exit 1
  fi
fi
if [ "$YES" -eq 1 ]; then
  [ -d "$DOCS/content" ] || { echo "no docs site at $DOCS (set EMSH_DOCS_DIR)" >&2; exit 1; }
  REPO="$DOCS/packages"; KEY="$SIGNING"
else
  # A dry run writes a copy, signed with the real key when there is one and
  # with a throwaway one otherwise, and leaves the site's folder alone.
  REPO="$WORK/packages"; KEY="$SIGNING"
  if [ -d "$SIGNING" ]; then
    [ -d "$DOCS/packages" ] && cp -R "$DOCS/packages" "$REPO"
  else
    KEY="$WORK/gnupg-preview"
    python3 "$here/cli/packaging/linuxpkg.py" key --gnupghome "$KEY" --uid "EnvMap packages (preview)" >/dev/null
  fi
fi
python3 "$here/cli/packaging/linuxpkg.py" add --gnupghome "$KEY" --dist "$WORK/dist" \
  --version "$V" --repo "$REPO" --url "$PACKAGES_URL" "${comp[@]}"
for arch in amd64 arm64; do
  cp "$REPO/apt/pool/main/e/envmap/envmap_${V}_${arch}.deb" "$WORK/dist/"
done
cp "$REPO"/rpm/packages/envmap-"$V"-1.*.rpm "$WORK/dist/"
[ "$KEY" = "$SIGNING" ] || gpgconf --homedir "$KEY" --kill gpg-agent 2>/dev/null || true
( cd "$WORK/dist" && for f in *.deb *.rpm; do
    if command -v sha256sum >/dev/null; then sha256sum "$f"; else shasum -a 256 "$f"; fi
  done > SHA256SUMS.packages )
ls -l "$WORK/dist"

if [ "$YES" -ne 1 ]; then
  cat <<EOF

DRY RUN. Nothing was published. What --yes would do:
  • upload $(ls "$WORK/dist" | wc -l | tr -d ' ') files to https://github.com/$PUBLIC_REPO/releases/tag/v$V
  • push Formula/envmap.rb (+ Aliases/emsh) to https://github.com/$TAP_REPO
  • push bucket/emsh.json to https://github.com/$BUCKET_REPO
  • write the apt and dnf/yum repositories into $DOCS/packages
    (live at $PACKAGES_URL with the next site deploy)
Look at what would go out:  $WORK
EOF
  exit 0
fi

echo "── 4. the public release's files"
gh_ release view "v$V" --repo "$PUBLIC_REPO" >/dev/null 2>&1 || {
  echo "the public mirror has no release v$V yet — run scripts/sync-public.sh first" >&2; exit 1; }
gh_ release upload "v$V" --repo "$PUBLIC_REPO" --clobber "$WORK"/dist/*

push_repo() { # repo, message, then pairs of (source, destination in repo)
  local repo="$1" msg="$2"; shift 2
  local dir="$WORK/repo-${repo##*/}"
  if ! gh_ repo view "$repo" >/dev/null 2>&1; then
    [ "$CREATE" -eq 1 ] || { echo "$repo does not exist — add --create to make it (public)" >&2; return 1; }
    gh_ repo create "$repo" --public --description "$msg"
  fi
  git_ clone -q "https://github.com/$repo.git" "$dir" 2>/dev/null || { mkdir -p "$dir"; git -C "$dir" init -q -b main; git -C "$dir" remote add origin "https://github.com/$repo.git"; }
  while [ "$#" -gt 0 ]; do
    mkdir -p "$dir/$(dirname "$2")"; cp -P "$1" "$dir/$2"; shift 2
  done
  git -C "$dir" add -A
  if git -C "$dir" diff --cached --quiet; then echo "   $repo already has v$V"; return 0; fi
  git -C "$dir" -c user.name="$GH_USER" -c user.email="$GH_USER@users.noreply.github.com" commit -qm "emsh $V"
  git_ -C "$dir" push -q origin HEAD:main
  echo "   pushed $repo"
}

echo "── 5. Homebrew tap"
cat > "$WORK/tap-README.md" <<EOF
# EnvMap for Homebrew

    brew tap ammar-hassoun/envmap
    brew trust ammar-hassoun/envmap
    brew install envmap

installs \`emsh\`, the command line for EnvMap's Privileged Access. The first
two lines are once per Mac: Homebrew loads formulae from a tap only once you
trust it. Then \`brew upgrade envmap\` brings each new release. Next:

    emsh login <your portal's address>

See $URL/../tag/v$V and https://envmap.tech.
EOF
push_repo "$TAP_REPO" "Homebrew tap for emsh, the EnvMap command line" \
  "$WORK/pkg/homebrew/Formula/envmap.rb" "Formula/envmap.rb" \
  "$WORK/pkg/homebrew/Aliases/emsh" "Aliases/emsh" \
  "$WORK/tap-README.md" "README.md"

echo "── 6. Scoop bucket"
cat > "$WORK/bucket-README.md" <<EOF
# EnvMap for Scoop

    scoop bucket add envmap https://github.com/$BUCKET_REPO
    scoop install emsh
EOF
push_repo "$BUCKET_REPO" "Scoop bucket for emsh, the EnvMap command line" \
  "$WORK/pkg/scoop/emsh.json" "bucket/emsh.json" \
  "$WORK/bucket-README.md" "README.md"

cat <<EOF

── 7. by hand, under the publisher's own accounts
Chocolatey (needs choco and your API key):
  cd "$WORK/pkg/chocolatey" && choco pack && choco push emsh.$V.nupkg --source https://push.chocolatey.org/
winget (a pull request to microsoft/winget-pkgs):
  wingetcreate submit "$WORK/pkg/winget/manifests/e/EnvMap/emsh/$V"

The Linux repositories are in $DOCS/packages and go live with the site:
  cd "$DOCS" && python3.14 tools/build.py && python3.14 tools/check_site.py
  then deploy the site with this release, as every release does.
EOF
