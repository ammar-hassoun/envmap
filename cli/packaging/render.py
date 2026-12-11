#!/usr/bin/env python3
"""Write every package manager's description of one emsh release.

    python3 cli/packaging/render.py --version 0.7.90 --sums dist/SHA256SUMS \
        --url https://github.com/ammar-hassoun/envmap/releases/download/v0.7.90 \
        --out build/packaging

It reads the release's own SHA256SUMS (the one the portal image carries and
the release workflow attaches), so every manifest names exactly the bytes a
portal serves. It writes files and nothing else: publishing them is
scripts/publish-cli.sh, and only on the owner's yes.

    homebrew/Formula/envmap.rb      brew tap + brew trust ammar-hassoun/envmap, then
                                    brew install envmap
    homebrew/Aliases/emsh           ...or by the command's own name
    scoop/emsh.json                 scoop install emsh (from the bucket)
    chocolatey/emsh.nuspec, tools/  choco install emsh
    winget/manifests/...            winget install EnvMap.emsh

The .deb and .rpm packages, and the apt and dnf/yum repositories, are
cli/packaging/linuxpkg.py's.

Standard library only, so it runs anywhere Python 3 does.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

HOMEPAGE = "https://envmap.tech"
REPO = "https://github.com/ammar-hassoun/envmap"
LICENSE = "Apache-2.0"
SUMMARY = "EnvMap Privileged Access from the command line (emsh)"
DESCRIPTION = (
    "emsh signs in to an EnvMap portal (password and authenticator code, or "
    "single sign-on and passkeys in the browser), lists the targets you may "
    "reach, and opens recorded SSH sessions on them. The portal holds every "
    "credential, records every session and applies its rules; emsh holds "
    "none. Also: one-off commands, file copy inside a session, access "
    "requests and approvals, session replay and live watching.")

PLATFORMS = (("darwin", "amd64"), ("darwin", "arm64"), ("linux", "amd64"),
             ("linux", "arm64"), ("windows", "amd64"), ("windows", "arm64"))


def read_sums(path: str, version: str) -> dict:
    sums = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r"^([0-9a-f]{64})\s+\*?(\S+)$", line.strip())
            if m:
                sums[m.group(2)] = m.group(1)
    need = {archive(version, o, a) for o, a in PLATFORMS}
    missing = sorted(need - set(sums))
    if missing:
        sys.exit(f"render: SHA256SUMS does not list {', '.join(missing)}")
    return sums


def archive(version: str, os_: str, arch: str) -> str:
    return f"emsh_{version}_{os_}_{arch}." + ("zip" if os_ == "windows" else "tar.gz")


def write(out: str, rel: str, text: str) -> None:
    path = os.path.join(out, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("  " + rel)


def homebrew(v: str, url: str, s: dict) -> str:
    def block(os_: str, arch: str) -> str:
        name = archive(v, os_, arch)
        return f'      url "{url}/{name}"\n      sha256 "{s[name]}"\n'
    return f'''# Written by cli/packaging/render.py for emsh {v}. Do not edit by hand.
class Envmap < Formula
  desc "{SUMMARY}"
  homepage "{HOMEPAGE}"
  version "{v}"
  license "{LICENSE}"

  on_macos do
    on_arm do
{block("darwin", "arm64")}    end
    on_intel do
{block("darwin", "amd64")}    end
  end

  on_linux do
    on_arm do
{block("linux", "arm64")}    end
    on_intel do
{block("linux", "amd64")}    end
  end

  def install
    bin.install "emsh"
    generate_completions_from_executable(bin/"emsh", "completion")
  end

  def caveats
    <<~EOS
      Sign in to your portal with:
        emsh login <your portal's address>
    EOS
  end

  test do
    assert_match "emsh {v}", shell_output("#{{bin}}/emsh version")
  end
end
'''


def scoop(v: str, url: str, s: dict) -> str:
    def arch(a: str) -> dict:
        name = archive(v, "windows", a)
        return {"url": f"{url}/{name}", "hash": s[name]}
    base = url.rsplit("/", 1)[0]
    return json.dumps({
        "version": v,
        "description": SUMMARY,
        "homepage": HOMEPAGE,
        "license": LICENSE,
        "architecture": {"64bit": arch("amd64"), "arm64": arch("arm64")},
        "bin": "emsh.exe",
        "checkver": {"github": REPO},
        "autoupdate": {
            "architecture": {
                "64bit": {"url": f"{base}/v$version/emsh_$version_windows_amd64.zip"},
                "arm64": {"url": f"{base}/v$version/emsh_$version_windows_arm64.zip"},
            },
            "hash": {"url": "$baseurl/SHA256SUMS"},
        },
    }, indent=4) + "\n"


def nuspec(v: str) -> str:
    return f'''<?xml version="1.0" encoding="utf-8"?>
<!-- Written by cli/packaging/render.py for emsh {v}. -->
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>emsh</id>
    <version>{v}</version>
    <title>emsh (EnvMap command line)</title>
    <authors>DevOps EnvMap</authors>
    <projectUrl>{HOMEPAGE}</projectUrl>
    <licenseUrl>{REPO}/blob/main/LICENSE</licenseUrl>
    <projectSourceUrl>{REPO}</projectSourceUrl>
    <docsUrl>{HOMEPAGE}</docsUrl>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <tags>envmap pam ssh privileged-access devops cli</tags>
    <summary>{SUMMARY}</summary>
    <description>{DESCRIPTION}</description>
  </metadata>
  <files>
    <file src="tools\\**" target="tools" />
  </files>
</package>
'''


def choco_install(v: str, url: str, s: dict) -> str:
    name = archive(v, "windows", "amd64")
    return f'''# Written by cli/packaging/render.py for emsh {v}.
$ErrorActionPreference = 'Stop'
$toolsDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$packageArgs = @{{
  packageName    = 'emsh'
  unzipLocation  = $toolsDir
  url64bit       = '{url}/{name}'
  checksum64     = '{s[name]}'
  checksumType64 = 'sha256'
}}
Install-ChocolateyZipPackage @packageArgs
'''


def winget(v: str, url: str, s: dict) -> dict:
    ident = "EnvMap.emsh"
    head = f"# Written by cli/packaging/render.py for emsh {v}.\n"
    installers = ""
    for a, w in (("amd64", "x64"), ("arm64", "arm64")):
        name = archive(v, "windows", a)
        installers += f"""  - Architecture: {w}
    InstallerUrl: {url}/{name}
    InstallerSha256: {s[name].upper()}
"""
    return {
        f"{ident}.yaml": head + f"""PackageIdentifier: {ident}
PackageVersion: {v}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
""",
        f"{ident}.installer.yaml": head + f"""PackageIdentifier: {ident}
PackageVersion: {v}
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: emsh.exe
    PortableCommandAlias: emsh
Installers:
{installers}ManifestType: installer
ManifestVersion: 1.6.0
""",
        f"{ident}.locale.en-US.yaml": head + f"""PackageIdentifier: {ident}
PackageVersion: {v}
PackageLocale: en-US
Publisher: DevOps EnvMap
PublisherUrl: {HOMEPAGE}
PackageName: emsh
PackageUrl: {HOMEPAGE}
License: {LICENSE}
LicenseUrl: {REPO}/blob/main/LICENSE
ShortDescription: {SUMMARY}
Description: {DESCRIPTION}
Moniker: emsh
Tags:
  - envmap
  - pam
  - ssh
  - privileged-access
ManifestType: defaultLocale
ManifestVersion: 1.6.0
""",
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", required=True)
    ap.add_argument("--sums", required=True, help="the release's SHA256SUMS")
    ap.add_argument("--url", required=True,
                    help="where the archives are downloaded from (no trailing /)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if not re.fullmatch(r"[0-9A-Za-z.+-]{1,40}", a.version):
        sys.exit("render: --version is letters, digits, . + - only")
    if not a.url.startswith("https://"):
        sys.exit("render: --url must be https")
    url = a.url.rstrip("/")
    s = read_sums(a.sums, a.version)
    print(f"emsh {a.version} → {a.out}")
    write(a.out, "homebrew/Formula/envmap.rb", homebrew(a.version, url, s))
    write(a.out, "scoop/emsh.json", scoop(a.version, url, s))
    write(a.out, "chocolatey/emsh.nuspec", nuspec(a.version))
    write(a.out, "chocolatey/tools/chocolateyinstall.ps1",
          choco_install(a.version, url, s))
    for name, text in winget(a.version, url, s).items():
        write(a.out, f"winget/manifests/e/EnvMap/emsh/{a.version}/{name}", text)
    # Homebrew finds `emsh` too, through an alias beside the formula.
    alias = os.path.join(a.out, "homebrew", "Aliases", "emsh")
    os.makedirs(os.path.dirname(alias), exist_ok=True)
    if os.path.lexists(alias):
        os.remove(alias)
    os.symlink("../Formula/envmap.rb", alias)
    print("  homebrew/Aliases/emsh -> ../Formula/envmap.rb")


if __name__ == "__main__":
    main()
