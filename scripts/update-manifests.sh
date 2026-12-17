#!/usr/bin/env sh
set -eu

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <version-tag> <path-to-SHA256SUMS.txt>" >&2
  exit 2
fi

TAG="$1"
VERSION="${TAG#v}"
SUMS="$2"

lookup_sha() {
  artifact="$1"
  hash=$(awk -v file="$artifact" '$2 == file || $2 == ("*" file) { print $1; exit }' "$SUMS")
  if [ -z "$hash" ]; then
    echo "missing checksum for $artifact in $SUMS" >&2
    exit 1
  fi
  printf '%s' "$hash"
}

MACOS_SHA=$(lookup_sha "nexv-${TAG}-universal-apple-darwin.tar.gz")
LINUX_X64_SHA=$(lookup_sha "nexv-${TAG}-x86_64-unknown-linux-musl.tar.gz")
LINUX_ARM64_SHA=$(lookup_sha "nexv-${TAG}-aarch64-unknown-linux-musl.tar.gz")
WIN_X64_SHA=$(lookup_sha "nexv-${TAG}-x86_64-pc-windows-msvc.zip")
WIN_ARM64_SHA=$(lookup_sha "nexv-${TAG}-aarch64-pc-windows-msvc.zip")
WIN_X64_UPPER=$(printf '%s' "$WIN_X64_SHA" | tr '[:lower:]' '[:upper:]')
WIN_ARM64_UPPER=$(printf '%s' "$WIN_ARM64_SHA" | tr '[:lower:]' '[:upper:]')

cat > packaging/homebrew/nexv.rb <<EOF
class Nexv < Formula
  desc "Single-binary zero-knowledge secret manager and AI-agent credential firewall"
  homepage "https://github.com/rfaturriza/nexv-cli"
  version "${VERSION}"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-universal-apple-darwin.tar.gz"
    sha256 "${MACOS_SHA}"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "${LINUX_ARM64_SHA}"
    else
      url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "${LINUX_X64_SHA}"
    end
  end

  def install
    bin.install "nexv"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/nexv --version")
  end
end
EOF

cat > packaging/scoop/nexv.json <<EOF
{
  "version": "${VERSION}",
  "description": "Single-binary zero-knowledge secret manager and AI-agent credential firewall",
  "homepage": "https://github.com/rfaturriza/nexv-cli",
  "license": "MIT|Apache-2.0",
  "architecture": {
    "64bit": {
      "url": "https://github.com/rfaturriza/nexv-cli/releases/download/${TAG}/nexv-${TAG}-x86_64-pc-windows-msvc.zip",
      "hash": "${WIN_X64_SHA}"
    },
    "arm64": {
      "url": "https://github.com/rfaturriza/nexv-cli/releases/download/${TAG}/nexv-${TAG}-aarch64-pc-windows-msvc.zip",
      "hash": "${WIN_ARM64_SHA}"
    }
  },
  "bin": "nexv.exe",
  "checkver": {
    "github": "https://github.com/rfaturriza/nexv-cli"
  },
  "autoupdate": {
    "architecture": {
      "64bit": {
        "url": "https://github.com/rfaturriza/nexv-cli/releases/download/v\$version/nexv-v\$version-x86_64-pc-windows-msvc.zip"
      },
      "arm64": {
        "url": "https://github.com/rfaturriza/nexv-cli/releases/download/v\$version/nexv-v\$version-aarch64-pc-windows-msvc.zip"
      }
    },
    "hash": {
      "url": "\$baseurl/SHA256SUMS.txt"
    }
  }
}
EOF

cat > packaging/winget/rfaturriza.nexv.yaml <<EOF
PackageIdentifier: rfaturriza.nexv
PackageVersion: ${VERSION}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
EOF

cat > packaging/winget/rfaturriza.nexv.installer.yaml <<EOF
PackageIdentifier: rfaturriza.nexv
PackageVersion: ${VERSION}
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: nexv.exe
    PortableCommandAlias: nexv
Installers:
  - Architecture: x64
    InstallerUrl: https://github.com/rfaturriza/nexv-cli/releases/download/${TAG}/nexv-${TAG}-x86_64-pc-windows-msvc.zip
    InstallerSha256: ${WIN_X64_UPPER}
  - Architecture: arm64
    InstallerUrl: https://github.com/rfaturriza/nexv-cli/releases/download/${TAG}/nexv-${TAG}-aarch64-pc-windows-msvc.zip
    InstallerSha256: ${WIN_ARM64_UPPER}
ManifestType: installer
ManifestVersion: 1.6.0
EOF

cat > packaging/winget/rfaturriza.nexv.locale.en-US.yaml <<EOF
PackageIdentifier: rfaturriza.nexv
PackageVersion: ${VERSION}
PackageLocale: en-US
Publisher: Rizky Faturriza
PublisherUrl: https://github.com/rfaturriza
PublisherSupportUrl: https://github.com/rfaturriza/nexv-cli/issues
PackageName: nexv
PackageUrl: https://github.com/rfaturriza/nexv-cli
License: MIT OR Apache-2.0
LicenseUrl: https://github.com/rfaturriza/nexv-cli/blob/main/LICENSE-MIT
ShortDescription: Single-binary zero-knowledge secret manager and AI-agent credential firewall
Tags:
  - secrets
  - cli
  - security
  - encryption
  - ai-agent
ManifestType: defaultLocale
ManifestVersion: 1.6.0
EOF
