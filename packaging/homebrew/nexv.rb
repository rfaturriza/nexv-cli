class Nexv < Formula
  desc "Single-binary zero-knowledge secret manager and AI-agent credential firewall"
  homepage "https://github.com/rfaturriza/nexv-cli"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-universal-apple-darwin.tar.gz"
    sha256 "REPLACE_WITH_MACOS_UNIVERSAL_SHA256"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    else
      url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256"
    end
  end

  def install
    bin.install "nexv"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/nexv --version")
  end
end
