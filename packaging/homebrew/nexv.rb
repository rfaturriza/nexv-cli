class Nexv < Formula
  desc "Single-binary zero-knowledge secret manager and AI-agent credential firewall"
  homepage "https://github.com/rfaturriza/nexv-cli"
  version "1.1.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-universal-apple-darwin.tar.gz"
    sha256 "b3c427a45dfeba6d34f8f42d3145431d5e7c51a44c2c499db3aff6cab12f8691"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "e93cfcae7f3caa6688e36993f87590deea3f3b7e9c7406e06339c9d00b12fa0b"
    else
      url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "21d26caad3ed09ecd25ab4a67e28f2a16dcfe2ec44835ed67bb27cc934b0cbaa"
    end
  end

  def install
    bin.install "nexv"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/nexv --version")
  end
end
