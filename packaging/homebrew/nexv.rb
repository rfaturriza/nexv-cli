class Nexv < Formula
  desc "Single-binary zero-knowledge secret manager and AI-agent credential firewall"
  homepage "https://github.com/rfaturriza/nexv-cli"
  version "1.0.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-universal-apple-darwin.tar.gz"
    sha256 "57cb77471771e122b9829be755f7ea5ec8b86daef58fb9aa1e13402bf39a32c0"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "8190bdf9ece407427dbd436756389a4b8ccab2d1e22e14897bd4f8eeda4e01ec"
    else
      url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "3c8587161bfb82693554c0e7fe47077442defd555471a1ff8431c15078fa4115"
    end
  end

  def install
    bin.install "nexv"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/nexv --version")
  end
end
