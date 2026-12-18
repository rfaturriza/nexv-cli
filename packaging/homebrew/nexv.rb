class Nexv < Formula
  desc "Single-binary zero-knowledge secret manager and AI-agent credential firewall"
  homepage "https://github.com/rfaturriza/nexv-cli"
  version "1.2.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-universal-apple-darwin.tar.gz"
    sha256 "58a4219601c59e6230b919c86d4b36c9989959a92212e8a2e60d49d8ec567ef3"
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "350e057299439ec7cecaf2094320e98749f6015148d993046ba3ca94d94d7fcb"
    else
      url "https://github.com/rfaturriza/nexv-cli/releases/download/v#{version}/nexv-v#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "258b9cb276b8e968aa2858efd337e1dc51bcfe6cecb8f7184f1fcf42df5e18f8"
    end
  end

  def install
    bin.install "nexv"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/nexv --version")
  end
end
