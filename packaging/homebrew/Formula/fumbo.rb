class Fumbo < Formula
  desc "Free, agent-native intercepting proxy and web security testing toolkit"
  homepage "https://algorethmpwd.github.io/fumbo/"
  version "0.8.5"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/algorethmpwd/fumbo/releases/download/v#{version}/fumbo-#{version}-macos.zip"
      # Filled by scripts/update-homebrew-formula.py from the GitHub release
      # asset digest once the macOS zip is attached to the release.
      sha256 "4dea135e465dd56e34a460c50cc7a92b88156e3487adde7b9636235429f80894"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/algorethmpwd/fumbo/releases/download/v#{version}/fumbo-#{version}-linux-x86_64.tar.gz"
      sha256 "fd3911e79378144d0d463ec81fb151308f41b13b4416e12cb30d2669f8af0c6a"
    end
  end

  def install
    bin.install "fumbo"
    bin.install "fumbo-desktop"
  end

  def caveats
    <<~EOS
      Run Fumbo with:
        fumbo serve --scope example.com --scope "*.example.com"
      UI: http://127.0.0.1:8090 - browser proxy: 127.0.0.1 port 8080.
      Install the Fumbo CA from http://fumbo.local/ in your browser.
      Only test systems you own or have written permission to test.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/fumbo --version")
  end
end
