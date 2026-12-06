# Homebrew source-build formula template for lease-proxy (Vodr Stop Drift).
# Release automation packages this file as `packaging/homebrew/lease-proxy.rb.template`
# with the release tag substituted into `url`. Before publishing to a Homebrew tap,
# populate `sha256` post-tag from the published GitHub source tag tarball:
#   curl -fsSL https://github.com/vodr-ai/vodr-stop-drift/archive/refs/tags/v0.3.0.tar.gz | shasum -a 256
class LeaseProxy < Formula
  desc "Deterministic MCP capability attenuation proxy preventing authorization drift"
  homepage "https://github.com/vodr-ai/vodr-stop-drift"
  url "https://github.com/vodr-ai/vodr-stop-drift/archive/refs/tags/v0.3.0.tar.gz"
  # REPLACE_WITH_RELEASE_SHA256: must be populated post-tag via `shasum -a 256 v0.3.0.tar.gz`.
  sha256 "REPLACE_WITH_RELEASE_SHA256"
  license "Apache-2.0"
  head "https://github.com/vodr-ai/vodr-stop-drift.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args
    (pkgshare/"policies").install Dir["policies/*.toml"]
  end

  def caveats
    <<~EOS
      Starter and production policy packs have been installed to:
        #{opt_pkgshare}/policies

      Review and replace any REPLACE_WITH_* placeholders in a copied policy
      before running `lease-proxy wrap --policy <path> -- <mcp-server-cmd>`.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/lease-proxy --version")

    policy_file = testpath/"starter.toml"
    system bin/"lease-proxy", "init-policy", policy_file
    assert_predicate policy_file, :exist?
    assert_match "policy_id", policy_file.read
  end
end
