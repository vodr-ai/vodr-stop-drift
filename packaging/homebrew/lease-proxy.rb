# Homebrew source-build formula for lease-proxy (Vodr Stop Drift) in `vodr-ai/homebrew-tap`.
# Builds natively from source via Cargo (no Apple Developer ID signing required).
# Before publishing to `vodr-ai/homebrew-tap`, populate `sha256` from the published source archive:
#   curl -fsSL https://github.com/vodr-ai/vodr-stop-drift/archive/refs/tags/v0.3.0.tar.gz | shasum -a 256
class LeaseProxy < Formula
  desc "Deterministic MCP capability attenuation proxy preventing authorization drift"
  homepage "https://github.com/vodr-ai/vodr-stop-drift"
  url "https://github.com/vodr-ai/vodr-stop-drift/archive/refs/tags/v0.3.0.tar.gz"
  # REPLACE_WITH_RELEASE_SHA256: populate from the published tag tarball before pushing to vodr-ai/homebrew-tap.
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

      Try the zero-placeholder 60-second local demo:
        lease-proxy keygen --out operator.key --pub-out operator.pub
        lease-proxy init-policy demo_policy.toml
        lease-proxy wrap --policy demo_policy.toml --signing-key operator.key --receipt demo_receipt.json -- lease-proxy mock-server

      For production servers, copy a pack from #{opt_pkgshare}/policies and
      replace any REPLACE_WITH_* placeholders before running `lease-proxy wrap` or `serve`.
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
