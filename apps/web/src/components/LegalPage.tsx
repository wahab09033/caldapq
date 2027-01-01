import React from "react";
import { ArrowLeft, ShieldCheck } from "lucide-react";

interface LegalPageProps {
  kind: "privacy" | "terms";
  onNavigateHome: () => void;
  onNavigateApp: () => void;
  onSwitchKind: (kind: "privacy" | "terms") => void;
}

export const LegalPage: React.FC<LegalPageProps> = ({
  kind,
  onNavigateHome,
  onNavigateApp,
  onSwitchKind,
}) => {
  const isPrivacy = kind === "privacy";

  return (
    <div className="landing-root" style={{ padding: "36px 20px 64px" }}>
      <div style={{ maxWidth: 860, margin: "0 auto" }}>
        <div
          className="glass-pill"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "10px 16px",
            marginBottom: 24,
            flexWrap: "wrap",
            gap: 10,
          }}
        >
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onNavigateHome}
          >
            <ArrowLeft size={14} />
            Back to CaldaPQ
          </button>
          <div style={{ display: "flex", gap: 8 }}>
            <button
              type="button"
              className={`btn btn-sm ${isPrivacy ? "btn-primary" : "btn-outline"}`}
              onClick={() => onSwitchKind("privacy")}
            >
              Privacy Policy
            </button>
            <button
              type="button"
              className={`btn btn-sm ${!isPrivacy ? "btn-primary" : "btn-outline"}`}
              onClick={() => onSwitchKind("terms")}
            >
              Terms of Service
            </button>
            <button
              type="button"
              className="btn btn-copper btn-sm"
              onClick={onNavigateApp}
            >
              Launch App
            </button>
          </div>
        </div>

        <article className="glass-panel" style={{ padding: "32px 28px" }}>
          <span className="badge badge-teal" style={{ marginBottom: 12 }}>
            <ShieldCheck size={13} />
            CaldaPQ Non-Custodial Infrastructure · Effective 2027
          </span>

          {isPrivacy ? (
            <>
              <h1 className="serif" style={{ fontSize: 34, marginBottom: 12 }}>
                Privacy Policy
              </h1>
              <p style={{ color: "var(--ink-soft)", marginBottom: 20 }}>
                CaldaPQ is designed as non-custodial, zero-account post-quantum security
                infrastructure for X Layer (Chain ID 196 and Testnet 1952).
              </p>

              <div style={{ display: "flex", flexDirection: "column", gap: 18, fontSize: 14, lineHeight: 1.65 }}>
                <section>
                  <h2 style={{ fontSize: 17, marginBottom: 6 }}>1. Zero Secret Key Custody</h2>
                  <p style={{ color: "var(--ink-soft)" }}>
                    ML-DSA-65 (NIST FIPS 204) and SLH-DSA-SHA2-128s (NIST FIPS 205) private keys
                    are generated exclusively inside your browser using WebCrypto CSPRNG and held
                    in transient browser RAM only. CaldaPQ never writes secret keys to localStorage,
                    sessionStorage, cookies, IndexedDB, or any remote server.
                  </p>
                </section>

                <section>
                  <h2 style={{ fontSize: 17, marginBottom: 6 }}>2. Read-Only Public Blockchain Queries</h2>
                  <p style={{ color: "var(--ink-soft)" }}>
                    When you run a 4D Exposure Scan or verify an onchain attestation, CaldaPQ
                    queries public X Layer JSON-RPC nodes (<code className="mono">rpc.xlayer.tech</code>{" "}
                    and <code className="mono">testrpc.xlayer.tech</code>) for public bytecode,
                    balances, nonces, and contract state. Public EVM addresses submitted for
                    scanning may be cached briefly in memory by the scanner service for
                    block-aware deduplication and rate limiting.
                  </p>
                </section>

                <section>
                  <h2 style={{ fontSize: 17, marginBottom: 6 }}>3. No Tracking Cookies or User Accounts</h2>
                  <p style={{ color: "var(--ink-soft)" }}>
                    CaldaPQ does not require account registration, does not collect email addresses
                    or personal identity documents, and does not place third-party advertising
                    trackers or profiling cookies.
                  </p>
                </section>

                <section>
                  <h2 style={{ fontSize: 17, marginBottom: 6 }}>4. Client-Side Encrypted Backups &amp; Exports</h2>
                  <p style={{ color: "var(--ink-soft)" }}>
                    Encrypted key backups (PBKDF2-SHA256 310,000 rounds + AES-256-GCM) and
                    evidence exports (JSON / CSV) are generated locally inside your browser. You
                    remain solely responsible for storing your offline backup files and passphrases.
                  </p>
                </section>
              </div>
            </>
          ) : (
            <>
              <h1 className="serif" style={{ fontSize: 34, marginBottom: 12 }}>
                Terms of Service &amp; Unaudited Beta Disclosure
              </h1>
              <p style={{ color: "var(--ink-soft)", marginBottom: 20 }}>
                By accessing CaldaPQ or interacting with CaldaPQ smart contracts on X Layer, you
                acknowledge and accept the following terms.
              </p>

              <div style={{ display: "flex", flexDirection: "column", gap: 18, fontSize: 14, lineHeight: 1.65 }}>
                <section>
                  <h2 style={{ fontSize: 17, marginBottom: 6 }}>1. Unaudited Beta Software</h2>
                  <p style={{ color: "var(--ink-soft)" }}>
                    CaldaPQ smart contracts (<code className="mono">CaldaPQVault</code>,{" "}
                    <code className="mono">OwnableAuthorityAdapter</code>,{" "}
                    <code className="mono">CaldaPQFactory</code>,{" "}
                    <code className="mono">CaldaPQRegistry</code>,{" "}
                    <code className="mono">PQVerifierAdapter</code>) and client tooling are
                    provided as open-source, unaudited beta software. Do not deposit funds you
                    cannot afford to risk prior to independent third-party security audits.
                  </p>
                </section>

                <section>
                  <h2 style={{ fontSize: 17, marginBottom: 6 }}>2. Non-Upgradeable Contracts &amp; Self-Custody</h2>
                  <p style={{ color: "var(--ink-soft)" }}>
                    CaldaPQ vaults are strictly non-upgradeable with zero EOA admin override and
                    zero developer backdoor. If you lose both your ML-DSA-65 and SLH-DSA-128s
                    credentials without an encrypted offline backup or configured PQ Guardians,
                    no party including CaldaPQ can recover your funds.
                  </p>
                </section>

                <section>
                  <h2 style={{ fontSize: 17, marginBottom: 6 }}>3. Honest Scope of 4D Exposure Reports</h2>
                  <p style={{ color: "var(--ink-soft)" }}>
                    Exposure reports reflect observable onchain state at a specific block height on
                    X Layer. Unsupported contract patterns (such as EIP-1967 proxies, custom RBAC,
                    or non-standard governance) are marked <code className="mono">UNKNOWN</code>{" "}
                    and never constitute a guarantee of safety or legal compliance.
                  </p>
                </section>

                <section>
                  <h2 style={{ fontSize: 17, marginBottom: 6 }}>4. Protocol Authority Protection Scope</h2>
                  <p style={{ color: "var(--ink-soft)" }}>
                    <code className="mono">OwnableAuthorityAdapter</code> protects only the
                    explicitly allowlisted selectors on a verified{" "}
                    <code className="mono">Ownable</code> target contract. It does not claim to
                    govern unrelated roles, upgrade proxies, or offchain multisigs.
                  </p>
                </section>
              </div>
            </>
          )}
        </article>
      </div>
    </div>
  );
};
