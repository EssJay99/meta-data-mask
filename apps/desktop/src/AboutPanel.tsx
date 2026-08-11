export function AboutPanel() {
  return (
    <section className="tool-panel" aria-labelledby="about-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">MIT · free for everyone</p>
          <h2 id="about-heading">Open source, no accounts</h2>
        </div>
        <span className="local-only">Local-first · No signup</span>
      </div>

      <div className="status-chips" aria-label="Product principles">
        <div className="status-chip status-chip--ok">
          <span>Core shields</span>
          <strong>always available</strong>
        </div>
        <div className="status-chip status-chip--ok">
          <span>Accounts</span>
          <strong>none</strong>
        </div>
        <div className="status-chip status-chip--ok">
          <span>License key</span>
          <strong>not required</strong>
        </div>
        <div className="status-chip status-chip--unknown">
          <span>VPN</span>
          <strong>BYO / optional</strong>
        </div>
      </div>

      <p className="panel-empty">
        Meta Data Mask is MIT-licensed software you run on your own machine to
        harden privacy and reduce network data harvesting. There is no signup,
        anonymous account number, subscription lock-in for local protection, or
        phone-home for entitlements.
      </p>
      <p className="panel-empty">
        Scrub, Leak Guard, Tracker DNS, sensors, clipboard hygiene, LAN Quiet,
        Share Check, Identity Coach, and the browser companion work without an
        account or activation key. An optional VPN path supports bring-your-own
        or self-hosted WireGuard; any future operated network stays optional and
        never gates core shields.
      </p>
    </section>
  );
}
