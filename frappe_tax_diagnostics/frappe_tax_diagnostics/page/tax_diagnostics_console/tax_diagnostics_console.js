frappe.pages["tax-diagnostics-console"].on_page_load = function (wrapper) {
  const page = frappe.ui.make_app_page({
    parent: wrapper,
    title: __("Tax Diagnostics Console"),
    single_column: true,
  });

  const $body = $('<div class="mf-tax-wrap"></div>').appendTo(page.body);
  const esc = (v) => frappe.utils.escape_html(String(v == null ? "" : v));
  let regime = "zatca";

  const REGIMES = [
    ["zatca", "ZATCA (KSA)"],
    ["fbr", "FBR (Pakistan)"],
    ["ru", "Russia (54-FZ / INN)"],
    ["by", "Belarus (SKNO / UNP)"],
    ["kz", "Kazakhstan (OFD / BIN)"],
    ["uz", "Uzbekistan (Soliq / IKPU)"],
  ];

  function renderShell() {
    $body.html(`
      <div class="mf-tax-card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
        <div>
          <h2 style="margin:0 0 4px;font-size:20px;font-weight:800;">6-Region E-Invoicing &amp; Fiscal QR Diagnostics</h2>
          <div class="mf-tax-mono" style="font-size:12px;color:#475569;">Read-only Sales Invoice readiness &amp; Fiscal QR / GS1 DataMatrix Inspector (ZATCA · FBR · RU · BY · KZ · UZ)</div>
        </div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          ${REGIMES.map(([k, lbl]) => `<button type="button" class="btn btn-sm ${regime === k ? "btn-primary" : "btn-default"}" data-reg="${k}">${lbl}</button>`).join("")}
          <button type="button" class="btn btn-default btn-sm" data-act="print">Export PDF</button>
        </div>
      </div>

      <div class="mf-tax-card">
        <div style="font-size:12px;font-weight:700;text-transform:uppercase;color:#475569;margin-bottom:8px;">Universal Fiscal QR &amp; GS1 DataMatrix Inspector (Auto-Detect)</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <input type="text" id="mf-qr-input" class="form-control mf-tax-mono" style="flex:1;min-width:260px;" placeholder="Paste ZATCA Base64 TLV, RU 54-FZ QR, GS1 DataMatrix, BY SKNO, KZ OFD, or UZ Soliq URL..." />
          <button type="button" class="btn btn-primary btn-sm" id="mf-qr-btn">Decode &amp; Validate</button>
        </div>
        <div id="mf-qr-out" style="margin-top:12px;"></div>
      </div>

      <div class="mf-tax-card" id="mf-inv-panel">Scanning recent submitted Sales Invoices...</div>

      <div class="mf-tax-card" style="background:#f7fafd;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;font-size:13px;color:#475569;">
        <div><strong>frappe-tax-diagnostics v1.1.0</strong> (MIT) by <strong>MaxFuzion Custom Solutions</strong> · Read-only validator.</div>
        <a href="https://maxfuzion.com/#contact" target="_blank" rel="noopener noreferrer" style="color:#005f9e;font-weight:700;text-decoration:none;">Need turnkey GCC, Pakistan, or CIS ERPNext fiscalization? Talk to MaxFuzion →</a>
      </div>
    `);

    $body.find("[data-reg]").on("click", function () {
      regime = $(this).data("reg");
      renderShell();
      loadInvoices();
    });

    $body.find('[data-act="print"]').on("click", () => window.print());

    $body.find("#mf-qr-btn").on("click", function () {
      const val = $body.find("#mf-qr-input").val();
      frappe.call({
        method: "frappe_tax_diagnostics.api.inspect_fiscal_qr",
        args: { payload: val, fmt: "auto" },
        callback: (r) => {
          const d = r.message || {};
          const rows = Object.entries(d.tags || {})
            .map(([k, v]) => `<tr><td style="font-weight:700;">${esc(k)}</td><td class="mf-tax-mono">${esc(v)}</td></tr>`)
            .join("");
          $body.find("#mf-qr-out").html(`
            <div style="font-weight:700;margin-bottom:6px;color:${d.valid ? "#16a34a" : "#dc2626"};">
              ${d.valid ? "✓ Valid Fiscal Payload" : "✕ Validation Errors Detected"} · ${esc(d.phase || "")}
            </div>
            ${(d.issues || []).length ? `<ul style="color:#dc2626;font-size:12.5px;">${d.issues.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
            ${rows ? `<table class="mf-tax-table"><tbody>${rows}</tbody></table>` : ""}
          `);
        },
      });
    });
  }

  function loadInvoices() {
    frappe.call({
      method: "frappe_tax_diagnostics.api.audit_recent_invoices",
      args: { regime: regime, limit: 25 },
      callback: (r) => {
        const d = r.message || {};
        if (!d.erpnext_installed) {
          $body.find("#mf-inv-panel").html("ERPNext Sales Invoice DocType not detected on this bench. Use the Universal Fiscal QR & DataMatrix Inspector above.");
          return;
        }
        const s = d.summary || {};
        $body.find("#mf-inv-panel").html(`
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
            <strong>Recent Submitted Sales Invoices (${esc(regime.toUpperCase())})</strong>
            <span class="mf-tax-mono" style="font-size:12px;">Pass: ${esc(s.PASS)} · Warn: ${esc(s.WARNING)} · Fail: ${esc(s.FAIL)}</span>
          </div>
          <table class="mf-tax-table">
            <thead><tr><th>Invoice</th><th>Status</th><th>Findings</th></tr></thead>
            <tbody>
              ${(d.results || []).map((row) => `
                <tr>
                  <td class="mf-tax-mono" style="font-weight:700;">${esc(row.invoice)}</td>
                  <td class="mf-tax-${esc(row.status)}">${esc(row.status)}</td>
                  <td style="font-size:12.5px;">${[...(row.errors || []), ...(row.warnings || [])].map(esc).join(" · ") || "All audited fields compliant"}</td>
                </tr>
              `).join("") || '<tr><td colspan="3" style="color:#64748b;">No submitted Sales Invoices found.</td></tr>'}
            </tbody>
          </table>
        `);
      },
    });
  }

  renderShell();
  loadInvoices();
};
