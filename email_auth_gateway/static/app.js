let samplesCache = [];

function badgeClass(status) {
  const s = (status || "").toLowerCase();
  if (s === "pass") return "pass";
  if (["fail", "reject", "permerror", "critical", "high"].includes(s)) return "fail";
  if (["softfail", "quarantine", "none", "neutral", "monitoring fail (p=none)", "medium"].includes(s)) return "warn";
  return "neutral";
}

function setBadge(el, text, cls) {
  el.textContent = text;
  el.className = `badge ${cls}`;
}

async function apiJson(url, method = "GET", body = null) {
  const opts = { method, headers: { "Content-Type": "application/json" } };
  if (body !== null) opts.body = JSON.stringify(body);
  const res = await fetch(url, opts);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// Tab switching
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    if (btn.dataset.tab === "dns") refreshDnsState();
  });
});

async function loadSamples() {
  const data = await apiJson("/api/samples");
  samplesCache = data.samples || [];
  const sel = document.getElementById("sampleSelect");
  sel.innerHTML = '<option value="">Load sample preset...</option>';
  samplesCache.forEach((s) => {
    const opt = document.createElement("option");
    opt.value = s.id;
    opt.textContent = s.name;
    sel.appendChild(opt);
  });
}

document.getElementById("loadSampleBtn").addEventListener("click", () => {
  const id = document.getElementById("sampleSelect").value;
  const sample = samplesCache.find((s) => s.id === id);
  if (!sample) return;
  document.getElementById("rawEmailInput").value = sample.raw_email;
  document.getElementById("clientIpInput").value = sample.client_ip || "";
  document.getElementById("mailFromInput").value = sample.mail_from || "";
});

document.getElementById("clearBtn").addEventListener("click", () => {
  document.getElementById("rawEmailInput").value = "";
  document.getElementById("clientIpInput").value = "";
  document.getElementById("mailFromInput").value = "";
  document.getElementById("analysisResults").classList.add("hidden");
  document.getElementById("analysisEmpty").classList.remove("hidden");
  setBadge(document.getElementById("verdictBadge"), "AWAITING INPUT", "neutral");
});

document.getElementById("analyzeBtn").addEventListener("click", async () => {
  const raw_email = document.getElementById("rawEmailInput").value;
  if (!raw_email.trim()) return alert("Please paste a raw email header or .eml message first.");
  try {
    const data = await apiJson("/api/analyze", "POST", {
      raw_email,
      client_ip: document.getElementById("clientIpInput").value.trim(),
      mail_from: document.getElementById("mailFromInput").value.trim(),
      dns_mode: document.getElementById("dnsModeSelect").value,
    });
    renderReport(data.report);
  } catch (err) {
    alert(err.message);
  }
});

function renderReport(r) {
  document.getElementById("analysisEmpty").classList.add("hidden");
  document.getElementById("analysisResults").classList.remove("hidden");

  setBadge(document.getElementById("verdictBadge"), r.verdict, badgeClass(r.verdict));
  setBadge(document.getElementById("spfBadge"), r.spf.result, badgeClass(r.spf.result));

  const primaryDkim = (r.dkim && r.dkim[0]) ? r.dkim[0].result : "none";
  setBadge(document.getElementById("dkimBadge"), primaryDkim, badgeClass(primaryDkim));
  setBadge(document.getElementById("dmarcBadge"), `${r.dmarc.result} (${r.dmarc.disposition})`, badgeClass(r.dmarc.result));

  document.getElementById("riskScoreVal").textContent = `${r.risk_score} / 100 (${r.risk_level})`;
  document.getElementById("resFrom").textContent = r.from_address || "(missing)";
  document.getElementById("resMailFrom").textContent = r.return_path || r.mail_from_domain || "(none)";
  document.getElementById("resClientIp").textContent = r.client_ip || "(not inferred)";
  document.getElementById("resSubject").textContent = r.subject || "(no subject)";
  document.getElementById("resAction").textContent = r.recommended_action;

  const spfCard = document.getElementById("spfAlignCard");
  spfCard.className = `align-card ${r.dmarc.spf_aligned ? "aligned" : "unaligned"}`;
  document.getElementById("spfAlignStatus").textContent = r.dmarc.spf_aligned ? "ALIGNED" : "NOT ALIGNED";
  document.getElementById("spfAlignDetail").textContent = r.dmarc.spf_alignment_detail;

  const dkimCard = document.getElementById("dkimAlignCard");
  dkimCard.className = `align-card ${r.dmarc.dkim_aligned ? "aligned" : "unaligned"}`;
  document.getElementById("dkimAlignStatus").textContent = r.dmarc.dkim_aligned ? "ALIGNED" : "NOT ALIGNED";
  document.getElementById("dkimAlignDetail").textContent = r.dmarc.dkim_alignment_detail;

  const fl = document.getElementById("findingsList");
  fl.innerHTML = "";
  (r.findings || []).forEach((f) => {
    const li = document.createElement("li");
    li.className = f.severity;
    li.innerHTML = `<strong>[${f.severity.toUpperCase()}] ${f.title}</strong><br><span class="muted">${f.detail}</span>`;
    fl.appendChild(li);
  });

  document.getElementById("authResultsOut").textContent = r.authentication_results_header;
  document.getElementById("technicalDetails").innerHTML =
    `<pre class="code-box">${JSON.stringify({ spf: r.spf, dkim: r.dkim, received_hops: r.received_hops, embedded_auth: r.embedded_auth_headers }, null, 2)}</pre>`;
}

// Simulator
document.getElementById("simAttackBtn").addEventListener("click", () => {
  document.getElementById("simFrom").value = "ceo@example-corp.org";
  document.getElementById("simMailFrom").value = "attacker@evil-relay.xyz";
  document.getElementById("simIp").value = "192.0.2.200";
  document.getElementById("simSignDkim").checked = false;
  document.getElementById("simTamper").checked = false;
  document.getElementById("simSubject").value = "Urgent Wire Transfer Request";
  document.getElementById("simBody").value = "Please wire funds immediately.";
});

document.getElementById("simulateBtn").addEventListener("click", async () => {
  try {
    const data = await apiJson("/api/simulate", "POST", {
      from_addr: document.getElementById("simFrom").value,
      mail_from: document.getElementById("simMailFrom").value,
      to_addr: document.getElementById("simTo").value,
      client_ip: document.getElementById("simIp").value,
      subject: document.getElementById("simSubject").value,
      body: document.getElementById("simBody").value,
      sign_with_dkim: document.getElementById("simSignDkim").checked,
      tamper_body: document.getElementById("simTamper").checked,
    });
    const r = data.report;
    setBadge(document.getElementById("simVerdictBadge"), r.verdict, badgeClass(r.verdict));
    document.getElementById("simSummary").textContent =
      `SPF=${r.spf.result} | DKIM=${r.dkim[0]?.result || "none"} | DMARC=${r.dmarc.result} (disposition=${r.dmarc.disposition}) — ${r.recommended_action}`;
    document.getElementById("simSignedOut").textContent = data.raw_signed_email;
    document.getElementById("simStampedOut").textContent = data.stamped_email;
  } catch (err) {
    alert(err.message);
  }
});

// DNS & Policy Manager
async function refreshDnsState() {
  try {
    const data = await apiJson("/api/state");
    const dom = "example-corp.org";
    document.getElementById("bindZoneOut").textContent = data.bind_zones[dom] || "";
    document.getElementById("ruaXmlOut").textContent = data.rua_xml[dom] || "";

    const cfg = data.state.domains[dom];
    if (cfg) {
      document.getElementById("spfIpsInput").value = (cfg.authorized_ip4 || []).join(", ");
      document.getElementById("spfIncludesInput").value = (cfg.spf_includes || []).join(", ");
      document.getElementById("spfAllSelect").value = cfg.spf_all_qualifier || "-";
      document.getElementById("dmarcPolicySelect").value = cfg.dmarc_policy || "none";
      document.getElementById("dmarcAdkimSelect").value = cfg.dmarc_adkim || "r";
      document.getElementById("dmarcAspfSelect").value = cfg.dmarc_aspf || "r";
      document.getElementById("dmarcPctInput").value = cfg.dmarc_pct ?? 100;
    }

    const roll = data.rollout[dom];
    if (roll) {
      document.getElementById("rolloutBox").innerHTML =
        `<strong>Rollout Telemetry:</strong> ${roll.total} messages inspected · ` +
        `DMARC pass rate: <strong>${roll.pass_rate}%</strong> · ` +
        `Recommended policy: <strong>p=${roll.recommended_policy}</strong><br>` +
        `<span class="muted">${roll.rationale}</span>`;
    }
  } catch (err) {
    console.error(err);
  }
}

document.getElementById("updateSpfBtn").addEventListener("click", async () => {
  try {
    await apiJson("/api/spf/update", "POST", {
      domain: "example-corp.org",
      authorized_ip4: document.getElementById("spfIpsInput").value.split(","),
      includes: document.getElementById("spfIncludesInput").value.split(","),
      all_qualifier: document.getElementById("spfAllSelect").value,
    });
    await refreshDnsState();
  } catch (err) {
    alert(err.message);
  }
});

document.getElementById("rotateDkimBtn").addEventListener("click", async () => {
  try {
    const res = await apiJson("/api/dkim/rotate", "POST", {
      domain: "example-corp.org",
      selector: document.getElementById("dkimSelectorInput").value.trim(),
    });
    document.getElementById("dkimRotateStatus").textContent =
      `Published ${res.dns_name} (SHA-256: ${res.fingerprint_sha256.slice(0, 32)}...)`;
    await refreshDnsState();
  } catch (err) {
    alert(err.message);
  }
});

document.getElementById("updateDmarcBtn").addEventListener("click", async () => {
  try {
    await apiJson("/api/dmarc/policy", "POST", {
      domain: "example-corp.org",
      policy: document.getElementById("dmarcPolicySelect").value,
      adkim: document.getElementById("dmarcAdkimSelect").value,
      aspf: document.getElementById("dmarcAspfSelect").value,
      pct: parseInt(document.getElementById("dmarcPctInput").value || "100", 10),
    });
    await refreshDnsState();
  } catch (err) {
    alert(err.message);
  }
});

loadSamples();
refreshDnsState();
