"use strict";

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };

const state = {
  selectedFile: null,
  analysis: null,
  filteredAlerts: [],
  selectedAlertId: null,
  sortKey: "severity",
  sortDir: "desc",
  evalData: null,
};

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined && text !== null) {
    node.textContent = String(text);
  }
  return node;
}

function setError(banner, message) {
  if (!message) {
    banner.classList.add("hidden");
    banner.textContent = "";
    return;
  }
  banner.textContent = message;
  banner.classList.remove("hidden");
}

function formatShortRange(startIso, endIso) {
  const start = startIso.replace("T", " ").replace("+00:00", "Z");
  const end = endIso.replace("T", " ").replace("+00:00", "Z");
  return start === end ? start : `${start} -> ${end}`;
}

function formatUsersPreview(users) {
  if (!users || users.length === 0) {
    return "-";
  }
  if (users.length <= 3) {
    return users.join(", ");
  }
  return `${users.slice(0, 3).join(", ")} (+${users.length - 3})`;
}

function readDetectorParams() {
  return {
    log_format: document.getElementById("log-format").value,
    brute_force_max_failures: document.getElementById("bf-threshold").value || "5",
    brute_force_window_minutes: document.getElementById("bf-window").value || "5",
    stuffing_min_distinct_users: document.getElementById("stuffing-users").value || "5",
    use_llm: document.getElementById("use-llm").checked ? "true" : "false",
  };
}

function setInfo(banner, message) {
  if (!message) {
    banner.classList.add("hidden");
    banner.textContent = "";
    return;
  }
  banner.textContent = message;
  banner.classList.remove("hidden");
}

function formatErrorResponse(response, data) {
  if (response.status === 429) {
    const retryAfter = response.headers.get("Retry-After");
    const waitMsg = retryAfter ? ` Please wait ${retryAfter}s and try again.` : " Please try again shortly.";
    return (data.detail || "Rate limit exceeded.") + waitMsg;
  }
  if (Array.isArray(data.detail)) {
    const first = data.detail[0] || {};
    return first.msg ? `Invalid parameter: ${first.msg}` : `Validation error (${response.status})`;
  }
  return data.detail || `Request failed with status ${response.status}`;
}

async function runAnalysisRequest(url, formData, loadingLabel) {
  const loadingBanner = document.getElementById("loading-banner");
  const loadingText = document.getElementById("loading-text");
  const errorBanner = document.getElementById("error-banner");
  const llmBanner = document.getElementById("llm-status-banner");

  setError(errorBanner, "");
  setInfo(llmBanner, "");
  loadingText.textContent = loadingLabel;
  loadingBanner.classList.remove("hidden");

  try {
    const response = await fetch(url, { method: "POST", body: formData });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(formatErrorResponse(response, data));
    }
    state.analysis = data;
    state.selectedAlertId = null;
    if (!data.llm_enabled) {
      setInfo(
        llmBanner,
        "LLM disabled (requires LOGGUARD_ENABLE_LLM=true, GEMINI_API_KEY, and checkbox enabled) — showing deterministic rule-only fallback triage."
      );
    }
    renderAnalysis(data);
  } catch (err) {
    setError(errorBanner, err instanceof Error ? err.message : "Failed to analyze log file.");
  } finally {
    loadingBanner.classList.add("hidden");
  }
}

function analyzeSelectedFile() {
  if (!state.selectedFile) {
    return;
  }
  const params = readDetectorParams();
  const form = new FormData();
  form.append("file", state.selectedFile);
  form.append("log_format", params.log_format);
  form.append("use_llm", params.use_llm);
  form.append("brute_force_max_failures", params.brute_force_max_failures);
  form.append("brute_force_window_minutes", params.brute_force_window_minutes);
  form.append("stuffing_min_distinct_users", params.stuffing_min_distinct_users);

  runAnalysisRequest("/analyze", form, `Analyzing ${state.selectedFile.name}...`);
}

function analyzeSyntheticSample() {
  const params = readDetectorParams();
  const form = new FormData();
  form.append("use_llm", params.use_llm);
  form.append("brute_force_max_failures", params.brute_force_max_failures);
  form.append("brute_force_window_minutes", params.brute_force_window_minutes);
  form.append("stuffing_min_distinct_users", params.stuffing_min_distinct_users);

  runAnalysisRequest("/analyze/sample", form, "Analyzing built-in synthetic sample...");
}

function renderAnalysis(data) {
  const parserSection = document.getElementById("parser-stats-section");
  const summarySection = document.getElementById("summary-section");
  const workspace = document.getElementById("alerts-workspace");

  parserSection.classList.remove("hidden");
  summarySection.classList.remove("hidden");
  workspace.classList.remove("hidden");

  // Parser stats
  const ps = data.parse_summary;
  document.getElementById("stat-total-lines").textContent = String(ps.total_lines);
  document.getElementById("stat-parsed").textContent = String(ps.parsed_count);
  document.getElementById("stat-skipped").textContent = String(ps.skipped_count);

  const reasonsNode = document.getElementById("skipped-reasons");
  clearNode(reasonsNode);
  for (const [reason, count] of Object.entries(ps.skipped_reasons || {})) {
    reasonsNode.appendChild(el("span", "chip", `${reason}: ${count}`));
  }

  // Summary cards
  const cards = data.summary_cards;
  document.getElementById("card-total-events").textContent = String(cards.total_events);
  document.getElementById("card-total-alerts").textContent = `${cards.total_alerts} alerts detected`;

  const sevNode = document.getElementById("card-severity-breakdown");
  clearNode(sevNode);
  for (const sev of ["critical", "high", "medium", "low"]) {
    const item = el("div", "sev-item");
    item.appendChild(el("span", `badge badge-${sev}`, sev));
    item.appendChild(el("strong", "", String((cards.severity_counts || {})[sev] || 0)));
    sevNode.appendChild(item);
  }

  const ipsNode = document.getElementById("card-top-ips");
  clearNode(ipsNode);
  if (!cards.top_attacking_ips || cards.top_attacking_ips.length === 0) {
    ipsNode.appendChild(el("li", "muted-note", "No attacking IPs flagged."));
  } else {
    for (const entry of cards.top_attacking_ips) {
      const li = el("li");
      li.appendChild(el("code", "", entry.ip_address));
      li.appendChild(el("span", "muted-note", `${entry.alert_count} alerts (${entry.event_count} events)`));
      ipsNode.appendChild(li);
    }
  }

  // Populate rule filter dropdown dynamically
  const ruleSelect = document.getElementById("filter-rule");
  const prevRule = ruleSelect.value;
  clearNode(ruleSelect);
  ruleSelect.appendChild(el("option", "", "All Rules"));
  ruleSelect.firstChild.value = "";
  const rules = Array.from(new Set((data.alerts || []).map((item) => item.alert.rule_name))).sort();
  for (const ruleName of rules) {
    const opt = el("option", "", ruleName);
    opt.value = ruleName;
    ruleSelect.appendChild(opt);
  }
  if (rules.includes(prevRule)) {
    ruleSelect.value = prevRule;
  }

  resetDetailPanel();
  applyFiltersAndSort();
}

function resetDetailPanel() {
  document.getElementById("detail-placeholder").classList.remove("hidden");
  document.getElementById("detail-content").classList.add("hidden");
}

function getSortValue(item, key) {
  const a = item.alert;
  switch (key) {
    case "severity":
      return SEVERITY_RANK[a.severity] || 0;
    case "rule":
      return a.rule_name;
    case "mitre":
      return a.mitre_attack.technique_id;
    case "ip":
      return (a.evidence.source_ips || [])[0] || "";
    case "users":
      return (a.evidence.usernames || [])[0] || "";
    case "time":
      return a.evidence.start_time;
    case "count":
      return a.evidence.event_count;
    default:
      return 0;
  }
}

function applyFiltersAndSort() {
  if (!state.analysis) {
    return;
  }
  const sevFilter = document.getElementById("filter-severity").value;
  const ruleFilter = document.getElementById("filter-rule").value;
  const query = document.getElementById("filter-search").value.trim().toLowerCase();

  const filtered = (state.analysis.alerts || []).filter((item) => {
    const a = item.alert;
    if (sevFilter && a.severity !== sevFilter) {
      return false;
    }
    if (ruleFilter && a.rule_name !== ruleFilter) {
      return false;
    }
    if (query) {
      const haystack = [
        a.rule_name,
        a.mitre_attack.technique_id,
        ...(a.evidence.source_ips || []),
        ...(a.evidence.usernames || []),
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(query)) {
        return false;
      }
    }
    return true;
  });

  const dir = state.sortDir === "asc" ? 1 : -1;
  filtered.sort((a, b) => {
    const va = getSortValue(a, state.sortKey);
    const vb = getSortValue(b, state.sortKey);
    if (va < vb) {
      return -1 * dir;
    }
    if (va > vb) {
      return 1 * dir;
    }
    return 0;
  });

  state.filteredAlerts = filtered;
  renderAlertsTable();
}

function renderAlertsTable() {
  const tbody = document.getElementById("alerts-tbody");
  const emptyMsg = document.getElementById("alerts-empty");
  clearNode(tbody);

  if (state.filteredAlerts.length === 0) {
    emptyMsg.classList.remove("hidden");
    return;
  }
  emptyMsg.classList.add("hidden");

  for (const item of state.filteredAlerts) {
    const a = item.alert;
    const ev = a.evidence;
    const tr = document.createElement("tr");
    if (state.selectedAlertId === a.alert_id) {
      tr.classList.add("selected-row");
    }

    const tdSev = document.createElement("td");
    tdSev.appendChild(el("span", `badge badge-${a.severity}`, a.severity));

    const tdRule = el("td", "", a.rule_name);
    const tdMitre = el("td", "", a.mitre_attack.technique_id);
    const tdIp = document.createElement("td");
    tdIp.appendChild(el("code", "", (ev.source_ips || []).join(", ") || "-"));
    const tdUsers = el("td", "", formatUsersPreview(ev.usernames));
    const tdTime = el("td", "", formatShortRange(ev.start_time, ev.end_time));
    const tdCount = el("td", "num", String(ev.event_count));

    tr.appendChild(tdSev);
    tr.appendChild(tdRule);
    tr.appendChild(tdMitre);
    tr.appendChild(tdIp);
    tr.appendChild(tdUsers);
    tr.appendChild(tdTime);
    tr.appendChild(tdCount);

    tr.addEventListener("click", () => {
      state.selectedAlertId = a.alert_id;
      renderAlertsTable();
      renderAlertDetail(item);
    });

    tbody.appendChild(tr);
  }
}

function renderAlertDetail(item) {
  const a = item.alert;
  const ev = a.evidence;
  const triage = item.triage;

  document.getElementById("detail-placeholder").classList.add("hidden");
  document.getElementById("detail-content").classList.remove("hidden");

  const badge = document.getElementById("detail-sev-badge");
  badge.className = `badge badge-${a.severity}`;
  badge.textContent = a.severity;

  document.getElementById("detail-title").textContent = a.rule_name;
  document.getElementById("detail-mitre").textContent =
    `${a.mitre_attack.technique_id} — ${a.mitre_attack.technique_name} (${a.mitre_attack.tactic})`;
  document.getElementById("detail-summary").textContent = a.summary;

  document.getElementById("detail-time").textContent = formatShortRange(ev.start_time, ev.end_time);
  document.getElementById("detail-count").textContent = String(ev.event_count);
  document.getElementById("detail-ips").textContent = (ev.source_ips || []).join(", ");
  document.getElementById("detail-users").textContent = (ev.usernames || []).join(", ");
  document.getElementById("detail-services").textContent = (ev.services || []).join(", ");
  document.getElementById("detail-extra").textContent = JSON.stringify(ev.details || {}, null, 2);

  document.getElementById("detail-triage-source").textContent = triage.triage_source;
  document.getElementById("detail-verdict").textContent = triage.verdict;
  document.getElementById("detail-confidence").textContent = `${Math.round(triage.confidence * 100)}%`;
  document.getElementById("detail-explanation").textContent = triage.explanation;
  document.getElementById("detail-action").textContent = triage.recommended_action;

  const fallbackNote = document.getElementById("detail-fallback-note");
  if (triage.fallback_reason) {
    fallbackNote.textContent = `Fallback reason: ${triage.fallback_reason}`;
    fallbackNote.classList.remove("hidden");
  } else {
    fallbackNote.classList.add("hidden");
    fallbackNote.textContent = "";
  }

  const blocksSection = document.getElementById("detail-blocks-section");
  const blocksList = document.getElementById("detail-blocks-list");
  clearNode(blocksList);

  const recs = item.block_recommendations || [];
  if (recs.length === 0) {
    blocksSection.classList.add("hidden");
    return;
  }

  blocksSection.classList.remove("hidden");
  for (const rec of recs) {
    const cmds = [rec.iptables_command];
    if (rec.fail2ban_command) {
      cmds.push(rec.fail2ban_command);
    }
    for (const cmd of cmds) {
      const row = el("div", "block-cmd-row");
      row.appendChild(el("code", "", cmd));
      const copyBtn = el("button", "btn btn-secondary btn-small", "Copy");
      copyBtn.type = "button";
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(cmd);
          copyBtn.textContent = "Copied";
          window.setTimeout(() => {
            copyBtn.textContent = "Copy";
          }, 1400);
        } catch {
          copyBtn.textContent = "Copy failed";
        }
      });
      row.appendChild(copyBtn);
      blocksList.appendChild(row);
    }
  }
}

async function loadEvaluation() {
  const loading = document.getElementById("eval-loading");
  const errBanner = document.getElementById("eval-error");
  setError(errBanner, "");
  loading.classList.remove("hidden");

  try {
    const response = await fetch("/eval");
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(formatErrorResponse(response, data));
    }
    state.evalData = data;
    renderEvaluation(data);
  } catch (err) {
    setError(errBanner, err instanceof Error ? err.message : "Unable to load evaluation metrics.");
  } finally {
    loading.classList.add("hidden");
  }
}

function renderEvaluation(data) {
  const select = document.getElementById("eval-preset-select");
  const presetsTbody = document.getElementById("eval-presets-tbody");
  clearNode(select);
  clearNode(presetsTbody);

  let defaultIdx = 0;
  data.presets.forEach((preset, idx) => {
    const opt = el("option", "", preset.preset_name);
    opt.value = String(idx);
    select.appendChild(opt);
    if (preset.preset_name.includes("Balanced")) {
      defaultIdx = idx;
    }

    const tr = document.createElement("tr");
    tr.appendChild(el("td", "", preset.preset_name));
    tr.appendChild(el("td", "num", String(preset.total_alerts)));
    tr.appendChild(el("td", "num", preset.macro_precision.toFixed(3)));
    tr.appendChild(el("td", "num", preset.macro_recall.toFixed(3)));
    tr.appendChild(el("td", "num", preset.macro_fpr.toFixed(4)));
    presetsTbody.appendChild(tr);
  });

  select.value = String(defaultIdx);
  renderEvalRules(data.presets[defaultIdx]);
}

function renderEvalRules(preset) {
  const tbody = document.getElementById("eval-rules-tbody");
  const heading = document.getElementById("eval-rule-heading");
  clearNode(tbody);
  if (!preset) {
    return;
  }
  heading.textContent = `Per-Rule Metrics — ${preset.preset_name} (${preset.total_events} events)`;

  for (const m of preset.per_rule) {
    const tr = document.createElement("tr");
    const tdRule = document.createElement("td");
    tdRule.appendChild(el("code", "", m.rule_name));
    tr.appendChild(tdRule);
    tr.appendChild(el("td", "num", String(m.alert_count)));
    tr.appendChild(el("td", "num", String(m.tp)));
    tr.appendChild(el("td", "num", String(m.fp)));
    tr.appendChild(el("td", "num", String(m.fn)));
    tr.appendChild(el("td", "num", m.precision.toFixed(3)));
    tr.appendChild(el("td", "num", m.recall.toFixed(3)));
    tr.appendChild(el("td", "num", m.fpr.toFixed(4)));
    tbody.appendChild(tr);
  }

  const macroTr = el("tr", "macro-row");
  macroTr.appendChild(el("td", "", "Macro Average"));
  macroTr.appendChild(el("td", "num", String(preset.total_alerts)));
  macroTr.appendChild(el("td", "num", "-"));
  macroTr.appendChild(el("td", "num", "-"));
  macroTr.appendChild(el("td", "num", "-"));
  macroTr.appendChild(el("td", "num", preset.macro_precision.toFixed(3)));
  macroTr.appendChild(el("td", "num", preset.macro_recall.toFixed(3)));
  macroTr.appendChild(el("td", "num", preset.macro_fpr.toFixed(4)));
  tbody.appendChild(macroTr);
}

function setupEventListeners() {
  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tab = btn.dataset.tab;
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById("view-analyzer").classList.toggle("active", tab === "analyzer");
      document.getElementById("view-eval").classList.toggle("active", tab === "eval");
      if (tab === "eval" && !state.evalData) {
        loadEvaluation();
      }
    });
  });

  // Theme toggle
  document.getElementById("theme-toggle").addEventListener("click", () => {
    const root = document.documentElement;
    const current = root.getAttribute("data-theme");
    const next = current === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
  });

  // File picker & drag-and-drop
  const fileInput = document.getElementById("file-input");
  const dropzone = document.getElementById("dropzone");
  const analyzeBtn = document.getElementById("analyze-btn");
  const fileLabel = document.getElementById("selected-file-label");

  function setSelectedFile(file) {
    state.selectedFile = file;
    if (file) {
      fileLabel.textContent = `${file.name} (${file.size.toLocaleString()} bytes)`;
      analyzeBtn.disabled = false;
    } else {
      fileLabel.textContent = "No file selected";
      analyzeBtn.disabled = true;
    }
  }

  document.getElementById("browse-btn").addEventListener("click", (e) => {
    e.stopPropagation();
    fileInput.click();
  });

  document.getElementById("sample-btn").addEventListener("click", (e) => {
    e.stopPropagation();
    analyzeSyntheticSample();
  });

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });

  fileInput.addEventListener("change", () => {
    setSelectedFile(fileInput.files && fileInput.files[0] ? fileInput.files[0] : null);
  });

  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("drag-over");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("drag-over");
    const dropped = e.dataTransfer && e.dataTransfer.files ? e.dataTransfer.files[0] : null;
    if (dropped) {
      setSelectedFile(dropped);
      analyzeSelectedFile();
    }
  });

  analyzeBtn.addEventListener("click", analyzeSelectedFile);

  // Filters & sorting
  document.getElementById("filter-severity").addEventListener("change", applyFiltersAndSort);
  document.getElementById("filter-rule").addEventListener("change", applyFiltersAndSort);
  document.getElementById("filter-search").addEventListener("input", applyFiltersAndSort);

  document.querySelectorAll(".sort-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.dataset.sort;
      if (state.sortKey === key) {
        state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
      } else {
        state.sortKey = key;
        state.sortDir = key === "severity" || key === "count" ? "desc" : "asc";
      }
      applyFiltersAndSort();
    });
  });

  // Eval controls
  document.getElementById("eval-preset-select").addEventListener("change", (e) => {
    if (!state.evalData) {
      return;
    }
    const idx = Number(e.target.value);
    renderEvalRules(state.evalData.presets[idx]);
  });
  document.getElementById("eval-refresh-btn").addEventListener("click", loadEvaluation);
}

document.addEventListener("DOMContentLoaded", setupEventListeners);
