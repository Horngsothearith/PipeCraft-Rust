(() => {
  "use strict";

  const state = {
    authenticated: false,
    csrf: null,
    allowDevTokens: false,
    passwordMinLength: 8,
    user: null,
    view: "overview",
    overview: null,
    jobs: [],
    artifacts: [],
    runs: [],
    schedules: [],
    agents: [],
    events: [],
    logs: [],
    logsMeta: null,
    eventsTab: "audit",
    users: [],
    roles: [],
    allPermissions: [
      "overview:read",
      "runs:write",
      "jobs:write",
      "schedules:write",
      "artifacts:write",
      "agents:write",
      "studio:sync_read",
      "studio:sync_write",
      "users:manage",
      "logging:manage",
    ],
    studioConfig: null,
    configDraft: null,
    configDirty: false,
    loggingConfig: null,
    loggingDraft: null,
    loggingDirty: false,
    accessTab: "users",
    loginMode: "token",
    editingUsername: null,
    editingRoleId: null,
    editingContextName: null,
    editingConnName: null,
    updateSummary: null,
    updateDetail: null,
    updateChecking: false,
    timer: null,
  };

  const DISMISSED_UPDATE_KEY = "pipecraft_dismissed_update_v1";

  const UPDATE_ASSET_LABELS = {
    studio_windows: "PipeCraft Studio Installer (Windows x64)",
    agent_windows: "Windows Agent Bundle",
    agent_linux: "Linux x86-64 Agent Bundle",
    agent_docker: "Docker Compose Bundle",
    checksums: "SHA-256 Checksums",
    other: "Release Asset",
  };

  const PERM_LABELS = {
    "overview:read": "Read overview & data",
    "runs:write": "Enqueue & cancel runs",
    "jobs:write": "Register & delete jobs",
    "schedules:write": "Manage schedules",
    "artifacts:write": "Push signed artifacts",
    "agents:write": "Manage agents & pools",
    "studio:sync_read": "Pull Studio config",
    "studio:sync_write": "Push Studio config",
    "users:manage": "Manage users & roles",
    "logging:manage": "Configure database logging",
  };

  const artifactTreeState = {
    collapsedProjects: new Set(),
    expandedVersions: new Set(),
    initialized: false,
  };

  const VIEW_META = {
    overview: ["Overview", "Operations overview", "Monitor worker availability, run status and recent activity."],
    jobs: ["Jobs", "Jobs", "Manage signed releases and their default execution settings."],
    artifacts: ["Releases", "Release catalog", "Review release digests, runtimes and deployment approvals."],
    runs: ["Runs", "Runs", "Inspect execution details and cancel queued or running work."],
    schedules: ["Schedules", "Schedules", "Manage recurring runs and upcoming start times in UTC."],
    agents: ["Agents", "Agents", "Manage worker access, availability and dispatch weights."],
    events: ["Audit events", "Audit events", "Review the history of run transitions and operator actions."],
    users: ["Users & roles", "Users & roles", "Manage Control Center and PipeCraft Studio accounts and role permissions."],
    config: ["Studio config", "Studio configuration", "Manage the defaults shared with PipeCraft Studio."],
    logging: ["Database logging", "Database logging", "Configure activity logging in the control ledger or an external database."],
  };

  function hasPerm(perm) {
    if (state.namedOnly && perm === "logging:manage") return false;
    const perms = state.user?.permissions;
    return Array.isArray(perms) && perms.includes(perm);
  }

  function applyPermissions() {
    const canUsers = hasPerm("users:manage");
    const canConfig = hasPerm("studio:sync_read");
    const canLogging = hasPerm("logging:manage");
    document.querySelector('[data-view="users"]').classList.toggle("hidden", !canUsers);
    document.querySelector('[data-view="config"]').classList.toggle("hidden", !canConfig);
    document.querySelector('[data-view="logging"]').classList.toggle("hidden", !canLogging);
    $("logs-open-config-btn").classList.toggle("hidden", !canLogging);
    $("nav-admin-label").classList.toggle("hidden", !canUsers && !canConfig && !canLogging);
    $("quick-enqueue-btn").classList.toggle("hidden", !hasPerm("runs:write"));
    document.querySelectorAll('[data-open-modal="enroll"]').forEach((b) => b.classList.toggle("hidden", !hasPerm("agents:write")));
    document.querySelectorAll('[data-open-modal="job"]').forEach((b) => b.classList.toggle("hidden", !hasPerm("jobs:write")));
    document.querySelectorAll('[data-open-modal="schedule"]').forEach((b) => b.classList.toggle("hidden", !hasPerm("schedules:write")));
  }

  const $ = (id) => document.getElementById(id);

  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined) continue;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = String(v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, String(v));
    }
    for (const child of children) {
      if (child === null || child === undefined) continue;
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  const svgNS = "http://www.w3.org/2000/svg";

  function svgElement(tag, attrs) {
    const node = document.createElementNS(svgNS, tag);
    for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
    return node;
  }

  function icon(name, size = 18) {
    const svg = svgElement("svg", { class: "icon", width: size, height: size, "aria-hidden": "true" });
    const aliases = { jobs: "box", artifacts: "layers", runs: "play", schedules: "calendar", agents: "server" };
    svg.append(svgElement("use", { href: `#i-${aliases[name] || name}` }));
    return svg;
  }

  function toast(message, kind = "info") {
    const box = $("toast-container");
    // Keep the latest error available for dismissal without stacking repeated failures.
    box.querySelectorAll(kind === "error" ? ".toast" : ".toast:not(.error)").forEach(item => item.remove());
    const item = el("div", { class: `toast ${kind}` },
      icon(kind === "error" ? "alert" : kind === "success" ? "check" : "info"),
      el("span", { text: message }),
      el("button", { type: "button", class: "btn-icon", "aria-label": "Dismiss", onclick: () => item.remove() }, icon("x", 16)));
    box.append(item);
    box.scrollTop = box.scrollHeight;
    if (kind !== "error") setTimeout(() => item.remove(), 4000);
  }

  function fmtTime(sec) {
    if (sec === null || sec === undefined) return "—";
    const d = new Date(sec * 1000);
    return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
  }

  function fmtBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function fmtRamMb(mb) {
    const n = Number(mb);
    if (!Number.isFinite(n) || n < 0) return "—";
    if (n < 1024) return `${Math.round(n)} MB`;
    const gb = n / 1024;
    if (gb >= 10) return `${Number(gb.toFixed(1))} GB`;
    return `${Number(gb.toFixed(1))} GB`;
  }

  function fmtPct(pct) {
    const n = Number(pct);
    if (!Number.isFinite(n)) return "—";
    return `${Number(n.toFixed(1))}%`;
  }

  function metricTone(pct) {
    const n = Number(pct);
    if (!Number.isFinite(n)) return "ok";
    if (n >= 90) return "crit";
    if (n >= 70) return "warn";
    return "ok";
  }

  function loadTone(load1m, cores) {
    const l = Number(load1m);
    const c = Number(cores);
    if (!Number.isFinite(l) || !Number.isFinite(c) || c <= 0) return "ok";
    if (l >= c) return "crit";
    if (l >= c * 0.7) return "warn";
    return "ok";
  }

  function formatWorkerMetricsSummary(m) {
    if (!m) return "";
    const parts = [];
    if (m.cpu_pct !== null && m.cpu_pct !== undefined) parts.push(`CPU ${fmtPct(m.cpu_pct)}`);
    if (m.ram_used_mb !== null && m.ram_used_mb !== undefined && m.ram_total_mb) {
      const pct = m.ram_pct !== null && m.ram_pct !== undefined ? ` (${fmtPct(m.ram_pct)})` : "";
      parts.push(`RAM ${fmtRamMb(m.ram_used_mb)} / ${fmtRamMb(m.ram_total_mb)}${pct}`);
    }
    if (m.load_1m !== null && m.load_1m !== undefined) {
      parts.push(`Load ${Number(m.load_1m).toFixed(2)}`);
    } else if (m.cpu_cores) {
      parts.push(`${m.cpu_cores}c`);
    }
    return parts.join(" · ");
  }

  function agentResourcesTooltip(a) {
    const m = a.metrics;
    if (!m) return "No host telemetry reported yet";
    const parts = [];
    if (m.cpu_pct !== null && m.cpu_pct !== undefined) parts.push(`CPU: ${fmtPct(m.cpu_pct)}`);
    if (m.ram_used_mb !== null && m.ram_used_mb !== undefined && m.ram_total_mb) {
      const pct = m.ram_pct !== null && m.ram_pct !== undefined ? ` (${fmtPct(m.ram_pct)})` : "";
      parts.push(`RAM: ${number(m.ram_used_mb)} / ${number(m.ram_total_mb)} MB${pct}`);
    }
    if (m.load_1m !== null && m.load_1m !== undefined) parts.push(`Load (1m): ${Number(m.load_1m).toFixed(2)}`);
    if (m.cpu_cores) parts.push(`${m.cpu_cores} cores`);
    if (m.updated_at) parts.push(`Updated ${fmtTime(m.updated_at)}`);
    return parts.join(" · ");
  }

  function renderAgentResourcesCell(a) {
    const m = a.metrics;
    if (!m) return el("td", {}, el("span", { text: "—" }), recordNote("No telemetry yet"));
    const rows = [];
    if (m.cpu_pct !== null && m.cpu_pct !== undefined) {
      const tone = metricTone(m.cpu_pct);
      rows.push(
        el("div", { class: "res-row" },
          el("div", { class: "res-head" },
            el("span", { class: "res-label", text: "CPU" }),
            el("span", { class: `res-val mono ${tone}`, text: fmtPct(m.cpu_pct) })
          ),
          el("progress", { class: `res-meter ${tone}`, max: 100, value: Math.max(0, Math.min(100, m.cpu_pct)), "aria-hidden": "true" })
        )
      );
    }
    if (m.ram_used_mb !== null && m.ram_used_mb !== undefined && m.ram_total_mb) {
      const pct = m.ram_pct !== null && m.ram_pct !== undefined ? m.ram_pct : (m.ram_used_mb * 100 / m.ram_total_mb);
      const tone = metricTone(pct);
      const usedLabel = m.ram_total_mb >= 1024 ? Number((m.ram_used_mb / 1024).toFixed(1)) : Math.round(m.ram_used_mb);
      const totalLabel = fmtRamMb(m.ram_total_mb);
      rows.push(
        el("div", { class: "res-row" },
          el("div", { class: "res-head" },
            el("span", { class: "res-label", text: "RAM" }),
            el("span", { class: `res-val mono ${tone}`, text: `${usedLabel} / ${totalLabel} (${fmtPct(pct)})` })
          ),
          el("progress", { class: `res-meter ${tone}`, max: 100, value: Math.max(0, Math.min(100, pct)), "aria-hidden": "true" })
        )
      );
    }
    const metaParts = [];
    if (m.load_1m !== null && m.load_1m !== undefined) {
      const lTone = loadTone(m.load_1m, m.cpu_cores);
      metaParts.push(el("span", { class: `res-val ${lTone}`, text: `Load ${Number(m.load_1m).toFixed(2)}` }));
      if (m.cpu_cores) metaParts.push(el("span", { text: ` · ${m.cpu_cores}c` }));
    } else if (m.cpu_cores) {
      metaParts.push(el("span", { text: `${m.cpu_cores} ${m.cpu_cores === 1 ? "core" : "cores"}` }));
    }
    if (!a.online) {
      if (metaParts.length) metaParts.push(el("span", { text: " · " }));
      metaParts.push(el("span", { class: "res-stale-tag", text: "stale" }));
    }
    const meta = metaParts.length ? el("div", { class: "res-meta mono" }, ...metaParts) : null;
    return el("td", {},
      el("div", { class: `agent-resources${a.online ? "" : " stale"}`, title: agentResourcesTooltip(a) }, ...rows, meta)
    );
  }

  function fmtInterval(secs) {
    if (secs % 86400 === 0) return `Every ${secs / 86400}d`;
    if (secs % 3600 === 0) return `Every ${secs / 3600}h`;
    if (secs % 60 === 0) return `Every ${secs / 60}m`;
    return `Every ${secs}s`;
  }

  function fmtRelative(targetSec, nowSec) {
    if (targetSec == null || nowSec == null) return "";
    const diff = Math.round(targetSec - nowSec);
    if (diff <= 0) return "due now";
    if (diff < 60) return `in ${diff}s`;
    if (diff < 3600) return `in ${Math.floor(diff / 60)}m`;
    if (diff >= 86400) return `in ${Math.floor(diff / 86400)}d ${Math.floor((diff % 86400) / 3600)}h`;
    return `in ${Math.floor(diff / 3600)}h ${Math.floor((diff % 3600) / 60)}m`;
  }

  function shortHex(val, len = 12) {
    if (!val) return "—";
    return val.length > len ? `${val.slice(0, len)}…` : val;
  }

  function cleanVersion(ver) {
    return typeof ver === "string" ? ver.trim().replace(/^v/i, "") : "";
  }

  function isSafeExternalUrl(url) {
    if (!url || typeof url !== "string") return false;
    try {
      const parsed = new URL(url);
      if (parsed.username || parsed.password) return false;
      if (parsed.protocol === "https:") return true;
      if (parsed.protocol === "http:") {
        return parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "[::1]";
      }
      return false;
    } catch {
      return false;
    }
  }

  function getDismissedUpdateVersion() {
    try {
      return localStorage.getItem(DISMISSED_UPDATE_KEY) || "";
    } catch {
      return "";
    }
  }

  function setDismissedUpdateVersion(ver) {
    try {
      localStorage.setItem(DISMISSED_UPDATE_KEY, ver);
    } catch {
      // Ignore storage errors (e.g. private browsing restrictions).
    }
  }

  function fmtTimestamp(value) {
    if (value === null || value === undefined || value === "") return "—";
    if (typeof value === "number" && Number.isFinite(value)) return fmtTime(value);
    if (typeof value === "string") {
      const ms = Date.parse(value);
      if (!Number.isNaN(ms)) return new Date(ms).toISOString().replace("T", " ").slice(0, 19) + "Z";
      return value.slice(0, 32);
    }
    return "—";
  }

  async function copyText(value, successMessage, fallbackLabel = "value") {
    try {
      await navigator.clipboard.writeText(value);
      toast(successMessage, "success");
    } catch {
      toast(`Copy ${fallbackLabel} manually: ${value}`, "error");
    }
  }

  function summaryFromUpdateDetail(detail) {
    if (!detail) return null;
    const rel = detail.release || null;
    return {
      current_version: detail.current_version ?? null,
      latest_version: detail.latest_version ?? rel?.version ?? null,
      update_available: Boolean(detail.update_available),
      status: detail.status ?? null,
      checked_at: detail.checked_at ?? null,
      release_tag: rel?.tag_name ?? detail.release_tag ?? null,
      release_name: rel?.name ?? detail.release_name ?? null,
      release_url: rel?.html_url ?? detail.release_url ?? null,
      published_at: rel?.published_at ?? detail.published_at ?? null,
      enabled: detail.enabled !== false,
    };
  }

  function synthesizeUpdateDetail(summary) {
    if (!summary) return {};
    return {
      current_version: summary.current_version ?? null,
      latest_version: summary.latest_version ?? null,
      update_available: Boolean(summary.update_available),
      status: summary.status ?? null,
      checked_at: summary.checked_at ?? null,
      next_check_at: null,
      enabled: summary.enabled !== false,
      error: null,
      source: null,
      release: summary.release_tag || summary.release_url || summary.release_name
        ? {
            tag_name: summary.release_tag || "",
            version: summary.latest_version || "",
            name: summary.release_name || "",
            notes: "",
            html_url: summary.release_url || "",
            published_at: summary.published_at ?? null,
            assets: [],
          }
        : null,
    };
  }

  function renderUpdateNotification(summary) {
    state.updateSummary = summary || null;
    const cur = cleanVersion(summary?.current_version);
    const latest = cleanVersion(summary?.latest_version);
    const available = Boolean(summary?.update_available === true && latest);

    const verBtn = $("meta-version");
    verBtn.textContent = cur ? `v${cur}` : "–";
    verBtn.classList.toggle("has-update", available);
    verBtn.title = available ? `PipeCraft v${latest} is available — view updates` : "Check for software updates";
    verBtn.setAttribute(
      "aria-label",
      cur
        ? available
          ? `Version v${cur}, PipeCraft v${latest} available. Check software updates`
          : `Version v${cur}. Check for software updates`
        : "Check for software updates"
    );

    const pill = $("update-pill");
    pill.classList.toggle("hidden", !available);
    if (available) {
      $("update-pill-text").textContent = `New v${latest}`;
      pill.setAttribute("aria-label", `PipeCraft v${latest} available. View update details`);
    }

    const banner = $("update-banner");
    const dismissed = cleanVersion(getDismissedUpdateVersion());
    const showBanner = available && dismissed !== latest;
    banner.classList.toggle("hidden", !showBanner);
    const link = $("update-banner-link");
    if (showBanner) {
      $("update-banner-title").textContent = `PipeCraft v${latest} is available`;
      const parts = [];
      if (cur) parts.push(`Running v${cur}`);
      if (summary?.published_at !== null && summary?.published_at !== undefined && summary?.published_at !== "") {
        parts.push(`Published ${fmtTimestamp(summary.published_at)}`);
      }
      $("update-banner-meta").textContent = parts.join(" · ");
      if (isSafeExternalUrl(summary?.release_url)) {
        link.href = summary.release_url;
        link.classList.remove("hidden");
      } else {
        link.removeAttribute("href");
        link.classList.add("hidden");
      }
    } else {
      link.removeAttribute("href");
      link.classList.add("hidden");
    }
  }

  function renderMarkdownLines(text) {
    if (typeof text !== "string" || !text.trim()) return [];
    const nodes = [];
    let list = null;
    const flushList = () => {
      if (list) {
        nodes.push(list);
        list = null;
      }
    };
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line) {
        flushList();
        continue;
      }
      const heading = line.match(/^#{1,3}\s+(.*)$/);
      if (heading) {
        flushList();
        nodes.push(el("h4", { text: heading[1] }));
        continue;
      }
      const bullet = line.match(/^[-*]\s+(.*)$/);
      if (bullet) {
        if (!list) list = el("ul");
        list.append(el("li", { text: bullet[1] }));
        continue;
      }
      flushList();
      nodes.push(el("p", { text: line }));
    }
    flushList();
    return nodes;
  }

  function updateStatusMeta(detail) {
    if (state.updateChecking) return ["Checking…", "pill-running"];
    if (!detail || typeof detail !== "object") return ["Not checked yet", "pill-neutral"];
    if (detail.enabled === false || detail.status === "disabled") return ["Disabled", "pill-neutral"];
    if (detail.error || detail.status === "error") return ["Check failed", "pill-failed"];
    if (detail.update_available === true && cleanVersion(detail.latest_version || detail.release?.version)) {
      return ["Update available", "pill-running"];
    }
    if (detail.status === "up_to_date" || (cleanVersion(detail.current_version) && cleanVersion(detail.latest_version) && detail.update_available === false)) {
      return ["Up to date", "pill-enabled"];
    }
    if (!detail.checked_at || detail.status === "unknown" || detail.status === "never") {
      return ["Not checked yet", "pill-neutral"];
    }
    return [String(detail.status).replaceAll("_", " "), "pill-neutral"];
  }

  function renderUpdateModal(detail) {
    const data = detail && typeof detail === "object" ? detail : {};
    const rel = data.release || null;
    const cur = cleanVersion(data.current_version);
    const latest = cleanVersion(data.latest_version || rel?.version || rel?.tag_name);
    const available = Boolean(data.update_available === true && latest);
    const [statusLabel, statusClass] = updateStatusMeta(data);

    const checkedParts = [];
    if (data.checked_at) checkedParts.push(`Checked ${fmtTimestamp(data.checked_at)}`);
    if (data.next_check_at) checkedParts.push(`Next check ${fmtTimestamp(data.next_check_at)}`);

    $("update-modal-status").replaceChildren(
      el("div", { class: "update-status-row" },
        el("span", { class: `pill ${statusClass}`, text: statusLabel }),
        checkedParts.length ? el("span", { class: "update-checked-meta mono", text: checkedParts.join(" · ") }) : null
      ),
      el("div", { class: "update-versions-grid" },
        el("div", { class: "update-version-card" },
          el("div", { class: "update-version-label", text: "Current version" }),
          el("div", { class: "update-version-value mono", text: cur ? `v${cur}` : "—" }),
          el("div", { class: "update-version-sub", text: "Installed Control Center" })
        ),
        el("div", { class: `update-version-card${available ? " has-update" : ""}` },
          el("div", { class: "update-version-label", text: "Latest release" }),
          el("div", { class: "update-version-value mono", text: latest ? `v${latest}` : "—" }),
          el("div", {
            class: "update-version-sub",
            text: rel?.published_at
              ? `Published ${fmtTimestamp(rel.published_at)}`
              : rel?.name || rel?.tag_name || (data.enabled === false ? "Update checks disabled" : "No release metadata yet"),
          })
        )
      )
    );

    const errBox = $("update-modal-error");
    if (data.error) {
      errBox.textContent = String(data.error);
      errBox.classList.remove("hidden");
    } else {
      errBox.textContent = "";
      errBox.classList.add("hidden");
    }

    const notesSection = $("update-modal-notes-section");
    const notesBox = $("update-modal-notes");
    if (rel) {
      const noteNodes = renderMarkdownLines(rel.notes || "");
      notesBox.replaceChildren(
        ...(noteNodes.length ? noteNodes : [el("p", { class: "update-notes-empty", text: "No release notes provided for this release." })])
      );
      notesSection.classList.remove("hidden");
    } else {
      notesBox.replaceChildren();
      notesSection.classList.add("hidden");
    }

    const assetsSection = $("update-modal-assets-section");
    const assetsBox = $("update-modal-assets");
    const assets = Array.isArray(rel?.assets) ? rel.assets : [];
    if (assets.length > 0) {
      assetsBox.replaceChildren(...assets.map((asset) => {
        const catLabel = UPDATE_ASSET_LABELS[asset.category] || UPDATE_ASSET_LABELS.other;
        const sizeText = typeof asset.size === "number" && Number.isFinite(asset.size) && asset.size >= 0
          ? fmtBytes(asset.size)
          : "";
        const sha = typeof asset.sha256 === "string" ? asset.sha256.trim() : "";
        const metaParts = [];
        if (sizeText) metaParts.push(sizeText);
        if (sha) metaParts.push(`SHA-256 ${shortHex(sha, 12)}`);
        const safeUrl = isSafeExternalUrl(asset.download_url);
        return el("div", { class: "update-asset-row" },
          el("div", { class: "update-asset-info" },
            el("div", { class: "update-asset-head" },
              el("span", { class: "update-asset-cat", text: catLabel }),
              el("span", { class: "update-asset-name mono", text: asset.name || "asset" })
            ),
            metaParts.length ? el("div", { class: "update-asset-meta mono", text: metaParts.join(" · ") }) : null
          ),
          el("div", { class: "update-asset-actions" },
            sha ? el("button", {
              type: "button",
              class: "btn btn-secondary btn-xs",
              title: `Copy SHA-256: ${sha}`,
              "aria-label": `Copy SHA-256 for ${asset.name || "asset"}`,
              onclick: () => copyText(sha, "SHA-256 copied", "SHA-256"),
            }, icon("copy", 14), "SHA-256") : null,
            safeUrl ? el("a", {
              class: "btn btn-secondary btn-xs",
              href: asset.download_url,
              target: "_blank",
              rel: "noopener noreferrer",
              "aria-label": `Download ${asset.name || "asset"}`,
            }, icon("download", 14), "Download") : null
          )
        );
      }));
      assetsSection.classList.remove("hidden");
    } else if (rel) {
      assetsBox.replaceChildren(el("p", { class: "update-notes-empty", text: "No downloadable assets listed for this release." }));
      assetsSection.classList.remove("hidden");
    } else {
      assetsBox.replaceChildren();
      assetsSection.classList.add("hidden");
    }

    const cmds = [
      ["Docker Compose", "docker compose pull && docker compose up -d"],
      ["Windows Agent (PowerShell)", ".\\deploy\\install-windows.ps1 -Binaries .\\bin -Agent <agent-id> -Endpoint <control-url> -Tenant <tenant> -Environment <env> -Pool <pool> -Binding <binding>"],
      ["Linux Agent", "sudo sh deploy/install-linux.sh ./bin <agent-id> <control-url> <tenant> <env> <pool> <binding>"],
    ];
    $("update-modal-upgrade").replaceChildren(...cmds.map(([label, cmd]) =>
      el("div", { class: "update-cmd-row" },
        el("div", { class: "update-cmd-head" },
          el("span", { text: label }),
          el("button", {
            type: "button",
            class: "btn btn-secondary btn-xs",
            "aria-label": `Copy ${label} upgrade command`,
            onclick: () => copyText(cmd, `${label} command copied`, "command"),
          }, icon("copy", 14), "Copy")
        ),
        el("pre", { class: "update-cmd-pre mono", text: cmd })
      )
    ));

    const releaseLink = $("update-modal-release-link");
    const releaseUrl = rel?.html_url || data.release_url || "";
    if (isSafeExternalUrl(releaseUrl)) {
      releaseLink.href = releaseUrl;
      releaseLink.classList.remove("hidden");
    } else {
      releaseLink.removeAttribute("href");
      releaseLink.classList.add("hidden");
    }

    const checkBtn = $("update-check-now-btn");
    checkBtn.disabled = state.updateChecking;
    if (state.updateChecking) {
      checkBtn.setAttribute("aria-busy", "true");
      checkBtn.textContent = "Checking…";
    } else {
      checkBtn.removeAttribute("aria-busy");
      checkBtn.textContent = "Check now";
    }
  }

  async function openUpdateModal() {
    closeModals();
    renderUpdateModal(state.updateDetail || synthesizeUpdateDetail(state.updateSummary));
    showOperationDialog($("modal-update"), $("update-check-now-btn"));
    const generation = dialogGeneration;
    const session = state.csrf;
    try {
      const data = await api("/api/updates");
      if (generation !== dialogGeneration || !state.authenticated || session !== state.csrf) return;
      state.updateDetail = data;
      renderUpdateNotification(summaryFromUpdateDetail(data));
      renderUpdateModal(data);
    } catch (err) {
      if (generation !== dialogGeneration || !state.authenticated || session !== state.csrf) return;
      const errBox = $("update-modal-error");
      errBox.textContent = `Could not load update details: ${err.message}`;
      errBox.classList.remove("hidden");
    }
  }

  async function checkUpdatesNow() {
    if (state.updateChecking || !state.authenticated) return;
    state.updateChecking = true;
    const session = state.csrf;
    const generation = dialogGeneration;
    renderUpdateModal(state.updateDetail || synthesizeUpdateDetail(state.updateSummary));
    try {
      const data = await api("/api/updates/check", { method: "POST", body: {} });
      if (!state.authenticated || session !== state.csrf) return;
      state.updateChecking = false;
      state.updateDetail = data;
      renderUpdateNotification(summaryFromUpdateDetail(data));
      if (generation === dialogGeneration && $("modal-update").open) {
        renderUpdateModal(data);
      }
      const latest = cleanVersion(data.latest_version);
      const cur = cleanVersion(data.current_version);
      if (data.enabled === false || data.status === "disabled") {
        toast("Update checks are disabled", "info");
      } else if (data.error) {
        toast(`Update check failed: ${data.error}`, "error");
      } else if (data.update_available && latest) {
        toast(`PipeCraft v${latest} is available`, "info");
      } else if (cur) {
        toast(`PipeCraft is up to date (v${cur})`, "success");
      } else {
        toast("PipeCraft is up to date", "success");
      }
    } catch (err) {
      if (!state.authenticated || session !== state.csrf) return;
      state.updateChecking = false;
      const msg = err.detail ? `${err.message}: ${err.detail}` : err.message;
      if (generation === dialogGeneration && $("modal-update").open) {
        const base = state.updateDetail || synthesizeUpdateDetail(state.updateSummary);
        renderUpdateModal({ ...base, error: `Update check failed: ${msg}` });
      }
      toast(`Update check failed: ${msg}`, "error");
    } finally {
      state.updateChecking = false;
      const checkBtn = $("update-check-now-btn");
      checkBtn.disabled = false;
      checkBtn.removeAttribute("aria-busy");
      checkBtn.textContent = "Check now";
    }
  }

  function copyChip(value, displayLen = 12) {
    if (!value) return el("span", { text: "—" });
    return el("span", { class: "digest mono" }, shortHex(value, displayLen),
      el("button", {
        type: "button", class: "copy-btn", title: `Copy digest: ${value}`,
        "aria-label": `Copy release digest ${shortHex(value)}`,
        onclick: async (event) => {
          event.stopPropagation();
          try {
            await navigator.clipboard.writeText(value);
            toast("Digest copied", "success");
          } catch {
            toast(`Copy the digest manually: ${value}`, "error");
          }
        },
      }, icon("copy", 14))
    );
  }

  const runLabels = { done: "Completed", running: "Running", committing: "Committing",
    queued: "Queued", failed: "Failed", cancelled: "Cancelled" };

  function statePill(value) {
    const cls = Object.hasOwn(runLabels, value) ? value : "neutral";
    return el("span", { class: `pill pill-${cls}`, text: runLabels[value] || value });
  }

  function osPill(value) {
    return el("span", { class: "os-label", text: { windows: "Windows", linux: "Linux" }[value] || "Any OS" });
  }

  function actionPill(action) {
    const tone = {
      done: "done", allowed: "done", registered: "done", resume: "done", undrain: "done",
      claimed: "running", scheduled: "running", enqueued: "queued",
      committing: "committing", pause: "paused", drain: "paused", expired_queued: "paused",
      failed: "failed", revoked: "failed", expired_failed: "failed", job_deleted: "failed",
    }[action] || "neutral";
    return el("span", { class: `pill pill-${tone}`, text: action.replaceAll("_", " ") });
  }

  function askAction(title, message, submitLabel, weight = null) {
    const prompt = $("action-prompt");
    const edit = weight !== null;
    prompt.returnValue = "";
    $("prompt-title").textContent = title;
    $("prompt-desc").textContent = message;
    $("prompt-submit").textContent = submitLabel;
    $("prompt-submit").className = `btn ${edit ? "btn-primary" : "btn-destructive"}`;
    $("weight-field").hidden = !edit;
    $("weight-value").disabled = !edit;
    $("weight-value").value = weight ?? "";
    prompt.querySelector(".prompt-symbol").replaceChildren(icon(edit ? "sliders" : "alert", 22));
    prompt.classList.toggle("caution", !edit);
    return new Promise((resolve) => {
      prompt.addEventListener("close", () => {
        const accepted = prompt.returnValue === "confirm" && state.authenticated;
        resolve(edit ? (accepted ? $("weight-value").valueAsNumber : null) : accepted);
      }, { once: true });
      prompt.showModal();
      $(edit ? "weight-value" : "prompt-cancel").focus();
    });
  }

  function confirmAction(title, message, submitLabel) {
    return askAction(title, message, submitLabel);
  }

  function requestWeight(agentId, current) {
    return askAction("Edit dispatch weight", `Adjust how work is shared with ${agentId} in a weighted pool.`, "Save weight", current);
  }

  async function api(path, options = {}) {
    const method = options.method || "GET";
    const session = state.csrf;
    const headers = {};
    if (method !== "GET") {
      headers["Content-Type"] = "application/json";
      if (state.csrf) headers["X-PipeCraft-CSRF"] = state.csrf;
    }
    const response = await fetch(path, {
      method, headers, credentials: "same-origin",
      signal: AbortSignal.timeout(15000),
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
    if (response.status === 401 && path !== "/api/auth/login" && session === state.csrf) {
      setSignedOut("Your session expired. Sign in again to continue.");
      throw new Error("Session expired");
    }
    const data = await response.json();
    if (!response.ok) {
      const err = new Error(data.error || `HTTP ${response.status}`);
      err.detail = data.detail || "";
      err.payload = data;
      throw err;
    }
    return data;
  }

  function showToken(visible) {
    const button = $("show-token");
    $("login-token").type = visible ? "text" : "password";
    button.title = visible ? "Hide token" : "Show token";
    button.setAttribute("aria-label", button.title);
    button.replaceChildren(icon(visible ? "eye-off" : "eye"));
  }

  function showPassword(visible) {
    const button = $("show-password");
    $("login-password").type = visible ? "text" : "password";
    button.title = visible ? "Hide password" : "Show password";
    button.setAttribute("aria-label", button.title);
    button.replaceChildren(icon(visible ? "eye-off" : "eye"));
  }

  function setLoginMode(mode, focusInput = false) {
    state.loginMode = state.namedOnly || mode === "user" ? "user" : "token";
    const isUser = state.loginMode === "user";
    $("auth-tab-token").classList.toggle("active", !isUser);
    $("auth-tab-token").setAttribute("aria-pressed", String(!isUser));
    $("auth-tab-user").classList.toggle("active", isUser);
    $("auth-tab-user").setAttribute("aria-pressed", String(isUser));
    $("login-token-group").classList.toggle("hidden", isUser);
    $("login-user-group").classList.toggle("hidden", !isUser);
    $("login-token").disabled = isUser;
    $("login-token").required = !isUser;
    $("login-username").disabled = !isUser;
    $("login-username").required = isUser;
    $("login-password").disabled = !isUser;
    $("login-password").required = isUser;
    loginError();
    if (focusInput) $(isUser ? "login-username" : "login-token").focus({ preventScroll: true });
  }

  function loginError(message = "") {
    $("login-error").textContent = message;
    $("login-error").classList.toggle("hidden", !message);
  }

  function setSignedOut(error = "") {
    state.authenticated = false;
    state.syncing = false;
    state.user = null;
    state.studioConfig = null;
    state.configDraft = null;
    state.configDirty = false;
    state.loggingConfig = null;
    state.loggingDraft = null;
    state.loggingDirty = false;
    state.logs = [];
    state.logsMeta = null;
    state.eventsTab = "audit";
    state.updateSummary = null;
    state.updateDetail = null;
    state.updateChecking = false;
    renderUpdateNotification(null);
    $("update-check-now-btn").disabled = false;
    $("update-check-now-btn").removeAttribute("aria-busy");
    $("update-check-now-btn").textContent = "Check now";
    $("log-password").value = "";
    $("log-status-banner").classList.add("hidden");
    $("refresh-btn").removeAttribute("aria-busy");
    state.csrf = null;
    clearInterval(state.timer);
    refreshSequence++;
    closeModals();
    if ($("action-prompt").open) $("action-prompt").close("cancel");
    setMobileNav(false);
    $("app-shell").classList.add("hidden");
    $("app-shell").classList.remove("compact");
    $("starting").hidden = true;
    $("auth-screen").classList.remove("hidden");
    $("toast-container").replaceChildren();
    $("sync-error").classList.add("hidden");
    $("last-sync").textContent = "Syncing…";
    $("auto-refresh").checked = true;
    renderSyncStatus();
    state.overview = null;
    poolPage = 0;
    $("pool-search").value = "";
    lastRender = null;
    for (const id of ["nav-jobs-badge", "nav-artifacts-badge", "nav-runs-badge", "nav-agents-badge", "nav-schedules-badge", "nav-users-badge", "meta-policy", "meta-lease", "pool-count"]) {
      $(id).textContent = "–";
      $(id).removeAttribute("title");
    }
    for (const name of ["jobs", "artifacts", "runs", "agents", "schedules", "events", "logs", "users", "roles"]) {
      state[name] = [];
      $(`${name}-table-body`).replaceChildren();
    }
    $("cfg-contexts-list").replaceChildren();
    $("cfg-connections-list").replaceChildren();
    $("artifacts-tree").replaceChildren();
    artifactTreeState.collapsedProjects.clear();
    artifactTreeState.expandedVersions.clear();
    artifactTreeState.initialized = false;
    for (const id of ["kpi-grid", "pools-grid", "state-chart", "overview-events", "overview-runs-body", "enq-job", "sch-job"]) {
      $(id).replaceChildren();
    }
    for (const control of document.querySelectorAll(".records-toolbar :is(input, select)")) control.value = "";
    recordPages.forEach(page => {
      page.index = 0;
      page.sort.selectedIndex = 0;
      page.count.textContent = "";
      page.pager.hidden = true;
      page.clear.hidden = true;
    });
    document.querySelectorAll("form").forEach(form => form.reset());
    $("login-token").value = "";
    $("login-username").value = "";
    $("login-password").value = "";
    showToken(false);
    showPassword(false);
    setLoginMode("token", false);
    loginError(error);
    window.scrollTo(0, 0);
    $(state.namedOnly ? "login-username" : "login-token").focus({ preventScroll: true });
    document.title = "PipeCraft Control Center";
  }

  function syncPasswordPolicy(minLength) {
    const parsed = Number.isInteger(minLength) && minLength >= 1 && minLength <= 128
      ? minLength
      : (state.namedOnly ? 14 : 8);
    state.passwordMinLength = parsed;
    const hint = `At least ${parsed} characters`;
    for (const id of ["usr-password", "pw-new", "pw-confirm"]) {
      const input = $(id);
      if (!input) continue;
      input.minLength = parsed;
      input.setAttribute("minlength", String(parsed));
    }
    const usrPw = $("usr-password");
    if (usrPw) usrPw.placeholder = hint;
    const pwNew = $("pw-new");
    if (pwNew) pwNew.placeholder = hint;
    const usrHelp = $("usr-password-help");
    if (usrHelp) {
      usrHelp.textContent = parsed > 8
        ? `Production mode requires ${parsed}–128 characters. Stored hashed with PBKDF2-SHA256. Never returned by the API.`
        : `Use ${parsed}–128 characters. Stored hashed with PBKDF2-SHA256. Never returned by the API.`;
    }
    const pwHelp = $("pw-new-help");
    if (pwHelp) {
      pwHelp.textContent = parsed > 8
        ? `Production mode requires ${parsed}–128 characters.`
        : `Use ${parsed}–128 characters.`;
    }
  }

  function setSignedIn(session) {
    state.authenticated = true;
    state.csrf = session.csrf_token;
    state.allowDevTokens = Boolean(session.allow_dev_tokens);
    if (session.password_min_length !== undefined) syncPasswordPolicy(session.password_min_length);
    state.user = session.user || {
      kind: "operator",
      username: "operator",
      display_name: "Operator",
      role_id: "admin",
      role_name: "Administrator",
      permissions: [...state.allPermissions],
    };
    $("starting").hidden = true;
    $("login-token").value = "";
    $("login-password").value = "";
    showToken(false);
    showPassword(false);
    $("auth-screen").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    $("quick-enqueue-btn").disabled = true;
    $("ag-auth-token-opt").disabled = !state.allowDevTokens;
    $("account-name").textContent = state.user.display_name || state.user.username || "Operator";
    $("auth-mode").textContent = state.user.role_name || state.user.role_id || (state.allowDevTokens ? "Dev tokens on" : "mTLS enrollment");
    applyPermissions();
    setMobileNav(false);
    let target = viewFromHash();
    if (target === "users" && !hasPerm("users:manage")) target = "overview";
    if (target === "config" && !hasPerm("studio:sync_read")) target = "overview";
    if (target === "logging" && !hasPerm("logging:manage")) target = "overview";
    switchView(target, false);
    clearInterval(state.timer);
    state.timer = setInterval(poll, 3000);
  }

  function poll() {
    if (state.authenticated && !state.syncing && !document.hidden && $("auto-refresh").checked &&
        !document.querySelector('dialog[open], [aria-busy="true"]')) refreshAll(true);
  }

  function renderSyncStatus() {
    const stale = !$("sync-error").classList.contains("hidden");
    const live = $("auto-refresh").checked;
    $("live-control").classList.toggle("stale", stale);
    $("live-label").textContent = stale ? "Stale" : live ? "Live" : "Paused";
  }

  const activeRun = (run) => run.state === "running" || run.state === "committing";

  async function listRequest(view) {
    if (view === "runs") {
      const params = new URLSearchParams({ limit: 250 });
      const selected = $("runs-state-filter").value;
      if ($("runs-os-filter").value) params.set("os", $("runs-os-filter").value);
      if (selected === "active") {
        // The API accepts a single state. A worker can move from running to
        // committing between the two reads, so keep the newer state by ID.
        const running = await api(`/api/runs?${params}&state=running`);
        const committing = await api(`/api/runs?${params}&state=committing`);
        const byId = new Map([...running.runs, ...committing.runs].map(run => [run.run_id, run]));
        return { server_time: committing.server_time, runs: [...byId.values()].sort((a, b) => b.due - a.due).slice(0, 250) };
      }
      if (selected) params.set("state", selected);
      return api(`/api/runs?${params}`);
    }
    if (view === "events") {
      if (state.eventsTab === "logs") {
        const params = new URLSearchParams({ limit: 300 });
        if ($("logs-level-filter").value) params.set("level", $("logs-level-filter").value);
        if ($("logs-source-filter").value) params.set("source", $("logs-source-filter").value);
        if ($("logs-category-filter").value) params.set("category", $("logs-category-filter").value);
        if ($("logs-store-filter").value) params.set("store", $("logs-store-filter").value);
        return api(`/api/logs?${params}`);
      }
      const params = new URLSearchParams({ limit: 300 });
      if ($("events-action-filter").value) params.set("action", $("events-action-filter").value);
      return api(`/api/events?${params}`);
    }
    if (view === "users") {
      return api("/api/users");
    }
    if (view === "config") {
      return api("/api/studio/config");
    }
    if (view === "logging") {
      return api("/api/logging/config");
    }
    // Agents, schedules and jobs are already present in the overview snapshot.
    return null;
  }

  // Ignore late responses when a user changes views or filters during a request.
  let refreshSequence = 0;
  let lastRender = null;

  async function refreshAll(silent = false) {
    if (!state.authenticated) return;
    const seq = ++refreshSequence;
    const view = state.view;
    state.syncing = true;
    if (!silent) $("refresh-btn").setAttribute("aria-busy", "true");
    try {
      const [ov, list] = await Promise.all([api("/api/overview"), listRequest(view)]);
      if (seq !== refreshSequence || !state.authenticated) return;
      const summary = ov.summary;
      if (!summary || !Array.isArray(ov.jobs) || !Array.isArray(ov.agents) ||
          !Array.isArray(ov.schedules) ||
          (view === "runs" && (!list || !Array.isArray(list.runs))) ||
          (view === "events" && state.eventsTab !== "logs" && (!list || !Array.isArray(list.events))) ||
          (view === "events" && state.eventsTab === "logs" && (!list || !Array.isArray(list.logs))) ||
          (view === "users" && (!list || !Array.isArray(list.users) || !Array.isArray(list.roles))) ||
          (view === "config" && (!list || !list.shared)) ||
          (view === "logging" && (!list || !list.config))) {
        throw new Error("Invalid snapshot");
      }
      $("quick-enqueue-btn").disabled = false;
      state.overview = ov;
      for (const key of ["jobs", "artifacts", "agents", "schedules"]) state[key] = ov[key] || [];
      if (view === "runs") state.runs = list.runs;
      if (view === "events") {
        if (state.eventsTab === "logs") {
          state.logs = list.logs;
          state.logsMeta = list;
        } else {
          state.events = list.events;
        }
      }
      if (view === "users") {
        state.users = list.users;
        state.roles = list.roles;
        if (list.password_min_length !== undefined) syncPasswordPolicy(list.password_min_length);
        if (Array.isArray(list.permissions)) state.allPermissions = list.permissions;
      }
      if (view === "config") {
        state.studioConfig = list;
        if (!state.configDirty) {
          state.configDraft = cloneSharedConfig(list.shared?.config || {});
        }
      }
      if (view === "logging") {
        state.loggingConfig = list;
        if (!state.loggingDirty) {
          state.loggingDraft = cloneLoggingConfig(list.config);
        }
      }

      $("meta-lease").textContent = `${ov.lease_seconds}s`;
      $("meta-policy").textContent = ov.max_attempts;
      if (ov.updates !== undefined) renderUpdateNotification(ov.updates);
      for (const key of ["jobs", "artifacts", "runs", "agents", "schedules", "users"]) {
        const count = summary[`${key}_total`] ?? 0;
        const badge = $(`nav-${key}-badge`);
        badge.textContent = shortCount(count);
        badge.title = number(count);
      }
      const rows = view === "overview" ? [summary, ov.pools, ov.recent_events, ov.recent_runs]
        : view === "events" ? [state.eventsTab, state.eventsTab === "logs" ? state.logs : state.events, state.logsMeta?.fallback_used, state.logsMeta?.target_label]
        : view === "users" ? [state.users, state.roles, state.accessTab]
        : view === "config" ? [state.studioConfig, state.configDirty]
        : view === "logging" ? [state.loggingConfig, state.loggingDirty]
        : state[view];
      const expired = view === "artifacts" && ov.private_registry
        ? rows.map(r => r.expires <= ov.server_time) : null;
      const signature = JSON.stringify([view, rows, view === "runs" ? state.jobs : null, expired]);
      const now = list?.server_time ?? ov.server_time;
      if (!silent || lastRender !== signature) {
        const focusKey = document.activeElement?.dataset?.focusKey;
        const dialogOpen = Boolean(document.querySelector("dialog[open]"));
        if (view === "overview") renderOverview(ov);
        else if (view === "jobs") renderJobs();
        else if (view === "artifacts") renderArtifacts();
        else if (view === "runs") renderRuns(now);
        else if (view === "schedules") renderSchedules(now);
        else if (view === "agents") renderAgents();
        else if (view === "events") {
          if (state.eventsTab === "logs") renderLogs();
          else renderEvents();
        }
        else if (view === "users") { renderUsers(); renderRoles(); }
        else if (view === "config") renderStudioConfig(silent && state.configDirty);
        else if (view === "logging") renderLoggingConfig(silent && state.loggingDirty);
        lastRender = signature;
        if (focusKey && !dialogOpen && document.activeElement === document.body) {
          const button = document.querySelector(`[data-focus-key="${CSS.escape(focusKey)}"]`);
          (button || $("view-title")).focus({ preventScroll: true });
        }
      } else if (view === "runs" || view === "schedules") {
        // Avoid replacing links and controls on every tick for countdown text.
        $(`view-${view}`).querySelectorAll("[data-deadline]").forEach(node => {
          const remaining = fmtRelative(Number(node.dataset.deadline), now);
          node.textContent = view === "runs" ? `Lease ${remaining}` : remaining;
        });
      }
      $("last-sync").textContent = `Updated ${fmtTime(now).slice(11, 19)} UTC`;
      $(`view-${view}`).classList.remove("hidden");
      $("sync-error").classList.add("hidden");
    } catch (err) {
      if (seq !== refreshSequence || !state.authenticated) return;
      const message = lastRender ? "Refresh failed. Displayed data may be out of date." : "Could not load fresh data. Check your connection.";
      if (!lastRender) $(`view-${view}`).classList.add("hidden");
      $("sync-error").querySelector("span").textContent = message;
      $("sync-error").classList.remove("hidden");
      console.warn("Control Center refresh failed", err.message);
    } finally {
      if (seq === refreshSequence) {
        state.syncing = false;
        $("refresh-btn").removeAttribute("aria-busy");
        $("loading-view").classList.add("hidden");
        renderSyncStatus();
      }
    }
  }

  const narrow = matchMedia("(max-width: 900px)");

  function setMobileNav(open) {
    const mobile = narrow.matches;
    $("app-shell").classList.toggle("nav-open", mobile && open);
    $("main-area").inert = mobile && open;
    $("sidebar").inert = mobile && !open;
    if (mobile && open) {
      $("sidebar").setAttribute("role", "dialog");
      $("sidebar").setAttribute("aria-modal", "true");
      $("nav-close").focus();
    } else {
      $("sidebar").removeAttribute("role");
      $("sidebar").removeAttribute("aria-modal");
    }
    const expanded = mobile ? open : !$("app-shell").classList.contains("compact");
    $("nav-toggle").setAttribute("aria-expanded", String(expanded));
    $("nav-toggle").title = expanded ? "Collapse navigation" : "Open navigation";
  }

  function viewFromHash() {
    const name = location.hash.slice(1);
    return Object.hasOwn(VIEW_META, name) ? name : "overview";
  }

  function switchView(name, push = true) {
    if (!state.authenticated || !Object.hasOwn(VIEW_META, name)) return;
    if (name === "users" && !hasPerm("users:manage")) name = "overview";
    if (name === "config" && !hasPerm("studio:sync_read")) name = "overview";
    if (name === "logging" && !hasPerm("logging:manage")) name = "overview";
    $("toast-container").replaceChildren();
    if (push && name !== viewFromHash()) history.pushState(null, "", `#${name}`);
    setMobileNav(false);
    if ($("action-prompt").open) $("action-prompt").close("cancel");
    closeModals();
    state.view = name;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      const active = btn.dataset.view === name;
      btn.classList.toggle("active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
    document.querySelectorAll(".view").forEach((sec) => sec.classList.toggle("hidden", sec.id !== `view-${name}`));
    const [crumb, title, sub] = VIEW_META[name];
    document.title = `${crumb} · PipeCraft Control Center`;
    $("current-view").textContent = crumb;
    $("view-title").textContent = title;
    const secondary = ["jobs", "agents", "schedules"].includes(name);
    $("quick-enqueue-btn").classList.toggle("btn-primary", !secondary);
    $("quick-enqueue-btn").classList.toggle("btn-secondary", secondary);
    $("view-subtitle").textContent = sub;
    $("view-title").focus({ preventScroll: true });
    document.querySelector(".content").scrollTop = 0;
    window.scrollTo(0, 0);
    lastRender = null;
    $("loading-view").classList.remove("hidden");
    refreshAll();
  }

  const number = (value) => value.toLocaleString();
  const compact = new Intl.NumberFormat("en", { notation: "compact", maximumSignificantDigits: 3 });
  const shortCount = (value) => value < 10000 ? number(value) : compact.format(value);
  const strategies = { least_loaded: "Least loaded", weighted: "Weighted", round_robin: "Round robin", fifo: "FIFO" };

  function goToRecords(view, status = "") {
    const toolbar = $(`view-${view}`).querySelector(".records-toolbar");
    toolbar.querySelectorAll("select, input").forEach((field) => { field.value = ""; });
    if (view === "runs") $("runs-state-filter").value = status;
    if (view === "agents") $("agents-health-filter").value = status;
    const page = recordPages.get(view);
    if (page) {
      page.index = 0;
      page.sort.selectedIndex = 0;
    }
    switchView(view);
  }

  function renderMetrics(summary) {
    const r = summary.runs_by_state;
    function metric(name, symbol, tone, value, suffix, note, view, status = "") {
      const wide = number(value).length + suffix.length > 8;
      return el("button", { class: `panel metric ${tone}${wide ? " wide" : ""}`, type: "button", "data-focus-key": `metric-${tone}`,
        onclick: () => goToRecords(view, status) },
        el("span", { class: "metric-label" }, name),
        el("span", { class: "metric-icon" }, icon(symbol, 20)),
        el("span", { class: "metric-figure" }, number(value), suffix ? el("small", { text: suffix }) : null),
        el("span", { class: "metric-note", text: note }));
    }
    const agentsNote = (summary.fleet_cpu_pct !== null && summary.fleet_cpu_pct !== undefined) ||
      (summary.fleet_ram_pct !== null && summary.fleet_ram_pct !== undefined)
      ? [
          summary.fleet_cpu_pct !== null && summary.fleet_cpu_pct !== undefined ? `CPU ${fmtPct(summary.fleet_cpu_pct)}` : null,
          summary.fleet_ram_pct !== null && summary.fleet_ram_pct !== undefined ? `RAM ${fmtPct(summary.fleet_ram_pct)}` : null,
          summary.agents_draining > 0 ? `${summary.agents_draining} draining` : null,
        ].filter(Boolean).join(" · ")
      : `${summary.agents_enabled} enabled · ${summary.agents_draining} draining`;
    $("kpi-grid").replaceChildren(
      metric("Agents online", "server", "blue", summary.agents_online, `/ ${number(summary.agents_enabled)}`,
        agentsNote, "agents", "online"),
      metric("Active runs", "activity", "violet", r.running + r.committing, "",
        `${number(r.running)} running · ${number(r.committing)} committing`, "runs", "active"),
      metric("Queued runs", "clock", "amber", r.queued, "",
        `${number(summary.schedules_enabled)} active schedule${summary.schedules_enabled === 1 ? "" : "s"}`, "runs", "queued"),
      metric("Completed runs", "check", "green", r.done, "",
        `${number(r.failed)} failed · ${number(r.cancelled)} cancelled`, "runs", "done")
    );
  }

  function overviewEmpty(symbol, title, hint) {
    return el("div", { class: "overview-empty" }, icon(symbol, 26), el("strong", { text: title }), el("span", { text: hint }));
  }

  function poolRow(pool, index, expanded) {
    const detailsId = `workers-${index}`;
    const show = expanded.has(pool.scope);
    const summary = el("button", {
      type: "button", class: "pool-summary", "aria-controls": detailsId, "aria-expanded": show,
      "data-focus-key": `pool-${pool.scope}`,
      onclick: () => {
        const open = summary.getAttribute("aria-expanded") === "true";
        summary.setAttribute("aria-expanded", String(!open));
        const detail = $(detailsId);
        if (!open && !detail.childElementCount) renderWorkers(detail, pool);
        detail.hidden = open;
      },
    },
      icon("right", 15),
      el("span", { class: "pool-name" }, el("strong", { text: pool.pool, title: pool.pool }),
        el("span", { text: `${pool.tenant} / ${pool.environment}` })),
      el("span", { class: "pool-online" },
        el("span", { class: "sr-only", text: "Online agents " }),
        el("span", { text: `${pool.online} / ${pool.enabled}` }),
        el("progress", { value: pool.online, max: Math.max(pool.enabled, 1), "aria-hidden": "true",
          class: pool.online === pool.enabled ? "full" : "part" })),
      el("span", { class: "pool-policy" }, el("span", { class: "sr-only", text: "Policy " }), strategies[pool.strategy] || pool.strategy),
      el("span", { class: "pool-queue" }, el("span", { class: "sr-only", text: "Queued " }), number(pool.queued_runs))
    );
    const configure = el("button", {
      class: "btn-icon pool-config", type: "button", title: "Configure load balancing",
      "aria-label": `Configure load balancing for ${pool.scope}`, "data-focus-key": `config-${pool.scope}`,
      onclick: () => openPoolLbModal(pool),
    }, icon("sliders", 17));
    const detail = el("div", { class: "pool-detail", id: detailsId });
    detail.hidden = !show;
    if (show) renderWorkers(detail, pool);
    return el("div", { class: "pool-row", "data-scope": pool.scope },
      el("div", { class: "pool-line" }, summary, configure), detail);
  }

  function renderWorkers(detail, pool) {
    const max = pool.workers.reduce((highest, worker) => Math.max(highest, worker.dispatched_count), 1);
    detail.replaceChildren(
      el("div", { class: "pool-facts" },
        `${pool.total} enrolled · ${pool.windows} Windows · ${pool.linux} Linux · ${pool.busy} busy · ${pool.draining} draining`,
        el("span", { text: `Grace ${pool.grace_seconds}s · Bindings: ${pool.bindings.join(", ") || "None"}` })),
      el("h3", { text: "Dispatches by worker" }),
      ...pool.workers.map((worker) => {
        const status = !worker.enabled ? "Revoked" : worker.draining ? "Draining" : worker.online ? "Online" : "Offline";
        const metricsText = formatWorkerMetricsSummary(worker.metrics);
        return el("div", { class: "worker-row" },
          el("span", { class: "mono", text: worker.agent }),
          el("span", { text: `${status} · ${worker.weight}×` }),
          el("progress", { max, value: worker.dispatched_count, "aria-hidden": "true" }),
          el("span", { text: number(worker.dispatched_count) }),
          metricsText
            ? el("span", {
                class: `worker-metrics mono${worker.online ? "" : " stale"}`,
                text: worker.online ? metricsText : `${metricsText} · stale`,
              })
            : null);
      }));
  }

  let poolPage = 0;
  const poolsPerPage = 5;

  function renderPools(pools) {
    const box = $("pools-grid");
    const search = $("pool-search");
    if (pools.length <= poolsPerPage) search.value = "";
    $("pool-controls").hidden = pools.length <= poolsPerPage;
    $("pool-count").textContent = number(pools.length);
    if (!pools.length) {
      box.replaceChildren(overviewEmpty("server", "No worker pools", "Enroll your first agent to create a pool."));
      return;
    }
    const q = search.value.trim().toLowerCase();
    const matches = !q ? pools : pools.filter(p => p.scope.includes(q) || p.workers.some(worker => worker.agent.includes(q)));
    const last = Math.max(0, Math.ceil(matches.length / poolsPerPage) - 1);
    poolPage = Math.max(0, Math.min(poolPage, last));
    const start = poolPage * poolsPerPage;
    const slice = matches.slice(start, start + poolsPerPage);
    const range = slice.length ? `${start + 1}–${start + slice.length} of ${matches.length}` : "0 pools";
    if ($("pool-range").textContent !== range) $("pool-range").textContent = range;
    $("pool-previous").disabled = poolPage === 0;
    $("pool-next").disabled = poolPage === last;
    if (!matches.length) {
      box.replaceChildren(overviewEmpty("search", "No matching pools", "Try a pool name, tenant, environment or agent ID."));
      return;
    }
    const expanded = new Set([...box.querySelectorAll('[aria-expanded="true"]')].map(button => button.closest(".pool-row").dataset.scope));
    const header = el("div", { class: "pool-columns", "aria-hidden": "true" },
      ...["Pool / scope", "Online", "Load balancing", "Queued"].map(text => el("span", { text })));
    box.replaceChildren(header, ...slice.map((pool, i) => poolRow(pool, i, expanded)));
  }

  function renderDistribution(summary) {
    const chart = $("state-chart");
    const total = summary.runs_total;
    const ring = svgElement("svg", { viewBox: "0 0 124 124", "aria-hidden": "true" });
    const segment = { cx: 62, cy: 62, r: 53, fill: "none", "stroke-width": 12, pathLength: 100 };
    ring.append(svgElement("circle", { ...segment, class: "ring-track" }));
    const legend = el("div", { class: "chart-legend" });
    let offset = 0;
    for (const [key, label] of Object.entries(runLabels)) {
      const count = summary.runs_by_state[key];
      const pct = total ? count / total * 100 : 0;
      const proportion = pct > 0 && pct < 0.1 ? "<0.1%" : `${Number(pct.toFixed(1))}%`;
      if (count > 0) {
        const gap = pct === 100 ? 0 : Math.min(pct * .15, .55);
        ring.append(svgElement("circle", { ...segment, class: `segment ${key}`, transform: "rotate(-90 62 62)",
          "stroke-dasharray": `${pct - gap} ${100 - pct + gap}`, "stroke-dashoffset": -offset }));
        offset += pct;
      }
      const item = el("button", { class: `legend-item ${key}`, type: "button", "data-focus-key": `legend-${key}`,
        title: `${label} · ${number(count)} · ${proportion} of all runs`, "aria-label": `Show ${number(count)} ${label.toLowerCase()} runs, ${proportion} of all runs`,
        onclick: () => goToRecords("runs", key) },
        el("span", { class: "swatch" }), label, el("strong", { text: shortCount(count) }));
      legend.append(item);
    }
    chart.replaceChildren(el("div", { class: "ring" }, ring,
      el("div", { class: "ring-caption", title: `${number(total)} total runs` },
        el("strong", { "aria-hidden": "true", text: shortCount(total) }),
        el("span", { class: "sr-only", text: number(total) }), "Total runs")), legend);
  }

  function renderRecent(runs) {
    const body = $("overview-runs-body");
    if (!runs.length) {
      body.replaceChildren(el("tr", {}, el("td", { colspan: 4 },
        overviewEmpty("play", "No runs yet", "Enqueue a run to track its progress here."))));
      return;
    }
    body.replaceChildren(...runs.slice(0, 8).map(run => {
      const link = recordRunLink(run.run_id);
      link.dataset.focusKey = `recent-${run.run_id}`;
      const time = fmtTime(run.due);
      return el("tr", { class: "clickable", onclick: (event) => {
        if (!event.target.closest("button") && !window.getSelection()?.toString()) link.click();
      } },
        el("td", {}, link),
        el("td", {}, statePill(run.state)),
        el("td", { class: "recent-owner", text: run.owner || "Unassigned" }),
        el("td", { class: "recent-due" }, el("time", { title: time, datetime: new Date(run.due * 1000).toISOString() },
          time.slice(11, 19), el("small", { text: time.slice(0, 10) }))));
    }));
  }

  function renderActivity(events) {
    const feed = $("overview-events");
    if (!events.length) {
      feed.replaceChildren(el("li", {}, overviewEmpty("events", "No activity yet", "Operator actions and run updates appear here.")));
      return;
    }
    const actions = {
      done: ["Run completed", "check", "green"], enqueued: ["Run queued", "clock", "amber"],
      claimed: ["Run claimed", "play", "blue"], failed: ["Run failed", "alert", "red"],
      cancelled: ["Run cancelled", "x", "gray"], committing: ["Run committing", "layers", "violet"],
      allowed: ["Agent authorized", "server", "blue"], registered: ["Agent registered", "server", "green"],
      revoked: ["Agent revoked", "server", "red"], drain: ["Drain started", "server", "amber"],
      undrain: ["Drain stopped", "server", "green"], scheduled: ["Schedule created", "calendar", "blue"],
      resume: ["Schedule resumed", "calendar", "green"], pause: ["Schedule paused", "calendar", "amber"],
      job_registered: ["Job registered", "box", "blue"], job_deleted: ["Job deleted", "box", "red"],
      pool_policy: ["Pool policy updated", "sliders", "gray"], weight_updated: ["Weight updated", "sliders", "gray"],
      expired_queued: ["Expired run requeued", "clock", "amber"], expired_failed: ["Expired run failed", "alert", "red"],
      user_created: ["User created", "users", "blue"], user_updated: ["User updated", "users", "gray"],
      user_deleted: ["User deleted", "users", "red"], user_login: ["User signed in", "user", "green"],
      role_created: ["Role created", "shield", "blue"], role_updated: ["Role updated", "shield", "gray"],
      role_deleted: ["Role deleted", "shield", "red"], studio_config_updated: ["Studio config updated", "settings", "blue"],
      log_config_updated: ["Log config updated", "database", "blue"], log_db_migrated: ["Log DB migrated", "database", "green"],
      logs_purged: ["Logs purged", "trash", "amber"],
    };
    feed.replaceChildren(...events.slice(0, 7).map(event => {
      const [label, symbol, tone] = actions[event.action] || [event.action.replaceAll("_", " "), "events", "gray"];
      const id = event.run_id || event.agent || event.schedule_id;
      const subject = event.run_id && event.agent ? `${id} · ${event.agent}` : id;
      const time = fmtTime(event.at);
      const open = event.run_id ? () => openRunDrawer(event.run_id) : () => goToRecords("events");
      return el("li", {}, el("button", { class: "activity-item", type: "button", onclick: open, "data-focus-key": `audit-${event.seq}` },
        el("span", { class: `activity-icon ${tone}` }, icon(symbol, 15)),
        el("span", { class: "activity-detail" }, el("strong", { text: label }), el("span", { text: subject || `Event #${event.seq}` })),
        el("time", { title: time, datetime: new Date(event.at * 1000).toISOString(), "aria-label": time, text: time.slice(11, 19) })));
    }));
  }

  function renderOverview(ov) {
    renderMetrics(ov.summary);
    renderPools(ov.pools);
    renderDistribution(ov.summary);
    renderRecent(ov.recent_runs);
    renderActivity(ov.recent_events);
  }

  function jobByDigest(digest) {
    return state.jobs.find((j) => j.digest === digest) || null;
  }

  function suggestRunId(jobId) {
    const now = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    const stamp = `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}-${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}`;
    const base = (jobId?.startsWith("sched_") ? `run-${jobId}` : jobId || "run").slice(0, 46);
    return `${base}-${stamp}`;
  }

  function populateJobSelectors() {
    for (const selId of ["enq-job", "sch-job"]) {
      const sel = $(selId);
      if (!sel) continue;
      const prev = sel.value;
      const opts = [
        ...state.jobs.map((j) =>
          el("option", {
            value: j.job_id,
            text: `${j.name} (${j.job_id})`,
          })
        ),
        el("option", { value: "", text: "Custom release digest…" }),
      ];
      sel.replaceChildren(...opts);
      if (state.jobs.some((j) => j.job_id === prev)) {
        sel.value = prev;
      } else if (prev === "" && sel.dataset.touched === "1") {
        sel.value = "";
      } else if (state.jobs.length > 0) {
        sel.value = state.jobs[0].job_id;
      }
    }
  }

  function applySelectedJob(prefix, jobId, { updateRunId = false } = {}) {
    const job = state.jobs.find((j) => j.job_id === jobId);
    if (!job) return;
    $(`${prefix}-digest`).value = job.digest;
    $(`${prefix}-tenant`).value = job.tenant;
    $(`${prefix}-env`).value = job.environment;
    $(`${prefix}-pool`).value = job.pool;
    $(`${prefix}-binding`).value = job.binding;
    $(`${prefix}-os`).value = job.os;
    if (updateRunId) {
      const ridInput = $("enq-run-id");
      if (!ridInput.value.trim() || ridInput.dataset.auto === "1") {
        ridInput.value = suggestRunId(job.job_id);
        ridInput.dataset.auto = "1";
      }
    }
  }

  // Keep search, pagination and live refresh on the same set of filters.
  const recordPages = new Map();
  const rowsPerPage = 25;
  const compareLabels = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  const byField = key => (a, b) => compareLabels.compare(a[key] ?? "", b[key] ?? "");
  const byScope = (a, b) => compareLabels.compare(recordScope(a), recordScope(b));
  // Sorting applies to the loaded snapshot, before paging. The first option
  // keeps the server's stable ordering for records with the same timestamp.
  const ordering = {
    artifacts: [["Newest"], ["Runtime", byField("runtime")], ["Project A–Z", (a, b) => compareLabels.compare(a.name ?? a.release_id ?? a.digest ?? "", b.name ?? b.release_id ?? b.digest ?? "")]],
    jobs: [["Name A–Z"], ["Job ID", byField("job_id")], ["Scope", byScope], ["Newest", (a, b) => b.created_at - a.created_at]],
    runs: [["Latest due"], ["Earliest due", (a, b) => a.due - b.due], ["State", byField("state")], ["Owner", byField("owner")], ["Run ID", byField("run_id")]],
    schedules: [["Schedule ID"], ["Next due", (a, b) => a.next_due - b.next_due], ["Shortest interval", (a, b) => a.every_seconds - b.every_seconds], ["Scope", byScope]],
    agents: [
      ["Agent ID"],
      ["Health", (a, b) => compareLabels.compare(agentHealth(a)[1], agentHealth(b)[1])],
      ["Most dispatches", (a, b) => b.dispatched_count - a.dispatched_count],
      ["Highest CPU", (a, b) => (b.metrics?.cpu_pct ?? -1) - (a.metrics?.cpu_pct ?? -1)],
      ["Highest RAM", (a, b) => (b.metrics?.ram_pct ?? -1) - (a.metrics?.ram_pct ?? -1)],
      ["Highest load", (a, b) => (b.metrics?.load_1m ?? -1) - (a.metrics?.load_1m ?? -1)],
      ["Scope", byScope],
    ],
    events: [["Newest"], ["Oldest", (a, b) => a.seq - b.seq], ["Action", byField("action")], ["Agent", byField("agent")]],
    logs: [["Newest"], ["Oldest", (a, b) => (a.at_ms - b.at_ms) || (a.id - b.id)], ["Level", byField("level")], ["Category", byField("category")], ["Action", byField("action")], ["Actor", byField("actor")]],
    users: [["Username"], ["Display name", byField("display_name")], ["Role", byField("role_name")], ["Last login", (a, b) => (b.last_login || 0) - (a.last_login || 0)]],
    roles: [["System first"], ["Name A–Z", byField("name")], ["Most users", (a, b) => b.user_count - a.user_count]],
  };

  function recordControls(view) {
    const section = view === "users" ? $("access-users-panel")
      : view === "roles" ? $("access-roles-panel")
      : view === "logs" ? $("events-logs-panel")
      : view === "events" ? $("events-audit-panel")
      : $(`view-${view}`);
    const search = $(`${view}-search`);
    const selects = [...section.querySelectorAll(".records-toolbar select")];
    const count = el("span", { role: "status", "aria-atomic": "true" });
    const page = { index: 0, search, selects, count };
    const redraw = () => search.dispatchEvent(new Event("input"));
    page.sort = el("select", {
      class: "record-sort", "aria-label": `Sort loaded ${view}`,
      onchange: () => { page.index = 0; redraw(); },
    }, ...ordering[view].map(([name]) => el("option", { text: name })));
    page.clear = el("button", {
      type: "button", class: "btn btn-link btn-xs", text: "Clear filters",
      onclick: () => {
        const reload = (view === "runs" || view === "events") && selects.some((s) => s.value);
        search.value = "";
        selects.forEach((s) => { s.value = ""; });
        search.focus();
        redraw();
        if (reload) refreshAll();
      },
    });
    const pageButton = (label, delta) => el("button", {
      type: "button", class: "btn btn-secondary btn-xs", text: label,
      "aria-label": `${label} page of ${view}`,
      onclick: (e) => {
        page.index += delta;
        redraw();
        // Keep keyboard focus in the pager when reaching either end.
        if (e.currentTarget.disabled) (delta > 0 ? page.previous : page.next).focus();
      },
    });
    page.previous = pageButton("Previous", -1);
    page.next = pageButton("Next", 1);
    page.pager = el("div", { class: "records-pager" }, page.previous, page.next);
    section.querySelector(".records-toolbar").after(
      el("div", { class: "records-summary" }, count, page.clear,
        el("label", { class: "sort-field" }, "Sort by", page.sort), page.pager)
    );
    recordPages.set(view, page);
    return page;
  }

  function renderRecords(view, filtered, emptyTitle, emptyHint, renderRow) {
    const page = recordPages.get(view) || recordControls(view);
    const compare = ordering[view][page.sort.selectedIndex][1];
    if (compare) filtered.sort(compare);
    const filters = [page.search.value.trim(), ...page.selects.map((s) => s.value)];
    const signature = JSON.stringify(filters);
    const active = filters.some(Boolean);
    if (signature !== page.signature) {
      page.signature = signature;
      page.index = 0;
    }
    const n = filtered.length;
    const total = state[view].length;
    const limited = (view === "runs" && total >= 250) || ((view === "events" || view === "logs") && total >= 300);
    const lastPage = Math.max(0, Math.ceil(n / rowsPerPage) - 1);
    page.index = Math.min(page.index, lastPage);
    const start = page.index * rowsPerPage;
    const end = Math.min(start + rowsPerPage, n);
    const range = lastPage ? `${start + 1}–${end} of ` : "";
    const noun = n === 1 ? view.slice(0, -1) : view;
    const context = total > n ? ` · ${total} loaded` : limited ? " loaded" : "";
    const summary = `${range}${n} ${noun}${context}`;
    if (page.count.textContent !== summary) page.count.textContent = summary;
    page.clear.hidden = !active;
    page.pager.hidden = !lastPage;
    page.previous.disabled = page.index === 0;
    page.next.disabled = page.index === lastPage;

    const body = $(`${view}-table-body`);
    const headers = [...body.closest("table").tHead.rows[0].cells];
    if (!n) {
      body.replaceChildren(el("tr", {}, el("td", { class: "empty-cell", colspan: headers.length },
        el("div", { class: "records-empty" },
          icon(active ? "search" : view, 24),
          el("strong", { text: active ? `No matching ${view}` : emptyTitle }),
          el("span", { text: active ? "Try a different search or clear the filters." : emptyHint })
        )
      )));
      return;
    }

    body.replaceChildren(...filtered.slice(start, end).map((item) => {
      const row = renderRow(item);
      // Use the same headings as labels when the table stacks on small screens.
      headers.forEach((header, i) => {
        const cell = row.cells[i];
        cell.dataset.label = header.textContent;
        // An active run link can appear or disappear between polls. Keep action keys independent of it.
        cell.querySelectorAll("button").forEach((button, j) => {
          button.dataset.focusKey = `${view}-${row.dataset.rowKey}-${i}-${j}`;
        });
      });
      return row;
    }));
  }

  function recordMatches(query, ...parts) {
    if (!query) return true;
    const text = parts.join(" ").toLowerCase();
    return text.includes(query) || text.replaceAll("/", " ").includes(query);
  }

  function recordScope(item) {
    return `${item.tenant}/${item.environment}/${item.pool}`;
  }

  function recordTarget(item) {
    return el("div", { class: "record-target" }, osPill(item.os), el("span", { class: "mono", text: item.binding }));
  }

  function recordNote(text, deadline) {
    return el("div", { class: "record-note", text, "data-deadline": deadline });
  }

  function recordActions(...buttons) {
    return el("td", { class: "col-actions" }, el("div", { class: "record-buttons" }, ...buttons));
  }

  function recordRunLink(runId) {
    return el("button", {
      type: "button", class: "record-link mono", text: runId,
      "aria-label": `Inspect run ${runId}`, onclick: () => openRunDrawer(runId),
    });
  }

  async function updateRecord(button, url, message, body = {}) {
    const session = state.csrf;
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    try {
      const result = await api(url, { method: "POST", body });
      if (!state.authenticated || session !== state.csrf) return;
      if (url.endsWith("/cancel") && result.state !== "cancelled") {
        toast(`Run ${result.run_id} is now ${result.state}. Cancellation no longer applies.`, "info");
      } else {
        toast(message, "success");
      }
      await refreshAll();
    } catch (err) {
      if (state.authenticated && session === state.csrf) toast(`Could not complete the action. ${err.message}`, "error");
    } finally {
      button.disabled = false;
      button.removeAttribute("aria-busy");
    }
  }

  function renderJobs() {
    const q = $("jobs-search").value.trim().toLowerCase();
    const filtered = state.jobs.filter((j) => recordMatches(q, j.name, j.job_id, j.description, recordScope(j), j.digest, j.os, j.binding));
    renderRecords("jobs", filtered, "No jobs registered", "Register a signed release to run it now or set a schedule.", (j) =>
      el("tr", { "data-row-key": j.job_id },
        el("td", {}, el("strong", { text: j.name }), el("div", { class: "record-note mono", text: j.job_id }),
          j.description ? recordNote(j.description) : null),
        el("td", { class: "mono", text: recordScope(j) }),
        el("td", {}, recordTarget(j)),
        el("td", {}, copyChip(j.digest, 12)),
        recordActions(
          el("button", {
            type: "button", class: "btn btn-secondary btn-xs", text: "Run",
            "aria-label": `Run ${j.name}`, onclick: () => openEnqueueModal(j.job_id),
          }),
          el("button", {
            type: "button", class: "btn btn-secondary btn-xs", text: "Schedule",
            "aria-label": `Schedule ${j.name}`, onclick: () => openScheduleModal(j.job_id),
          }),
          el("button", {
            type: "button", class: "btn btn-xs record-delete", title: "Delete job",
            "aria-label": `Delete job ${j.name}`,
            onclick: async (e) => {
              const button = e.currentTarget;
              if (await confirmAction("Delete job", `Remove “${j.name}” (${j.job_id}) from the catalog? Existing runs are unaffected.`, "Delete job")) {
                await updateRecord(button, `/api/jobs/${encodeURIComponent(j.job_id)}/delete`, `Removed job ${j.name}`);
              }
            },
          }, icon("trash", 16))
        )
      )
    );
  }

  function openEnqueueForArtifact(artifact) {
    openEnqueueModal();
    const job = jobByDigest(artifact.digest);
    const select = $("enq-job");
    select.dataset.touched = "1";
    if (job) {
      select.value = job.job_id;
      applySelectedJob("enq", job.job_id, { updateRunId: false });
    } else {
      select.value = "";
      $("enq-digest").value = artifact.digest;
    }
    const base = [artifact.project_folder || job?.job_id || "job", artifact.version_folder || "run"]
      .filter(Boolean)
      .join("-")
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, "-")
      .replace(/^-+/, "") || "run";
    const ridInput = $("enq-run-id");
    ridInput.value = suggestRunId(base);
    ridInput.dataset.auto = "1";
  }

  function groupArtifactsByProject(items) {
    const map = new Map();
    for (const a of items) {
      const folder = a.project_folder || "";
      const key = folder || (a.name || a.digest.slice(0, 12)).toLowerCase();
      let proj = map.get(key);
      if (!proj) {
        proj = {
          key,
          name: a.name || folder || a.digest.slice(0, 12),
          folder: folder || key,
          runtimes: new Set(),
          latestAt: 0,
          versions: [],
        };
        map.set(key, proj);
      }
      if (a.runtime) proj.runtimes.add(a.runtime);
      if ((a.created_at || 0) >= proj.latestAt) {
        proj.latestAt = a.created_at || 0;
        if (a.name) proj.name = a.name;
      }
      proj.versions.push(a);
    }
    const projects = [...map.values()];
    for (const proj of projects) {
      proj.versions.sort((a, b) => {
        if ((b.created_at || 0) !== (a.created_at || 0)) return (b.created_at || 0) - (a.created_at || 0);
        return compareLabels.compare(b.version || b.version_folder || "", a.version || a.version_folder || "");
      });
    }
    return projects;
  }

  function renderArtifacts() {
    const q = $("artifacts-search").value.trim().toLowerCase();
    const tableWrap = $("artifacts-table-wrap");
    const treeEl = $("artifacts-tree");
    const expandAllBtn = $("artifacts-expand-all");
    if (state.overview?.private_registry) {
      tableWrap.classList.remove("hidden");
      treeEl.classList.add("hidden");
      expandAllBtn.classList.add("hidden");
      const filtered = state.artifacts.filter(a =>
        recordMatches(q, a.release_id, a.digest, a.runtime, a.binding, recordScope(a)));
      renderRecords("artifacts", filtered, "No releases registered",
        "Publish a signed deployment from private CI to register its digest.", a => {
          const status = !a.enabled ? "Revoked" : a.expires <= state.overview.server_time ? "Expired" : "Active";
          const rowKey = [recordScope(a), a.binding, a.digest].join("/");
          return el("tr", { "data-row-key": rowKey },
            el("td", {}, el("strong", { text: a.release_id }),
              el("div", { class: "record-note" }, copyChip(a.digest, 12))),
            el("td", {}, el("span", { class: "pill pill-running", text: a.runtime })),
            el("td", { class: "mono" }, recordScope(a), recordNote(a.binding)),
            el("td", {}, el("span", { class: "pill " + (status === "Active" ? "pill-enabled" : "pill-neutral"), text: status }),
              recordNote("Expires " + fmtTime(a.expires))),
            el("td", { class: "mono", text: fmtTime(a.registered_at) }),
            recordActions(
              status === "Active" && hasPerm("jobs:write") ? el("button", {
                type: "button", class: "btn btn-secondary btn-xs", text: "Register job",
                onclick: () => {
                  openModal("job");
                  $("job-id").value = $("job-name").value = a.release_id;
                  $("job-digest").value = a.digest;
                  $("job-tenant").value = a.tenant;
                  $("job-env").value = a.environment;
                  $("job-pool").value = a.pool;
                  $("job-binding").value = a.binding;
                },
              }) : null,
              status === "Active" && hasPerm("jobs:write") ? el("button", {
                type: "button", class: "btn btn-xs record-delete", text: "Revoke",
                "aria-label": `Revoke release ${a.release_id}`,
                onclick: async (e) => {
                  const button = e.currentTarget;
                  if (await confirmAction(
                    "Revoke release",
                    `Revoke “${a.release_id}” (${a.binding}) in ${recordScope(a)}? Queued runs will stop claiming it and ungranted runs will be blocked.`,
                    "Revoke release"
                  )) {
                    await updateRecord(button, "/api/releases/revoke", `Revoked release ${a.release_id}`, {
                      tenant: a.tenant,
                      environment: a.environment,
                      pool: a.pool,
                      binding: a.binding,
                      release_id: a.release_id,
                    });
                  }
                },
              }) : null
            )
          );
        });
      return;
    }

    tableWrap.classList.add("hidden");
    treeEl.classList.remove("hidden");
    const page = recordPages.get("artifacts") || recordControls("artifacts");
    const filtered = state.artifacts.filter((a) =>
      recordMatches(
        q,
        a.name,
        a.version,
        a.project_folder,
        a.version_folder,
        a.folder_path,
        a.digest,
        a.runtime,
        a.output,
        ...(a.inputs || []),
        ...(a.db_bindings || [])
      )
    );
    const projects = groupArtifactsByProject(filtered);
    const sortIdx = page.sort.selectedIndex;
    if (sortIdx === 1) {
      projects.sort((a, b) => compareLabels.compare([...a.runtimes].sort().join(","), [...b.runtimes].sort().join(",")) || (b.latestAt - a.latestAt));
    } else if (sortIdx === 2) {
      projects.sort((a, b) => compareLabels.compare(a.name, b.name) || (b.latestAt - a.latestAt));
    } else {
      projects.sort((a, b) => (b.latestAt - a.latestAt) || compareLabels.compare(a.name, b.name));
    }

    if (state.artifacts.length > 0 && !artifactTreeState.initialized) {
      artifactTreeState.initialized = true;
      for (const proj of projects.slice(0, 3)) {
        if (proj.versions.length > 0) artifactTreeState.expandedVersions.add(proj.versions[0].digest);
      }
    }

    const total = state.artifacts.length;
    const pNoun = projects.length === 1 ? "project" : "projects";
    const vNoun = filtered.length === 1 ? "version" : "versions";
    const extra = q && total > filtered.length ? ` · ${total} loaded` : "";
    const summary = `${projects.length} ${pNoun} · ${filtered.length} ${vNoun}${extra}`;
    if (page.count.textContent !== summary) page.count.textContent = summary;
    page.clear.hidden = !q;
    page.pager.hidden = true;

    const allExpanded = projects.length > 0 && projects.every((p) =>
      !artifactTreeState.collapsedProjects.has(p.key) &&
      p.versions.every((v) => artifactTreeState.expandedVersions.has(v.digest))
    );
    expandAllBtn.classList.toggle("hidden", projects.length === 0);
    expandAllBtn.textContent = allExpanded ? "Collapse all" : "Expand all";
    expandAllBtn.dataset.allExpanded = String(allExpanded);

    if (!projects.length) {
      treeEl.replaceChildren(
        el("div", { class: "records-empty" },
          icon(q ? "search" : "folder", 24),
          el("strong", { text: q ? "No matching artifact folders" : "No artifacts pushed yet" }),
          el("span", { text: q ? "Try a different search or clear the filters." : "Publish a signed flow from PipeCraft Studio to create project and version folders here." })
        )
      );
      return;
    }

    const updateExpandAllLabel = () => {
      const nowAllExpanded = projects.every((p) =>
        !artifactTreeState.collapsedProjects.has(p.key) &&
        p.versions.every((v) => artifactTreeState.expandedVersions.has(v.digest))
      );
      expandAllBtn.textContent = nowAllExpanded ? "Collapse all" : "Expand all";
      expandAllBtn.dataset.allExpanded = String(nowAllExpanded);
    };

    const projectNodes = projects.map((proj, pIdx) => {
      const projOpen = !artifactTreeState.collapsedProjects.has(proj.key);
      const versionsId = `art-proj-${pIdx}`;
      const projFolderIcon = el("span", { class: "artifact-folder-icon" }, icon(projOpen ? "folder-open" : "folder", 18));
      const versionsBox = el("div", { class: "artifact-versions", id: versionsId });
      versionsBox.hidden = !projOpen;

      const projHead = el("button", {
        type: "button",
        class: "artifact-project-head",
        "aria-expanded": String(projOpen),
        "aria-controls": versionsId,
        onclick: () => {
          const isOpen = projHead.getAttribute("aria-expanded") === "true";
          const nextOpen = !isOpen;
          if (nextOpen) artifactTreeState.collapsedProjects.delete(proj.key);
          else artifactTreeState.collapsedProjects.add(proj.key);
          projHead.setAttribute("aria-expanded", String(nextOpen));
          versionsBox.hidden = !nextOpen;
          projFolderIcon.replaceChildren(icon(nextOpen ? "folder-open" : "folder", 18));
          updateExpandAllLabel();
        },
      },
        icon("right", 16),
        projFolderIcon,
        el("span", { class: "artifact-project-title" },
          el("strong", { text: proj.name }),
          el("span", { class: "artifact-path mono", text: `artifacts/${proj.folder}/` })
        ),
        el("span", { class: "artifact-project-meta" },
          ...[...proj.runtimes].sort().map((rt) =>
            el("span", { class: `pill ${rt === "db-v1" ? "pill-paused" : "pill-running"}`, text: rt })
          ),
          el("span", { class: "counter", text: `${proj.versions.length} ${proj.versions.length === 1 ? "version" : "versions"}` }),
          el("time", { class: "artifact-time mono", datetime: new Date(proj.latestAt * 1000).toISOString(), text: fmtTime(proj.latestAt) })
        )
      );

      for (let vIdx = 0; vIdx < proj.versions.length; vIdx++) {
        const a = proj.versions[vIdx];
        const verOpen = artifactTreeState.expandedVersions.has(a.digest);
        const filesId = `art-ver-${pIdx}-${vIdx}`;
        const verLabel = a.version || a.version_folder || "unversioned";
        const folderPath = a.folder_path || `${proj.folder}/${a.version_folder || "unversioned"}`;
        const refsLabel = a.runtime === "db-v1"
          ? `Bindings: ${(a.db_bindings || []).map((b) => `db:${b}`).join(", ") || "none"}`
          : `Inputs: ${(a.inputs || []).join(", ") || "built-in"}`;
        const verFolderIcon = el("span", { class: "artifact-folder-icon version" }, icon(verOpen ? "folder-open" : "folder", 16));
        const filesPanel = el("div", { class: "artifact-files", id: filesId });
        filesPanel.hidden = !verOpen;

        const fileRow = (fname, desc, download) => el("div", { class: "artifact-file-row" },
          icon(download ? "file" : "lock", 16),
          el("div", { class: "artifact-file-info" },
            el("span", { class: "mono artifact-file-name", text: fname }),
            el("span", { class: "artifact-file-desc", text: desc })
          ),
          download
            ? el("a", {
                class: "btn btn-secondary btn-xs",
                href: `/api/artifacts/${encodeURIComponent(a.digest)}/${fname}`,
                download: fname,
                text: "Download",
              })
            : el("span", { class: "pill pill-neutral", text: "Protected (agents only)" })
        );

        filesPanel.append(
          el("div", { class: "artifact-meta-bar" },
            el("span", { class: "mono", text: `artifacts/${folderPath}/` }),
            el("span", { text: refsLabel }),
            a.output ? el("span", { class: "mono", text: `out: ${a.output}` }) : null,
            el("span", { text: fmtBytes(a.size_bytes) })
          ),
          el("div", { class: "artifact-file-list" },
            fileRow("project.flow.json", "Portable flow definition", true),
            fileRow("release.json", "Signed release manifest", true),
            a.has_approval ? fileRow("approval.json", "Signed deployment approval", true) : null,
            a.has_connections ? fileRow("connections.json", "Bundled DB connection credentials (0600)", false) : null
          )
        );

        const verHead = el("button", {
          type: "button",
          class: "artifact-version-head",
          "aria-expanded": String(verOpen),
          "aria-controls": filesId,
          onclick: () => {
            const isOpen = verHead.getAttribute("aria-expanded") === "true";
            const nextOpen = !isOpen;
            if (nextOpen) artifactTreeState.expandedVersions.add(a.digest);
            else artifactTreeState.expandedVersions.delete(a.digest);
            verHead.setAttribute("aria-expanded", String(nextOpen));
            filesPanel.hidden = !nextOpen;
            verFolderIcon.replaceChildren(icon(nextOpen ? "folder-open" : "folder", 16));
            updateExpandAllLabel();
          },
        },
          icon("right", 15),
          verFolderIcon,
          el("span", { class: "artifact-version-name" },
            el("strong", { text: verLabel }),
            el("span", { class: "artifact-path mono", text: folderPath })
          ),
          el("span", { class: "artifact-version-badges" },
            el("span", { class: `pill ${a.runtime === "db-v1" ? "pill-paused" : "pill-running"}`, text: a.runtime }),
            el("span", { class: `pill ${a.has_approval ? "pill-enabled" : "pill-neutral"}`, text: a.has_approval ? "Approved" : "Unsigned" }),
            a.has_connections ? el("span", { class: "pill pill-queued", text: "Bundled DB creds" }) : null
          ),
          el("time", { class: "artifact-time mono", datetime: new Date((a.created_at || 0) * 1000).toISOString(), text: fmtTime(a.created_at) })
        );

        const verRow = el("div", { class: "artifact-version-row" },
          verHead,
          el("div", { class: "artifact-version-tools" },
            copyChip(a.digest, 12),
            el("button", {
              type: "button",
              class: "btn btn-secondary btn-xs",
              text: "Run",
              "aria-label": `Run ${proj.name} ${verLabel}`,
              onclick: () => openEnqueueForArtifact(a),
            })
          )
        );

        versionsBox.append(el("div", { class: "artifact-version", "data-digest": a.digest }, verRow, filesPanel));
      }

      return el("section", { class: "artifact-project", "data-project": proj.key }, projHead, versionsBox);
    });

    treeEl.replaceChildren(...projectNodes);
  }

  const ERROR_CODE_DESCRIPTIONS = {
    invalid_release: "The release bundle could not be verified or fetched by the worker.",
    invalid_input: "One or more job inputs were missing or invalid.",
    missing_connection: "A required database connection profile was missing or invalid.",
    validation_error: "Execution or output validation failed before publication.",
    runner_error: "The execution worker failed to launch or exited unexpectedly.",
    timeout: "The run exceeded the worker execution timeout.",
    storage_error: "The worker encountered a local storage or acknowledgement error.",
    unsupported: "The worker does not support this runtime or configuration.",
    lease_expired: "The worker lease expired before completion.",
  };

  function renderRuns(serverTime) {
    const q = $("runs-search").value.trim().toLowerCase();
    const st = $("runs-state-filter").value;
    const os = $("runs-os-filter").value;
    const filtered = state.runs.filter((r) =>
      (st === "active" ? activeRun(r) : !st || r.state === st) && (!os || r.os === os) &&
      (!q || recordMatches(q, r.run_id, r.owner, r.digest, recordScope(r), r.code, r.error_message, r.binding, r.schedule_id, jobByDigest(r.digest)?.name))
    );
    renderRecords("runs", filtered, "No runs yet", "Enqueue a run to start tracking its progress.", (r) => {
      const canCancel = r.state === "queued" || r.state === "running";
      const job = jobByDigest(r.digest);
      const codeNote = r.code ? recordNote(r.code) : null;
      if (codeNote && r.error_message) codeNote.title = r.error_message;
      return el("tr", {
        class: "clickable", "data-row-key": r.run_id,
        onclick: (e) => {
          if (e.target.closest("button") || window.getSelection()?.toString()) return;
          openRunDrawer(r.run_id);
        },
      },
        el("td", {}, recordRunLink(r.run_id), job ? recordNote(job.name) : null, copyChip(r.digest, 10)),
        el("td", {}, statePill(r.state), codeNote),
        el("td", {}, el("div", { class: "mono", text: recordScope(r) }), recordTarget(r),
          r.runtime === "db-v1" ? el("div", { class: "record-note" }, el("span", { class: "pill pill-paused", text: "db-v1" })) : null),
        el("td", {}, el("div", { class: "mono", text: r.owner || "Unassigned" }), recordNote(`Attempt ${r.attempt}`)),
        el("td", {}, el("div", { class: "mono", text: fmtTime(r.due) }),
          r.expires ? recordNote(`Lease ${fmtRelative(r.expires, serverTime)}`, r.expires) : null),
        recordActions(canCancel ? el("button", {
          type: "button", class: "btn btn-danger btn-xs", text: "Cancel", "aria-label": `Cancel run ${r.run_id}`,
          onclick: async (e) => {
            const button = e.currentTarget;
            if (await confirmAction("Cancel run", `Cancel run “${r.run_id}”? This cannot be undone.`, "Cancel run")) {
              await updateRecord(button, `/api/runs/${encodeURIComponent(r.run_id)}/cancel`, `Cancelled run ${r.run_id}`);
            }
          },
        }) : el("button", {
          type: "button", class: "btn btn-link btn-xs", text: "Details", "aria-label": `Details for run ${r.run_id}`,
          onclick: () => openRunDrawer(r.run_id),
        }))
      );
    });
  }

  function renderSchedules(serverTime) {
    const q = $("schedules-search").value.trim().toLowerCase();
    const status = $("schedules-status-filter").value;
    const filtered = state.schedules.filter((s) =>
      (!status || status === (s.enabled ? "enabled" : "paused")) &&
      recordMatches(q, s.schedule_id, recordScope(s), s.digest, s.os, s.binding)
    );
    renderRecords("schedules", filtered, "No schedules configured", "Create a schedule to run a release at a recurring interval.", (s) => {
      const action = s.enabled ? "pause" : "resume";
      const label = s.enabled ? "Pause" : "Resume";
      return el("tr", { "data-row-key": s.schedule_id },
        el("td", {}, el("div", { class: "record-primary mono", text: s.schedule_id }), copyChip(s.digest, 10)),
        el("td", {}, el("span", { class: `pill ${s.enabled ? "pill-enabled" : "pill-paused"}`, text: s.enabled ? "Enabled" : "Paused" })),
        el("td", {}, el("div", { class: "mono", text: recordScope(s) }), recordTarget(s)),
        el("td", { text: fmtInterval(s.every_seconds) }),
        el("td", {}, el("div", { class: "mono", text: fmtTime(s.next_due) }),
          s.enabled ? recordNote(fmtRelative(s.next_due, serverTime), s.next_due) : null),
        recordActions(el("button", {
          type: "button", class: `btn btn-xs ${s.enabled ? "btn-secondary" : "btn-primary"}`,
          text: label, "aria-label": `${label} schedule ${s.schedule_id}`,
          onclick: async (event) => {
            const button = event.currentTarget;
            if (!s.enabled && s.next_due < state.overview.server_time &&
                !await confirmAction("Resume overdue schedule",
                  `Resuming “${s.schedule_id}” queues missed runs in order, starting from ${fmtTime(s.next_due)}.`, "Resume schedule")) return;
            await updateRecord(button, `/api/schedules/${encodeURIComponent(s.schedule_id)}/${action}`, `${label}d schedule ${s.schedule_id}`);
          },
        }))
      );
    });
  }

  function agentHealth(a) {
    if (!a.enabled) return ["revoked", "Revoked", "pill-revoked"];
    if (a.draining) return ["draining", "Draining", "pill-paused"];
    if (a.online) return ["online", "Online", "pill-enabled"];
    if (!a.runtime) return ["awaiting", "Awaiting poll", "pill-queued"];
    return ["offline", "Offline", "pill-neutral"];
  }

  function renderAgents() {
    const q = $("agents-search").value.trim().toLowerCase();
    const os = $("agents-os-filter").value;
    const health = $("agents-health-filter").value;
    const filtered = state.agents.filter((a) =>
      (!os || a.os === os) && (health === "online" ? a.online : !health || agentHealth(a)[0] === health) &&
      recordMatches(q, a.agent, recordScope(a), a.os, a.binding, a.runtime, ...(a.runtimes || []), a.arch, a.active_run?.run_id)
    );
    renderRecords("agents", filtered, "No agents enrolled", "Enroll a Windows or Linux worker to start accepting runs.", (a) => {
      const [, label, tone] = agentHealth(a);
      const base = `/api/agents/${encodeURIComponent(a.agent)}`;
      const drainLabel = a.draining ? "Undrain" : "Drain";
      return el("tr", { "data-row-key": a.agent },
        el("td", {}, el("div", { class: "record-primary mono", text: a.agent }),
          el("span", { class: `pill ${tone}`, text: label }),
          a.enabled && a.draining ? recordNote(a.online ? "Online" : "Offline") : null),
        el("td", {}, el("div", { class: "mono", text: recordScope(a) }),
          a.os ? el("div", { class: "record-target" }, osPill(a.os), a.arch) : recordNote("OS pending")),
        el("td", {}, el("div", { class: "mono", text: a.runtimes?.length ? a.runtimes.join(", ") : (a.runtime || "Pending") }),
          recordNote(`${a.binding || "—"} · ${a.auth === "cert" ? "mTLS" : "Token"}`)),
        renderAgentResourcesCell(a),
        el("td", {},
          el("button", {
            type: "button", class: "btn btn-secondary btn-xs", text: `Weight ${a.weight}×`,
            "aria-label": `Edit weight for ${a.agent}, currently ${a.weight}×`,
            onclick: async (e) => {
              const button = e.currentTarget;
              const weight = await requestWeight(a.agent, a.weight);
              if (weight !== null && weight !== a.weight) {
                await updateRecord(button, `${base}/weight`, `Updated ${a.agent} weight to ${weight}×`, { weight });
              }
            },
          }),
          recordNote(`${a.dispatched_count} sent · ${a.done_count || 0} done`)),
        el("td", {}, a.active_run ? recordRunLink(a.active_run.run_id) : "Idle",
          a.active_run ? recordNote(a.active_run.state) : null),
        recordActions(
          el("button", {
            type: "button", class: `btn btn-xs ${a.draining ? "btn-primary" : "btn-secondary"}`,
            text: drainLabel, "aria-label": `${drainLabel} agent ${a.agent}`, disabled: a.enabled ? null : "disabled",
            onclick: (e) => updateRecord(e.currentTarget, `${base}/${a.draining ? "undrain" : "drain"}`,
              `${a.draining ? "Resumed" : "Draining"} agent ${a.agent}`),
          }),
          el("button", {
            type: "button", class: "btn btn-secondary btn-xs", text: a.enabled ? "Rotate" : "Re-enable",
            "aria-label": a.enabled ? `Rotate credentials for ${a.agent}` : `Re-enable agent ${a.agent}`,
            onclick: () => openEnrollModal(a),
          }),
          el("button", {
            type: "button", class: "btn btn-danger btn-xs", text: "Revoke",
            "aria-label": `Revoke agent ${a.agent}`, disabled: a.enabled ? null : "disabled",
            onclick: async (e) => {
              const button = e.currentTarget;
              if (await confirmAction("Revoke agent", `Revoke “${a.agent}”? Live renewals and claims will be blocked immediately.`, "Revoke agent")) {
                await updateRecord(button, `${base}/revoke`, `Revoked agent ${a.agent}`);
              }
            },
          })
        )
      );
    });
  }

  function renderEvents() {
    const action = $("events-action-filter").value;
    const q = $("events-search").value.trim().toLowerCase();
    const filtered = state.events.filter((ev) => (!action || ev.action === action) &&
      recordMatches(q, ev.seq, ev.run_id, ev.agent, ev.schedule_id, ev.action, ev.action.replaceAll("_", " ")));
    $("export-events-btn").disabled = !state.events.length;
    $("events-export-label").textContent = q ? `Export all ${state.events.length} as JSON` : "Export JSON";
    renderRecords("events", filtered, "No audit events", "Changes to jobs, agents and runs will appear here.", (ev) =>
      el("tr", { "data-row-key": ev.seq },
        el("td", { class: "mono", text: ev.seq }),
        el("td", { class: "mono", text: fmtTime(ev.at) }),
        el("td", {}, actionPill(ev.action)),
        el("td", {}, ev.run_id ? recordRunLink(ev.run_id) : "—"),
        el("td", { class: "mono", text: ev.agent || "—" }),
        el("td", { class: "mono", text: ev.attempt ?? "—" }),
        el("td", { class: "mono", text: ev.schedule_id || "—" })
      )
    );
  }

  function setEventsTab(tab) {
    state.eventsTab = tab === "logs" ? "logs" : "audit";
    const isLogs = state.eventsTab === "logs";
    $("events-tab-audit").classList.toggle("active", !isLogs);
    $("events-tab-audit").setAttribute("aria-pressed", String(!isLogs));
    $("events-tab-logs").classList.toggle("active", isLogs);
    $("events-tab-logs").setAttribute("aria-pressed", String(isLogs));
    $("events-audit-panel").classList.toggle("hidden", isLogs);
    $("events-logs-panel").classList.toggle("hidden", !isLogs);
    lastRender = null;
    refreshAll();
  }

  function levelPill(level) {
    const tone = level === "error" ? "pill-failed" : level === "warn" ? "pill-queued" : "pill-running";
    const text = level === "warn" ? "Warn" : level === "error" ? "Error" : "Info";
    return el("span", { class: `pill ${tone}`, text });
  }

  function openLogDetailModal(entry) {
    closeModals();
    $("log-detail-subtitle").textContent = `${fmtTime(entry.at)} · ${entry.source} · ${entry.category}`;
    const facts = [
      ["Level", entry.level],
      ["Action", entry.action],
      ["Actor", entry.actor ? `${entry.actor}${entry.actor_role ? " (" + entry.actor_role + ")" : ""}` : "—"],
      ["Client IP", entry.client_ip || "—"],
      ["HTTP", entry.method ? `${entry.method} ${entry.path || ""}${entry.status_code != null ? " -> " + entry.status_code : ""}${entry.duration_ms != null ? " (" + entry.duration_ms + " ms)" : ""}` : "—"],
      ["Run ID", entry.run_id || "—"],
      ["Agent", entry.agent || "—"],
      ["Schedule", entry.schedule_id || "—"],
      ["Resource", entry.resource || "—"],
      ["Error code", entry.error_code || "—"],
      ["Message", entry.message || "—"],
    ];
    let prettyDetails = "";
    if (entry.details_json) {
      try {
        prettyDetails = JSON.stringify(JSON.parse(entry.details_json), null, 2);
      } catch {
        prettyDetails = String(entry.details_json);
      }
    }
    const children = [
      el("dl", { class: "run-facts" }, ...facts.map(([k, v]) =>
        el("div", {}, el("dt", { text: k }), el("dd", { class: "mono", text: v }))
      )),
    ];
    if (prettyDetails) {
      children.push(
        el("div", { class: "log-detail-extra" },
          el("h3", { text: "Structured details" }),
          el("pre", { class: "log-detail-pre mono", text: prettyDetails })
        )
      );
    }
    $("log-detail-body").replaceChildren(...children);
    showOperationDialog($("modal-log-detail"), $("modal-log-detail").querySelector("[data-close-modal]"));
  }

  function renderLogs() {
    const q = $("logs-search").value.trim().toLowerCase();
    const lvl = $("logs-level-filter").value;
    const src = $("logs-source-filter").value;
    const cat = $("logs-category-filter").value;
    const meta = state.logsMeta;
    const backendNames = { sqlite: "SQLite (DB Lite)", postgresql: "PostgreSQL", mysql: "MySQL", sqlserver: "SQL Server" };
    if (meta) {
      const pill = $("logs-store-pill");
      pill.textContent = meta.fallback_used ? "Using control ledger" : (backendNames[meta.backend] || meta.backend);
      pill.className = `pill ${meta.fallback_used ? "pill-queued" : "pill-enabled"}`;
      $("logs-store-label").textContent = meta.target_label || "Active database";
      $("logs-fallback-banner").classList.toggle("hidden", !meta.fallback_used);
    }
    const filtered = state.logs.filter((entry) =>
      (!lvl || entry.level === lvl) &&
      (!src || entry.source === src) &&
      (!cat || entry.category === cat) &&
      recordMatches(q, entry.action, entry.message, entry.actor, entry.path, entry.run_id, entry.agent, entry.resource, entry.error_code, entry.category, entry.source)
    );
    $("export-logs-btn").disabled = !state.logs.length;
    $("logs-export-label").textContent = q ? `Export all ${state.logs.length} as JSON` : "Export JSON";
    renderRecords("logs", filtered, "No activity logs yet", "Actions, API calls, auth events, and errors will appear here.", (entry) => {
      const target = entry.method
        ? `${entry.method} ${entry.path || ""}${entry.status_code != null ? " · " + entry.status_code : ""}`
        : (entry.run_id || entry.agent || entry.schedule_id || entry.resource || "—");
      const subTarget = entry.duration_ms != null ? `${entry.duration_ms} ms` : (entry.error_code || null);
      return el("tr", {
        class: "clickable",
        "data-row-key": `${entry.id}-${entry.at_ms}`,
        onclick: (e) => {
          if (e.target.closest("button") || window.getSelection()?.toString()) return;
          openLogDetailModal(entry);
        },
      },
        el("td", { class: "mono", text: fmtTime(entry.at) }),
        el("td", {}, levelPill(entry.level)),
        el("td", {}, el("div", { class: "mono", text: entry.category }), recordNote(entry.source)),
        el("td", {},
          el("div", { class: "record-primary mono", text: entry.action }),
          entry.message ? recordNote(entry.message) : null
        ),
        el("td", {},
          el("div", { class: "mono", text: entry.actor || "—" }),
          entry.actor_role ? recordNote(entry.actor_role) : null
        ),
        el("td", {},
          el("div", { class: "mono", text: target }),
          subTarget ? recordNote(subTarget) : null
        )
      );
    });
  }

  // ------------------------------------------------------------------
  // Database logging configuration (Admin only)
  // ------------------------------------------------------------------

  function cloneLoggingConfig(raw) {
    const src = raw && typeof raw === "object" ? raw : {};
    return {
      enabled: src.enabled !== false,
      log_everything: src.log_everything !== false,
      backend: src.backend || "sqlite",
      sqlite_path: src.sqlite_path || "",
      host: src.host || "",
      port: Number.isInteger(src.port) ? src.port : 5432,
      database: src.database || "",
      schema: src.schema !== undefined ? src.schema : "public",
      table: src.table || "activity_logs",
      username: src.username || "",
      password_env: src.password_env || "",
      ssl_mode: src.ssl_mode || "prefer",
      odbc_driver: src.odbc_driver || "ODBC Driver 18 for SQL Server",
      connect_timeout: Number.isInteger(src.connect_timeout) ? src.connect_timeout : 5,
      auto_create_table: src.auto_create_table !== false,
      fallback_to_local: src.fallback_to_local !== false,
      retention_days: Number.isInteger(src.retention_days) ? src.retention_days : 90,
      log_auth: src.log_auth !== false,
      log_operations: src.log_operations !== false,
      log_api_requests: src.log_api_requests !== false,
      log_agent_traffic: src.log_agent_traffic !== false,
      log_errors: src.log_errors !== false,
      log_read_polls: Boolean(src.log_read_polls),
      has_password: Boolean(src.has_password),
      password_source: src.password_source || "none",
      target_label: src.target_label || "",
      uses_builtin_ledger: src.uses_builtin_ledger !== false,
    };
  }

  function showLogBanner(message, kind = "info") {
    const banner = $("log-status-banner");
    const text = $("log-status-banner-text");
    if (!message) {
      banner.classList.add("hidden");
      return;
    }
    banner.classList.remove("hidden", "log-banner-ok", "log-banner-err");
    if (kind === "ok") banner.classList.add("log-banner-ok");
    else if (kind === "err") banner.classList.add("log-banner-err");
    text.textContent = message;
  }

  function syncLogBackendFields() {
    const backend = $("log-backend").value;
    const isSqlite = backend === "sqlite";
    $("log-sqlite-fields").classList.toggle("hidden", !isSqlite);
    $("log-ext-fields").classList.toggle("hidden", isSqlite);
    $("log-schema-wrap").classList.toggle("hidden", backend === "mysql");
    $("log-odbc-driver-wrap").classList.toggle("hidden", backend !== "sqlserver");
    const drivers = state.loggingConfig?.status?.drivers || {};
    const builtinPg = isSqlite && state.loggingConfig?.private_registry && !$("log-sqlite-path").value.trim();
    const drv = drivers[builtinPg ? "postgresql" : backend] || { available: isSqlite, driver: isSqlite ? "sqlite3" : null, install_hint: "" };
    const badge = $("log-driver-badge");
    badge.textContent = drv.available ? `Ready · ${drv.driver}` : "Driver missing";
    badge.className = `pill ${drv.available ? "pill-enabled" : "pill-failed"}`;
    $("log-driver-hint").textContent = drv.available
      ? `Driver ready (${drv.driver}).${backend !== "sqlite" ? " In Docker, localhost resolves to host.docker.internal when enabled." : ""}`
      : `Driver not installed. ${drv.install_hint || ""}`;
  }

  function readLoggingDraftFromForm() {
    const backend = $("log-backend").value;
    const defaultPort = backend === "mysql" ? 3306 : backend === "sqlserver" ? 1433 : 5432;
    const portVal = Number.parseInt($("log-port").value, 10);
    const timeoutVal = Number.parseInt($("log-timeout").value, 10);
    const retentionVal = Number.parseInt($("log-retention-days").value, 10);
    const payload = {
      enabled: $("log-enabled").checked,
      log_everything: $("log-everything").checked,
      backend,
      sqlite_path: $("log-sqlite-path").value.trim(),
      host: $("log-host").value.trim(),
      port: Number.isInteger(portVal) ? portVal : defaultPort,
      database: $("log-database").value.trim(),
      schema: $("log-schema").value.trim(),
      table: $("log-table").value.trim() || "activity_logs",
      username: $("log-username").value.trim(),
      password_env: $("log-password-env").value.trim(),
      ssl_mode: $("log-ssl-mode").value,
      odbc_driver: $("log-odbc-driver").value.trim() || "ODBC Driver 18 for SQL Server",
      connect_timeout: Number.isInteger(timeoutVal) ? timeoutVal : 5,
      auto_create_table: $("log-auto-create").checked,
      fallback_to_local: $("log-fallback").checked,
      retention_days: Number.isInteger(retentionVal) ? retentionVal : 90,
      log_auth: $("log-cat-auth").checked,
      log_operations: $("log-cat-ops").checked,
      log_api_requests: $("log-cat-api").checked,
      log_agent_traffic: $("log-cat-agent").checked,
      log_errors: $("log-cat-errors").checked,
      log_read_polls: $("log-cat-polls").checked,
    };
    const pw = $("log-password").value;
    if ($("log-clear-password").checked) payload.clear_password = true;
    else if (pw) payload.password = pw;
    return payload;
  }

  function renderLoggingConfig(skipInputs = false) {
    const snap = state.loggingConfig;
    if (!snap) return;
    const saved = snap.config || {};
    const status = snap.status || {};
    const backendNames = { sqlite: "SQLite (DB Lite)", postgresql: "PostgreSQL", mysql: "MySQL", sqlserver: "SQL Server" };
    $("log-version-label").textContent = `Database logging · v${snap.version || 0}${state.loggingDirty ? " (unsaved edits)" : ""}`;
    const pill = $("log-active-pill");
    pill.textContent = (snap.private_registry && saved.uses_builtin_ledger)
      ? "PostgreSQL" : (backendNames[saved.backend] || saved.backend || "Control ledger");
    pill.className = `pill ${!saved.enabled ? "pill-neutral" : status.healthy === false ? "pill-queued" : "pill-enabled"}`;
    $("log-updated-label").textContent = snap.updated_at
      ? `Last saved ${fmtTime(snap.updated_at)} by ${snap.updated_by || "unknown"}`
      : (snap.default_is_sqlite ? "Using built-in SQLite (DB Lite) default" : "Using built-in ledger default");
    $("log-migrate-btn").disabled = Boolean(saved.uses_builtin_ledger);

    if (!state.loggingDraft) state.loggingDraft = cloneLoggingConfig(saved);
    const d = state.loggingDraft;
    if (!skipInputs) {
      $("log-enabled").checked = Boolean(d.enabled);
      $("log-everything").checked = Boolean(d.log_everything);
      $("log-cat-auth").checked = Boolean(d.log_auth);
      $("log-cat-ops").checked = Boolean(d.log_operations);
      $("log-cat-api").checked = Boolean(d.log_api_requests);
      $("log-cat-agent").checked = Boolean(d.log_agent_traffic);
      $("log-cat-errors").checked = Boolean(d.log_errors);
      $("log-cat-polls").checked = Boolean(d.log_read_polls);
      $("log-retention-days").value = String(d.retention_days ?? 90);
      $("log-backend").value = d.backend || "sqlite";
      $("log-sqlite-path").value = d.sqlite_path || "";
      $("log-host").value = d.host || "";
      $("log-port").value = String(d.port || 5432);
      $("log-database").value = d.database || "";
      $("log-schema").value = d.schema || "";
      $("log-table").value = d.table || "activity_logs";
      $("log-username").value = d.username || "";
      $("log-password-env").value = d.password_env || "";
      $("log-ssl-mode").value = d.ssl_mode || "prefer";
      $("log-odbc-driver").value = d.odbc_driver || "ODBC Driver 18 for SQL Server";
      $("log-timeout").value = String(d.connect_timeout || 5);
      $("log-auto-create").checked = Boolean(d.auto_create_table);
      $("log-fallback").checked = Boolean(d.fallback_to_local);
      $("log-clear-password").checked = false;
      $("log-pw-status").textContent = saved.password_source === "env"
        ? `(using env: ${saved.password_env})`
        : saved.has_password ? "(saved — leave blank to keep)" : "(optional)";
      $("log-clear-password-wrap").classList.toggle("hidden", !saved.has_password);
    }
    syncLogBackendFields();

    $("log-diag-target").textContent = saved.target_label || "–";
    const healthEl = $("log-diag-health");
    healthEl.replaceChildren(el("span", {
      class: `pill ${!saved.enabled ? "pill-neutral" : status.healthy ? "pill-enabled" : "pill-failed"}`,
      text: !saved.enabled ? "Disabled" : status.healthy ? "Healthy" : "Degraded",
    }));
    $("log-diag-active-count").textContent = status.active_count != null ? number(status.active_count) : "Unavailable";
    $("log-diag-local-count").textContent = status.local_count != null ? number(status.local_count) : "–";
    $("log-diag-fallback-count").textContent = number(status.fallback_count || 0);
    $("log-diag-last-write").textContent = status.last_write_at ? fmtTime(status.last_write_at) : "Never";
    $("log-diag-last-error").textContent = status.last_error
      ? `${status.last_error}${status.last_error_at ? " (" + fmtTime(status.last_error_at) + ")" : ""}`
      : "None";
    if (!state.loggingDirty && status.last_error && !saved.uses_builtin_ledger) {
      showLogBanner(`External log database error: ${status.last_error}`, "err");
    }
  }

  // ------------------------------------------------------------------
  // Users, roles & Studio configuration sync
  // ------------------------------------------------------------------

  function setAccessTab(tab) {
    state.accessTab = tab === "roles" ? "roles" : "users";
    const isRoles = state.accessTab === "roles";
    $("access-tab-users").classList.toggle("active", !isRoles);
    $("access-tab-users").setAttribute("aria-pressed", String(!isRoles));
    $("access-tab-roles").classList.toggle("active", isRoles);
    $("access-tab-roles").setAttribute("aria-pressed", String(isRoles));
    $("access-users-panel").classList.toggle("hidden", isRoles);
    $("access-roles-panel").classList.toggle("hidden", !isRoles);
    if (isRoles) renderRoles();
    else renderUsers();
  }

  function populateRoleSelectors() {
    const filterSel = $("users-role-filter");
    const prevFilter = filterSel.value;
    filterSel.replaceChildren(
      el("option", { value: "", text: "All roles" }),
      ...state.roles.map((r) => el("option", { value: r.role_id, text: r.name }))
    );
    if (state.roles.some((r) => r.role_id === prevFilter)) filterSel.value = prevFilter;

    const formSel = $("usr-role");
    if ($("modal-user").open && formSel.options.length > 0) return;
    const prevRole = formSel.value;
    formSel.replaceChildren(
      ...state.roles.map((r) => el("option", { value: r.role_id, text: `${r.name} (${r.role_id})` }))
    );
    if (state.roles.some((r) => r.role_id === prevRole)) formSel.value = prevRole;
    else if (state.roles.some((r) => r.role_id === "developer")) formSel.value = "developer";
  }

  function renderUsers() {
    populateRoleSelectors();
    const q = $("users-search").value.trim().toLowerCase();
    const roleFilter = $("users-role-filter").value;
    const statusFilter = $("users-status-filter").value;
    const filtered = state.users.filter((u) =>
      (!roleFilter || u.role_id === roleFilter) &&
      (!statusFilter || (statusFilter === "enabled" ? u.enabled : !u.enabled)) &&
      recordMatches(q, u.username, u.display_name, u.email, u.role_id, u.role_name, recordScope(u), u.binding)
    );
    renderRecords("users", filtered, "No user accounts yet", "Create a user account to let teammates sign in to Control Center and PipeCraft Studio.", (u) => {
      const isSelf = state.user?.username === u.username;
      return el("tr", { "data-row-key": u.username },
        el("td", {},
          el("strong", { text: u.display_name || u.username }),
          el("div", { class: "record-note mono", text: u.username }),
          u.email ? recordNote(u.email) : null
        ),
        el("td", {},
          el("span", { class: `pill ${u.role_id === "admin" ? "pill-committing" : u.role_id === "viewer" ? "pill-neutral" : "pill-running"}`, text: u.role_name }),
          recordNote(`${u.permissions.length} permission${u.permissions.length === 1 ? "" : "s"}`)
        ),
        el("td", {}, el("div", { class: "mono", text: recordScope(u) }), recordNote(`binding ${u.binding}`)),
        el("td", {}, el("span", { class: `pill ${u.enabled ? "pill-enabled" : "pill-revoked"}`, text: u.enabled ? "Enabled" : "Disabled" })),
        el("td", { class: "mono", text: u.last_login ? fmtTime(u.last_login) : "Never" }),
        recordActions(
          el("button", {
            type: "button", class: "btn btn-secondary btn-xs", text: "Edit",
            "aria-label": `Edit user ${u.username}`, onclick: () => openUserModal(u),
          }),
          el("button", {
            type: "button", class: "btn btn-secondary btn-xs", text: "Password",
            "aria-label": `Reset password for ${u.username}`, onclick: () => openUserPasswordModal(u),
          }),
          el("button", {
            type: "button", class: "btn btn-xs record-delete", title: isSelf ? "Cannot delete current user" : "Delete user",
            "aria-label": `Delete user ${u.username}`, disabled: isSelf ? "disabled" : null,
            onclick: async (e) => {
              const button = e.currentTarget;
              if (await confirmAction("Delete user", `Delete account “${u.username}”? All tokens and personal synced Studio settings will be removed.`, "Delete user")) {
                await updateRecord(button, `/api/users/${encodeURIComponent(u.username)}/delete`, `Deleted user ${u.username}`);
              }
            },
          }, icon("trash", 16))
        )
      );
    });
  }

  function renderRoles() {
    const q = $("roles-search").value.trim().toLowerCase();
    const filtered = state.roles.filter((r) =>
      recordMatches(q, r.role_id, r.name, r.description, ...(r.permissions || []))
    );
    renderRecords("roles", filtered, "No roles found", "Create a custom role to tailor permissions.", (r) =>
      el("tr", { "data-row-key": r.role_id },
        el("td", {},
          el("div", { class: "record-primary" },
            el("strong", { text: r.name }),
            el("span", { class: `pill ${r.is_system ? "pill-neutral" : "pill-running"}`, text: r.is_system ? "Built-in" : "Custom" })
          ),
          el("div", { class: "record-note mono", text: r.role_id }),
          r.description ? recordNote(r.description) : null
        ),
        el("td", {}, el("div", { class: "perm-list" },
          ...(r.permissions.length
            ? r.permissions.map((p) => el("span", { class: "perm-badge mono", text: p, title: PERM_LABELS[p] || p }))
            : [el("span", { class: "record-note", text: "None" })])
        )),
        el("td", { class: "mono", text: String(r.user_count) }),
        recordActions(
          r.is_system ? el("span", { class: "record-note", text: "Read-only" }) : el("button", {
            type: "button", class: "btn btn-secondary btn-xs", text: "Edit",
            "aria-label": `Edit role ${r.name}`, onclick: () => openRoleModal(r),
          }),
          r.is_system ? null : el("button", {
            type: "button", class: "btn btn-xs record-delete",
            title: r.user_count > 0 ? "Role is assigned to users" : "Delete role",
            "aria-label": `Delete role ${r.name}`,
            disabled: r.user_count > 0 ? "disabled" : null,
            onclick: async (e) => {
              const button = e.currentTarget;
              if (await confirmAction("Delete role", `Delete custom role “${r.name}” (${r.role_id})?`, "Delete role")) {
                await updateRecord(button, `/api/roles/${encodeURIComponent(r.role_id)}/delete`, `Deleted role ${r.name}`);
              }
            },
          }, icon("trash", 16))
        )
      )
    );
  }

  function cloneSharedConfig(raw) {
    const src = raw && typeof raw === "object" ? raw : {};
    return {
      publish_defaults: {
        tenant: "demo",
        environment: "qa",
        pool: "default",
        binding: "v1",
        os: "any",
        ttl_days: 30,
        enqueue_now: false,
        pair_local_keys: true,
        sync_local_db_bindings: false,
        bundle_db_connections: false,
        ...(src.publish_defaults || {}),
      },
      contexts: { ...(src.contexts || {}) },
      connections: Array.isArray(src.connections) ? src.connections.map((c) => ({ ...c })) : [],
      preferences: { ...(src.preferences || {}) },
    };
  }

  function renderStudioConfig(skipInputs = false) {
    const snap = state.studioConfig;
    if (!snap) return;
    const localOnly = snap.private_registry !== false;
    for (const id of ["cfg-add-context", "cfg-add-conn"]) {
      $(id).closest(".config-card").classList.toggle("hidden", localOnly);
    }
    for (const id of ["cfg-pair-keys", "cfg-bundle-db"]) {
      $(id).closest("label").classList.toggle("hidden", localOnly);
    }
    $("cfg-private-note").classList.toggle("hidden", !localOnly);
    $("cfg-local-note").classList.toggle("hidden", localOnly);
    const shared = snap.shared || { version: 0, updated_by: "", updated_at: 0, config: {} };
    const canWrite = Boolean(snap.can_write_shared && hasPerm("studio:sync_write"));
    $("cfg-version-label").textContent = `Shared config · v${shared.version}${state.configDirty ? " (unsaved edits)" : ""}`;
    $("cfg-updated-label").textContent = shared.updated_at
      ? `Last saved ${fmtTime(shared.updated_at)} by ${shared.updated_by || "unknown"}`
      : "Not yet saved — showing defaults";
    $("cfg-readonly-note").classList.toggle("hidden", canWrite);
    $("cfg-save-btn").disabled = !canWrite;
    $("cfg-add-context").disabled = !canWrite;
    $("cfg-add-conn").disabled = !canWrite;
    $("cfg-console-url").value = location.origin;

    if (!state.configDraft) state.configDraft = cloneSharedConfig(shared.config);
    const pd = state.configDraft.publish_defaults;
    if (!skipInputs) {
      $("cfg-tenant").value = pd.tenant || "demo";
      $("cfg-env").value = pd.environment || "qa";
      $("cfg-pool").value = pd.pool || "default";
      $("cfg-binding").value = pd.binding || "v1";
      $("cfg-os").value = pd.os || "any";
      $("cfg-ttl").value = String(pd.ttl_days || 30);
      $("cfg-enqueue").checked = Boolean(pd.enqueue_now);
      $("cfg-pair-keys").checked = !localOnly && pd.pair_local_keys !== false;
      $("cfg-bundle-db").checked = !localOnly && Boolean(pd.bundle_db_connections);
    }
    for (const id of ["cfg-tenant", "cfg-env", "cfg-pool", "cfg-binding", "cfg-os", "cfg-ttl", "cfg-enqueue", "cfg-pair-keys", "cfg-bundle-db"]) {
      $(id).disabled = !canWrite;
    }

    const ctxList = $("cfg-contexts-list");
    const ctxEntries = Object.entries(state.configDraft.contexts || {}).sort((a, b) => compareLabels.compare(a[0], b[0]));
    if (!ctxEntries.length) {
      ctxList.replaceChildren(el("p", { class: "config-empty", text: "No shared contexts defined yet." }));
    } else {
      ctxList.replaceChildren(...ctxEntries.map(([name, body]) => {
        const lines = String(body).split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith("#")).length;
        return el("div", { class: "config-item-row" },
          el("div", { class: "config-item-info" },
            el("strong", { class: "mono", text: name }),
            el("span", { class: "record-note", text: `${lines} entr${lines === 1 ? "y" : "ies"}` })
          ),
          el("div", { class: "config-item-actions" },
            canWrite ? el("button", { type: "button", class: "btn btn-secondary btn-xs", text: "Edit", onclick: () => openCfgContextModal(name, body) }) : null,
            canWrite ? el("button", {
              type: "button", class: "btn btn-xs record-delete", "aria-label": `Remove context ${name}`,
              onclick: () => {
                delete state.configDraft.contexts[name];
                state.configDirty = true;
                renderStudioConfig(true);
              },
            }, icon("trash", 15)) : null
          )
        );
      }));
    }

    const connList = $("cfg-connections-list");
    const conns = [...(state.configDraft.connections || [])].sort((a, b) => compareLabels.compare(a.name, b.name));
    if (!conns.length) {
      connList.replaceChildren(el("p", { class: "config-empty", text: "No shared DB connection profiles defined yet." }));
    } else {
      connList.replaceChildren(...conns.map((c) =>
        el("div", { class: "config-item-row" },
          el("div", { class: "config-item-info" },
            el("strong", { class: "mono", text: c.name }),
            el("span", { class: "record-note", text: `${c.provider} · ${c.host || "default"}${c.port ? ":" + c.port : ""}${c.database ? "/" + c.database : ""}${c.password_env ? " · env:" + c.password_env : ""}` })
          ),
          el("div", { class: "config-item-actions" },
            canWrite ? el("button", { type: "button", class: "btn btn-secondary btn-xs", text: "Edit", onclick: () => openCfgConnModal(c) }) : null,
            canWrite ? el("button", {
              type: "button", class: "btn btn-xs record-delete", "aria-label": `Remove profile ${c.name}`,
              onclick: () => {
                state.configDraft.connections = state.configDraft.connections.filter((x) => x.name !== c.name);
                state.configDirty = true;
                renderStudioConfig(true);
              },
            }, icon("trash", 15)) : null
          )
        )
      ));
    }
  }

  function openUserModal(existing = null) {
    closeModals();
    populateRoleSelectors();
    $("user-form").reset();
    syncPasswordPolicy(state.passwordMinLength);
    state.editingUsername = existing ? existing.username : null;
    $("user-modal-title").textContent = existing ? `Edit user: ${existing.username}` : "Create user";
    $("user-modal-hint").textContent = existing
      ? "Update role, default scope or account status."
      : "Create a named Control Center & PipeCraft Studio account.";
    $("user-submit-btn").textContent = existing ? "Save changes" : "Create user";
    for (const id of ["usr-username", "usr-display", "usr-email", "usr-role", "usr-password", "usr-tenant", "usr-env", "usr-pool", "usr-binding", "usr-enabled"]) {
      $(id).disabled = false;
    }
    for (const id of ["usr-username", "usr-display", "usr-email", "usr-password", "usr-tenant", "usr-env", "usr-pool", "usr-binding"]) {
      $(id).readOnly = false;
    }
    $("usr-username").readOnly = Boolean(existing);
    $("usr-password-group").classList.toggle("hidden", Boolean(existing));
    $("usr-password").disabled = Boolean(existing);
    $("usr-password").required = !existing;
    if (existing) {
      $("usr-username").value = existing.username;
      $("usr-display").value = existing.display_name || "";
      $("usr-email").value = existing.email || "";
      $("usr-role").value = existing.role_id;
      $("usr-tenant").value = existing.tenant;
      $("usr-env").value = existing.environment;
      $("usr-pool").value = existing.pool;
      $("usr-binding").value = existing.binding;
      $("usr-enabled").checked = Boolean(existing.enabled);
    } else {
      $("usr-enabled").checked = true;
      if (state.roles.some((r) => r.role_id === "developer")) $("usr-role").value = "developer";
    }
    showOperationDialog($("modal-user"), existing ? $("usr-display") : $("usr-username"));
    if (state.roles.length === 0 && state.authenticated) {
      const session = state.csrf;
      const gen = dialogGeneration;
      api("/api/roles").then((data) => {
        if (!state.authenticated || session !== state.csrf || !Array.isArray(data?.roles)) return;
        state.roles = data.roles;
        if (Array.isArray(data.permissions)) state.allPermissions = data.permissions;
        const formSel = $("usr-role");
        if (gen === dialogGeneration && formSel.options.length === 0) {
          formSel.replaceChildren(
            ...state.roles.map((r) => el("option", { value: r.role_id, text: `${r.name} (${r.role_id})` }))
          );
          if (existing && state.roles.some((r) => r.role_id === existing.role_id)) formSel.value = existing.role_id;
          else if (state.roles.some((r) => r.role_id === "developer")) formSel.value = "developer";
        }
      }).catch(() => {});
    }
  }

  function openUserPasswordModal(user) {
    closeModals();
    $("user-password-form").reset();
    syncPasswordPolicy(state.passwordMinLength);
    $("pw-username").value = user.username;
    for (const id of ["pw-new", "pw-confirm"]) {
      $(id).disabled = false;
      $(id).readOnly = false;
    }
    showOperationDialog($("modal-user-password"), $("pw-new"));
  }

  function openRoleModal(existing = null) {
    closeModals();
    $("role-form").reset();
    state.editingRoleId = existing ? existing.role_id : null;
    $("role-modal-title").textContent = existing ? `Edit role: ${existing.name}` : "Create role";
    $("role-submit-btn").textContent = existing ? "Save role" : "Create role";
    for (const id of ["role-id", "role-name", "role-desc"]) {
      $(id).disabled = false;
      $(id).readOnly = false;
    }
    $("role-id").readOnly = Boolean(existing);
    const chosen = new Set(existing ? existing.permissions : ["overview:read", "studio:sync_read"]);
    $("role-perms-grid").replaceChildren(...state.allPermissions.map((perm) =>
      el("label", { class: "perm-chip" },
        el("input", { type: "checkbox", name: "perm", value: perm, checked: chosen.has(perm) ? "checked" : null }),
        el("span", {}, el("strong", { class: "mono", text: perm }), el("div", { class: "record-note", text: PERM_LABELS[perm] || "" }))
      )
    ));
    if (existing) {
      $("role-id").value = existing.role_id;
      $("role-name").value = existing.name;
      $("role-desc").value = existing.description || "";
    }
    showOperationDialog($("modal-role"), existing ? $("role-name") : $("role-id"));
  }

  function openCfgContextModal(name = "", body = "") {
    closeModals();
    $("cfg-context-form").reset();
    state.editingContextName = name || null;
    $("ctx-name").readOnly = Boolean(name);
    $("ctx-name").value = name;
    $("ctx-body").value = body;
    showOperationDialog($("modal-cfg-context"), name ? $("ctx-body") : $("ctx-name"));
  }

  function openCfgConnModal(existing = null) {
    closeModals();
    $("cfg-conn-form").reset();
    state.editingConnName = existing ? existing.name : null;
    $("conn-name").readOnly = Boolean(existing);
    if (existing) {
      $("conn-name").value = existing.name || "";
      $("conn-provider").value = existing.provider || "PostgreSQL";
      $("conn-host").value = existing.host || "";
      $("conn-port").value = existing.port || "";
      $("conn-db").value = existing.database || "";
      $("conn-user").value = existing.username || "";
      $("conn-driver").value = existing.driver || "";
      $("conn-pw-env").value = existing.password_env || "";
      $("conn-extra").value = existing.extra || "";
      $("conn-tls").checked = existing.use_tls !== false;
      $("conn-integrated").checked = Boolean(existing.integrated_auth);
    } else {
      $("conn-tls").checked = true;
    }
    showOperationDialog($("modal-cfg-conn"), existing ? $("conn-host") : $("conn-name"));
  }

  // Dialogs are modal in the browser's top layer, including the run inspector.
  const operationDialogs = ".modal-backdrop, .drawer-backdrop";
  let dialogGeneration = 0;
  let dialogOpener = null;

  function showOperationDialog(dialog, initialFocus) {
    dialogGeneration++;
    dialogOpener = document.activeElement;
    dialog.classList.remove("hidden");
    dialog.showModal();
    initialFocus.focus({ preventScroll: true });
    dialog.querySelector(".modal-scroll, .drawer-body").scrollTop = 0;
    requestAnimationFrame(() => {
      if (dialog.open && !dialog.contains(document.activeElement) && !initialFocus.disabled) {
        initialFocus.focus({ preventScroll: true });
      }
    });
  }

  function closeModals() {
    const dialog = [...document.querySelectorAll(operationDialogs)].find((node) => node.open);
    if (!dialog) return;
    dialogGeneration++;
    dialog.close();
    dialog.classList.add("hidden");
    if (dialog.id === "modal-enroll") {
      $("ag-token").value = "";
      $("ag-cert-pem").value = "";
    }
    if (dialog.id === "run-drawer-backdrop") {
      $("drawer-body").replaceChildren();
      $("drawer-body").removeAttribute("aria-busy");
      $("drawer-run-state").replaceChildren();
      $("drawer-run-id").textContent = "";
      $("drawer-refresh").removeAttribute("aria-disabled");
    }
    if (document.activeElement === document.body) {
      const key = dialogOpener?.dataset?.focusKey;
      const replacement = key && document.querySelector(`[data-focus-key="${CSS.escape(key)}"]`);
      (replacement || $("view-title")).focus({ preventScroll: true });
    }
    dialogOpener = null;
  }

  function openRunDrawer(runId) {
    closeModals();
    $("drawer-run-id").textContent = runId;
    $("drawer-body").replaceChildren();
    $("drawer-run-state").replaceChildren();
    showOperationDialog($("run-drawer-backdrop"), $("drawer-close"));
    return refreshRunDrawer();
  }

  async function refreshRunDrawer() {
    const generation = dialogGeneration;
    const runId = $("drawer-run-id").textContent;
    const body = $("drawer-body");
    const refresh = $("drawer-refresh");
    if (refresh.hasAttribute("aria-disabled")) return;
    refresh.setAttribute("aria-disabled", "true");
    $("drawer-time").textContent = "Loading run details…";
    body.setAttribute("aria-busy", "true");
    try {
      const data = await api(`/api/runs/${encodeURIComponent(runId)}`);
      if (generation !== dialogGeneration) return;
      const r = data.run;
      $("drawer-run-state").replaceChildren(statePill(r.state));
      $("drawer-time").textContent = `Updated ${fmtTime(data.server_time)}`;
      const details = (heading, rows) => el("section", { class: "run-section" },
        el("h3", { text: heading }),
        el("dl", { class: "run-facts" }, ...rows.map(([key, value]) =>
          el("div", {}, el("dt", { text: key }), el("dd", { class: "mono", text: value }))
        ))
      );
      const audit = el("ol", { class: "run-timeline" }, ...data.events.map((event) =>
        el("li", {},
          el("div", { class: "run-transition" },
            actionPill(event.action),
            el("time", { datetime: new Date(event.at * 1000).toISOString(), text: fmtTime(event.at) })
          ),
          el("div", { class: "run-actor", text: (event.agent || "Control plane") +
            (event.attempt ? ` · Attempt ${event.attempt}` : "") })
        )
      ));
      const sections = [];
      if (r.state === "failed" || r.code || r.error_message) {
        const errorBox = el("div", { class: "run-error-box" });
        if (r.code) {
          errorBox.append(el("div", { class: "run-error-code mono", text: r.code }));
        }
        if (r.error_message) {
          errorBox.append(el("pre", { class: "run-error-message mono", text: r.error_message }));
        } else {
          const fallback = (ERROR_CODE_DESCRIPTIONS[r.code] || "The run failed on the worker.")
            + " No detailed error message was recorded for this attempt.";
          errorBox.append(el("p", { class: "run-error-fallback", text: fallback }));
        }
        sections.push(el("section", { class: "run-section" },
          el("h3", { text: "Error" }),
          errorBox
        ));
      }
      sections.push(
        details("Execution", [
          ["Owner", r.owner || "Unassigned"],
          ["Attempt", r.attempt],
          ["Due (UTC)", fmtTime(r.due)],
          ["Lease expires", r.expires != null ? fmtTime(r.expires) : "—"],
          ["Schedule", r.schedule_id || "Manual"],
          ["Error code", r.code || "—"],
        ]),
        details("Release and routing", [
          ["Scope", `${r.tenant}/${r.environment}/${r.pool}`],
          ["Target OS", { any: "Windows or Linux", windows: "Windows x64", linux: "Linux x86-64" }[r.os] || r.os],
          ["Binding", r.binding],
          ["Volume ID", r.volume || "—"],
          ["SHA-256", r.digest],
        ]),
        el("section", { class: "run-section" },
          el("h3", { text: "Audit trail" }),
          data.events.length ? audit : el("p", { class: "field-help", text: "No events recorded." })
        )
      );
      body.replaceChildren(...sections);
    } catch {
      if (generation !== dialogGeneration) return;
      $("drawer-time").textContent = body.childElementCount
        ? "Refresh failed. Showing the previous snapshot."
        : "Run details unavailable. Try refreshing.";
    } finally {
      if (generation === dialogGeneration) {
        body.removeAttribute("aria-busy");
        refresh.removeAttribute("aria-disabled");
      }
    }
  }

  // A job supplies editable defaults. Preserve the operator's run ID if they change job.
  function openJobOperation(prefix, preselectJobId) {
    closeModals();
    const enqueue = prefix === "enq";
    const dialog = $(enqueue ? "modal-enqueue" : "modal-schedule");
    dialog.querySelector("form").reset();
    const select = $(`${prefix}-job`);
    select.dataset.touched = "0";
    populateJobSelectors();
    const selected = state.jobs.find((job) => job.job_id === preselectJobId) || state.jobs[0];
    select.value = selected?.job_id || "";
    if (enqueue) $("enq-run-id").dataset.auto = "1";
    if (selected) {
      applySelectedJob(prefix, selected.job_id, { updateRunId: enqueue });
      if (!enqueue && selected.job_id === preselectJobId) {
        $("sch-id").value = `${selected.job_id.slice(0, 57)}-hourly`;
      }
      if (enqueue && $("enq-run-id").value.startsWith("sched_")) {
        $("enq-run-id").value = suggestRunId(`run-${selected.job_id}`);
      }
    }
    updateTimeHints();
    showOperationDialog(dialog, selected ? select : $(`${prefix}-digest`));
  }

  function openEnqueueModal(preselectJobId = null) {
    openJobOperation("enq", preselectJobId);
  }

  function openScheduleModal(preselectJobId = null) {
    openJobOperation("sch", preselectJobId);
  }

  function openModal(name) {
    if (name === "enroll") openEnrollModal(null);
    else if (name === "enqueue") openEnqueueModal();
    else if (name === "schedule") openScheduleModal();
    else if (name === "user") openUserModal(null);
    else if (name === "role") openRoleModal(null);
    else if (name === "job") {
      closeModals();
      $("job-form").reset();
      showOperationDialog($("modal-job"), $("job-id"));
    }
  }

  function updateTimeHints() {
    for (const prefix of ["sch", "enq"]) {
      const due = $(`${prefix}-due`);
      $(`${prefix}-time`).textContent = due.value && due.validity.valid
        ? fmtTime(due.valueAsNumber)
        : "UTC Unix seconds";
    }
    const interval = $("sch-every");
    $("sch-interval").textContent = interval.validity.valid ? fmtInterval(interval.valueAsNumber) : "At least 1 second";
    const first = $("sch-due");
    const warning = $("sch-backlog");
    warning.hidden = !first.validity.valid || !interval.validity.valid || !(first.valueAsNumber < state.overview?.server_time);
    if (!warning.hidden) {
      const count = Math.floor((state.overview.server_time - first.valueAsNumber) / interval.valueAsNumber) + 1;
      warning.textContent = `${number(count)} occurrence${count === 1 ? " is" : "s are"} already due. Missed runs will queue in order.`;
    }
  }

  function toggleAuthFields() {
    const token = $("ag-auth").value === "token";
    $("ag-cert-group").classList.toggle("hidden", token);
    $("ag-token-group").classList.toggle("hidden", !token);
    $("ag-cert-pem").disabled = token;
    $("ag-token").disabled = !token;
    $("ag-token").required = token;
    $("install-guidance").hidden = token;
    updateInstallSnippet();
  }

  function identifierProblem(value) {
    if (!/^[a-z0-9][a-z0-9_-]{0,63}$/.test(value)) {
      return "Start with a lowercase letter or digit. Use up to 64 lowercase letters, digits, hyphens or underscores.";
    }
    if (/^(con|aux|prn|nul|com[0-9]|lpt[0-9])$/.test(value)) return "Choose a non-reserved device name.";
    return "";
  }

  function updateInstallSnippet() {
    const snippet = $("install-snippet");
    if ($("ag-auth").value === "token") {
      snippet.textContent = "Development tokens support loopback only. Start the worker with --dev-loopback on 127.0.0.1.";
      return;
    }
    const values = ["ag-id", "ag-tenant", "ag-env", "ag-pool"].map((id) => $(id).value.trim());
    if (values.some(identifierProblem)) {
      snippet.textContent = "Enter a valid agent ID, tenant, environment and pool to preview installation commands.";
      return;
    }
    const [agent, tenant, env, pool] = values;
    if (!state.overview?.private_registry) {
      $("install-guidance").textContent =
        "For the SQLite development stack, initialize local state and provision the worker trust files before polling.";
      snippet.textContent =
        `pipecraft-agent init --root worker --agent ${agent} --endpoint https://control.example.com:9443 ` +
        `--tenant ${tenant} --environment ${env} --pool ${pool} --binding v1\n` +
        `pipecraft-agent serve --config worker/agent.json`;
      return;
    }
    $("install-guidance").textContent =
      "Replace both HTTPS origins and verify binding v1. For a dedicated database pool, add --allow-db on Linux or -AllowDb on Windows.";
    const endpoint = "https://control.example.com";
    const registry = "https://registry.internal.example.com:9444";
    snippet.textContent =
      `# Linux x86-64\n` +
      `sudo sh deploy/install-linux.sh --private-registry-url ${registry} ./bin ${agent} ${endpoint} ${tenant} ${env} ${pool} v1\n\n` +
      `# Windows x64 (elevated PowerShell)\n` +
      `.\\deploy\\install-windows.ps1 -Binaries .\\bin -Agent ${agent} -Endpoint ${endpoint} -PrivateRegistryUrl ${registry} -Tenant ${tenant} -Environment ${env} -Pool ${pool} -Binding v1`;
  }

  function updatePolicyExplanation() {
    $("lb-explanation").textContent = {
      least_loaded: "Prefer eligible workers with fewer dispatches.",
      round_robin: "Prefer the eligible worker that was dispatched least recently.",
      weighted: "Share work in proportion to each eligible worker’s weight.",
      fifo: "Let the first eligible worker to poll claim the next run.",
    }[$("lb-strategy").value];
  }

  function openPoolLbModal(pool) {
    closeModals();
    $("pool-lb-form").reset();
    $("lb-tenant").value = pool.tenant;
    $("lb-env").value = pool.environment;
    $("lb-pool").value = pool.pool;
    $("lb-strategy").value = pool.strategy || "least_loaded";
    $("lb-grace").value = String(pool.grace_seconds ?? 5);
    $("lb-online").value = String(pool.online_window_seconds ?? 30);
    updatePolicyExplanation();
    showOperationDialog($("modal-pool-lb"), $("lb-strategy"));
  }

  function openEnrollModal(existing) {
    closeModals();
    $("enroll-form").reset();
    $("enroll-title").textContent = existing ? (existing.enabled ? "Rotate credentials" : "Re-enable agent") : "Enroll agent";
    $("enroll-hint").textContent = existing
      ? "Update the credentials for this agent in its current pool."
      : "Authorize a Windows or Linux worker for one pool.";
    $("enroll-form").querySelector('[type="submit"]').textContent = existing ? "Save credentials" : "Enroll agent";
    for (const id of ["ag-id", "ag-tenant", "ag-env", "ag-pool"]) $(id).readOnly = Boolean(existing);
    $("ag-volume").readOnly = Boolean(existing?.volume);
    $("volume-optional").hidden = Boolean(existing?.volume);
    $("volume-hint").textContent = existing?.volume
      ? "This volume is pinned to the agent."
      : "Use volume.id or leave blank to pin on first registration.";
    if (existing) {
      $("ag-id").value = existing.agent;
      $("ag-tenant").value = existing.tenant;
      $("ag-env").value = existing.environment;
      $("ag-pool").value = existing.pool;
      $("ag-volume").value = existing.volume || "";
      $("ag-auth").value = existing.auth === "token" && state.allowDevTokens ? "token" : "cert";
    }
    $("install-preview").open = false;
    $("install-preview").hidden = Boolean(existing);
    toggleAuthFields();
    showOperationDialog($("modal-enroll"), existing ? $("ag-auth") : $("ag-id"));
  }

  function fieldProblem(field) {
    if (!field.willValidate) return "";
    const value = field.value.trim();
    if (field.validity.badInput) return "Enter a whole number.";
    if (field.required && !value) return "This field is required.";
    if (field.id === "usr-password" || field.id === "pw-new") {
      const minLen = state.passwordMinLength;
      if (field.value.length < minLen || field.value.length > 128) {
        return `Password must be between ${minLen} and 128 characters.`;
      }
      if (field.value.includes("\0")) {
        return "Password cannot contain null characters.";
      }
    }
    if (field.id === "ag-id" && !field.readOnly && state.agents.some(item => item.agent === value)) {
      return "This agent ID is already enrolled. Use Rotate or Re-enable on the Agents page to change credentials.";
    }
    if (field.id === "usr-username" && value === "operator") {
      return "The username “operator” is reserved.";
    }
    if (field.id === "pw-confirm") {
      return field.value !== $("pw-new").value ? "Passwords do not match." : "";
    }
    if (field.id === "enq-run-id" && value.startsWith("sched_")) return "The sched_ prefix is reserved for schedules.";
    if (field.hasAttribute("data-identifier")) return identifierProblem(value);
    if (field.id === "ag-cert-pem" && !/^-----BEGIN CERTIFICATE-----[a-z0-9+\/=\s]+-----END CERTIFICATE-----$/i.test(value)) {
      return "Paste a single public PEM certificate without a private key.";
    }
    if (field.validity.patternMismatch && field.title) return field.title;
    return field.validationMessage;
  }

  function clearOperationErrors(form) {
    const summary = form.querySelector(".inline-error");
    summary.classList.add("hidden");
    summary.replaceChildren();
    for (const field of form.querySelectorAll('[aria-invalid="true"]')) {
      field.removeAttribute("aria-invalid");
      field.removeAttribute("aria-errormessage");
    }
    form.querySelectorAll(".field-problem").forEach((node) => node.remove());
  }

  function updateOperationErrors(form, submitting = false) {
    const fields = form.querySelectorAll(submitting ? ".input" : '[aria-invalid="true"]');
    clearOperationErrors(form);
    const summary = form.querySelector(".inline-error");
    for (const field of fields) {
      const problem = fieldProblem(field);
      if (!problem) continue;
      const id = `${field.id}-problem`;
      field.setAttribute("aria-invalid", "true");
      field.setAttribute("aria-errormessage", id);
      field.after(el("p", { class: "field-problem", id, text: problem }));
      summary.appendChild(el("button", {
        type: "button",
        text: field.labels[0].textContent,
        onclick: () => field.focus(),
      }));
    }
    if (!summary.childElementCount) return true;
    summary.prepend(el("strong", { text: "Check these fields" }));
    summary.classList.remove("hidden");
    if (submitting) summary.focus();
    return false;
  }

  async function submitOperation(form, path, body, successMessage) {
    if (form.getAttribute("aria-busy") === "true") return;
    const session = state.csrf;
    const generation = dialogGeneration;
    const submit = form.querySelector('[type="submit"]');
    const action = submit.textContent;
    form.setAttribute("aria-busy", "true");
    submit.disabled = true;
    submit.textContent = "Saving…";
    try {
      const result = await api(path, { method: "POST", body });
      if (!state.authenticated || session !== state.csrf) return;
      if (generation === dialogGeneration) closeModals();
      if (state.authenticated) {
        toast(typeof successMessage === "function" ? successMessage(result) : successMessage, "success");
        refreshAll();
      }
    } catch (err) {
      if (generation !== dialogGeneration) {
        if (state.authenticated && session === state.csrf) toast(err.message, "error");
        return;
      }
      if (err.message === "invalid_password" && Number.isInteger(err.payload?.password_min_length)) {
        syncPasswordPolicy(err.payload.password_min_length);
      }
      const summary = form.querySelector(".inline-error");
      summary.textContent = {
        run_id_conflict: "This run ID already exists with different settings. Enter a new run ID.",
        schedule_conflict: "This schedule ID already exists with different settings. Enter a new schedule ID.",
        invalid_certificate: "Check the public certificate and paste the complete PEM.",
        identity_in_use: "A different agent already uses this credential or volume.",
        volume_conflict: "This agent is pinned to another volume.",
        scope_conflict: "This agent already belongs to a different scope.",
        unknown_job: "This job is no longer in the catalog. Refresh and select another job.",
        unregistered_release: "Select a registered release with the same scope and binding.",
        inactive_release: "This deployment has expired or been revoked.",
        runtime_mismatch: "The runtime must match the registered release.",
        user_exists: "This username already exists. Choose a different username.",
        reserved_username: "The username “operator” is reserved.",
        unknown_role: "Selected role no longer exists. Refresh and try again.",
        system_role_immutable: "Built-in roles cannot be edited or deleted.",
        role_in_use: "Reassign users before deleting this role.",
        cannot_modify_self: "You cannot delete, disable, or remove user-management access from your own account.",
        invalid_password: `Password must be between ${state.passwordMinLength} and 128 characters.`,
        config_version_conflict: "Shared config was updated by someone else. Click Reload and reapply your changes.",
        secrets_not_allowed: "Database passwords cannot be stored in synced configuration. Use password_env instead.",
        invalid_log_config: "Check the database logging fields (host, database, table name, port, and SQLite path).",
        log_db_connection_failed: "Could not connect to the target log database.",
        driver_not_installed: "The required database driver is not installed on the server.",
        sqlite_path_unavailable: "The configured SQLite file path could not be opened.",
      }[err.message] || err.message;
      summary.classList.remove("hidden");
      summary.focus();
    } finally {
      form.removeAttribute("aria-busy");
      submit.disabled = false;
      submit.textContent = action;
    }
  }

  function bindDialogs() {
    for (const dialog of document.querySelectorAll(operationDialogs)) {
      dialog.addEventListener("cancel", (event) => {
        event.preventDefault();
        closeModals();
      });
      dialog.addEventListener("keydown", (event) => {
        if (event.key !== "Tab" || event.altKey || event.ctrlKey || event.metaKey) return;
        const controls = [...dialog.querySelectorAll("button,a[href],input,textarea,select,summary,[tabindex='0']")]
          .filter((node) => !node.disabled && node.getClientRects().length);
        const first = controls[0];
        const last = controls[controls.length - 1];
        if (event.target !== (event.shiftKey ? first : last)) return;
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
      });
      // A drag that starts inside the form must not dismiss it on pointer release.
      let outside = false;
      dialog.addEventListener("pointerdown", (event) => { outside = event.target === dialog; });
      dialog.addEventListener("click", (event) => {
        if ((outside && event.target === dialog) || event.target.closest("[data-close-modal]")) closeModals();
        outside = false;
      });
      const form = dialog.querySelector("form");
      if (!form) continue;
      form.noValidate = true;
      form.addEventListener("submit", (event) => {
        if (updateOperationErrors(form, true)) return;
        event.preventDefault();
        event.stopImmediatePropagation();
      }, true);
      form.addEventListener("reset", () => clearOperationErrors(form));
      const recheck = (event) => {
        if (event.type === "change" && event.target.tagName !== "SELECT") return;
        if (event.target.getAttribute("aria-invalid") && fieldProblem(event.target)) return;
        if (form.querySelector(".inline-error:not(.hidden)")) updateOperationErrors(form);
      };
      form.addEventListener("input", recheck);
      form.addEventListener("change", recheck);
    }
    for (const id of ["sch-due", "sch-every", "enq-due"]) $(id).addEventListener("input", updateTimeHints);
    $("lb-strategy").addEventListener("change", updatePolicyExplanation);
    $("drawer-refresh").addEventListener("click", refreshRunDrawer);
  }

  function bindEvents() {
    bindDialogs();
    $("pool-search").addEventListener("input", () => {
      poolPage = 0;
      renderPools(state.overview.pools);
    });
    for (const direction of [-1, 1]) {
      const button = $(direction < 0 ? "pool-previous" : "pool-next");
      button.addEventListener("click", () => {
        poolPage += direction;
        renderPools(state.overview.pools);
        if (button.disabled) $(direction < 0 ? "pool-next" : "pool-previous").focus();
      });
    }
    $("prompt-cancel").addEventListener("click", () => $("action-prompt").close("cancel"));
    $("show-token").addEventListener("click", () => showToken($("login-token").type === "password"));
    $("show-password").addEventListener("click", () => showPassword($("login-password").type === "password"));
    $("auth-tab-token").addEventListener("click", () => setLoginMode("token", true));
    $("auth-tab-user").addEventListener("click", () => setLoginMode("user", true));
    $("login-token").addEventListener("input", () => loginError());
    $("login-username").addEventListener("input", () => loginError());
    $("login-password").addEventListener("input", () => loginError());
    $("login-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const submit = $("login-submit");
      if (submit.disabled) return;
      loginError();
      submit.disabled = true;
      submit.firstElementChild.textContent = "Signing in…";
      const isUser = state.loginMode === "user";
      const body = isUser
        ? { username: $("login-username").value.trim(), password: $("login-password").value }
        : { token: $("login-token").value.trim() };
      try {
        const res = await api("/api/auth/login", { method: "POST", body });
        setSignedIn(res);
      } catch (err) {
        loginError(err.message === "invalid_credentials"
          ? (isUser
            ? "Invalid username or password. Check your account credentials and try again."
            : "Token not recognized. Check your operator token and try again.")
          : "Sign-in failed. Check the connection and try again.");
        $(isUser ? "login-password" : "login-token").focus();
      } finally {
        submit.disabled = false;
        submit.firstElementChild.textContent = "Sign in";
      }
    });

    $("logout-btn").addEventListener("click", async () => {
      try {
        await api("/api/auth/logout", { method: "POST", body: {} });
        setSignedOut();
      } catch {
        if (state.authenticated) {
          if (narrow.matches) dismissNav();
          toast("Sign-out failed. Check your connection and try again.", "error");
        }
      }
    });

    $("nav-toggle").addEventListener("click", () => {
      if (narrow.matches) setMobileNav(true);
      else {
        $("app-shell").classList.toggle("compact");
        setMobileNav(false);
      }
    });
    function dismissNav() {
      setMobileNav(false);
      $("nav-toggle").focus();
    }
    $("nav-close").addEventListener("click", dismissNav);
    $("nav-shade").addEventListener("click", dismissNav);
    $("sidebar").addEventListener("keydown", (event) => {
      if (!narrow.matches) return;
      if (event.key === "Escape") dismissNav();
      if (event.key === "Tab" && event.shiftKey && event.target === $("nav-close")) {
        event.preventDefault();
        $("logout-btn").focus();
      } else if (event.key === "Tab" && !event.shiftKey && event.target === $("logout-btn")) {
        event.preventDefault();
        $("nav-close").focus();
      }
    });
    narrow.addEventListener("change", () => setMobileNav(false));
    document.querySelector(".skip-link").addEventListener("click", (event) => {
      event.preventDefault();
      $("view-title").focus();
    });
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    window.addEventListener("hashchange", () => switchView(viewFromHash(), false));
    document.querySelectorAll("[data-goto-view]").forEach((btn) => {
      btn.addEventListener("click", () => goToRecords(btn.dataset.gotoView));
    });
    document.querySelectorAll("[data-open-modal]").forEach((btn) => {
      btn.addEventListener("click", () => openModal(btn.dataset.openModal));
    });
    $("quick-enqueue-btn").addEventListener("click", () => openModal("enqueue"));
    $("refresh-btn").addEventListener("click", () => refreshAll());
    $("retry-sync").addEventListener("click", () => refreshAll());
    $("update-pill").addEventListener("click", openUpdateModal);
    $("meta-version").addEventListener("click", openUpdateModal);
    $("update-banner-open").addEventListener("click", openUpdateModal);
    $("update-banner-dismiss").addEventListener("click", () => {
      const latest = cleanVersion(state.updateSummary?.latest_version);
      if (latest) setDismissedUpdateVersion(latest);
      $("update-banner").classList.add("hidden");
    });
    $("update-check-now-btn").addEventListener("click", checkUpdatesNow);
    $("auto-refresh").addEventListener("change", () => {
      renderSyncStatus();
      if ($("auto-refresh").checked) refreshAll();
    });
    document.addEventListener("visibilitychange", poll);

    $("jobs-search").addEventListener("input", renderJobs);
    $("artifacts-search").addEventListener("input", renderArtifacts);
    $("artifacts-expand-all").addEventListener("click", () => {
      const q = $("artifacts-search").value.trim().toLowerCase();
      const filtered = state.artifacts.filter((a) =>
        recordMatches(
          q, a.name, a.version, a.project_folder, a.version_folder, a.folder_path,
          a.digest, a.runtime, a.output, ...(a.inputs || []), ...(a.db_bindings || [])
        )
      );
      const projects = groupArtifactsByProject(filtered);
      const collapse = $("artifacts-expand-all").dataset.allExpanded === "true";
      for (const proj of projects) {
        if (collapse) {
          artifactTreeState.collapsedProjects.add(proj.key);
          for (const v of proj.versions) artifactTreeState.expandedVersions.delete(v.digest);
        } else {
          artifactTreeState.collapsedProjects.delete(proj.key);
          for (const v of proj.versions) artifactTreeState.expandedVersions.add(v.digest);
        }
      }
      renderArtifacts();
    });
    $("enq-job").addEventListener("change", (e) => {
      e.target.dataset.touched = "1";
      if (e.target.value) applySelectedJob("enq", e.target.value, { updateRunId: true });
      else $("enq-digest").value = "";
    });
    $("enq-run-id").addEventListener("input", (e) => {
      e.target.dataset.auto = "0";
    });
    $("sch-job").addEventListener("change", (e) => {
      e.target.dataset.touched = "1";
      if (e.target.value) applySelectedJob("sch", e.target.value);
      else $("sch-digest").value = "";
    });

    $("runs-search").addEventListener("input", () => renderRuns(state.overview?.server_time || 0));
    ["runs-state-filter", "runs-os-filter", "events-action-filter"].forEach(id => {
      $(id).addEventListener("input", () => {
        if (state.view === "runs") renderRuns(state.overview?.server_time || 0);
        else renderEvents();
        refreshAll();
      });
    });
    ["schedules-search", "schedules-status-filter"].forEach(id => {
      $(id).addEventListener("input", () => renderSchedules(state.overview?.server_time || 0));
    });
    ["agents-search", "agents-os-filter", "agents-health-filter"].forEach(id => {
      $(id).addEventListener("input", renderAgents);
    });
    $("events-search").addEventListener("input", renderEvents);
    $("events-tab-audit").addEventListener("click", () => setEventsTab("audit"));
    $("events-tab-logs").addEventListener("click", () => setEventsTab("logs"));
    $("logs-open-config-btn").addEventListener("click", () => switchView("logging"));
    $("logs-search").addEventListener("input", renderLogs);
    ["logs-level-filter", "logs-source-filter", "logs-category-filter", "logs-store-filter"].forEach((id) => {
      $(id).addEventListener("input", () => {
        renderLogs();
        refreshAll();
      });
    });
    $("export-logs-btn").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(state.logs, null, 2)], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = el("a", { href: url, download: "pipecraft-activity-logs.json" });
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });

    const markLoggingDirty = () => {
      state.loggingDirty = true;
      const ver = state.loggingConfig?.version || 0;
      $("log-version-label").textContent = `Database logging · v${ver} (unsaved edits)`;
    };
    $("log-everything").addEventListener("change", () => {
      if ($("log-everything").checked) {
        for (const id of ["log-cat-auth", "log-cat-ops", "log-cat-api", "log-cat-agent", "log-cat-errors"]) {
          $(id).checked = true;
        }
      }
      markLoggingDirty();
    });
    for (const id of ["log-cat-auth", "log-cat-ops", "log-cat-api", "log-cat-agent", "log-cat-errors"]) {
      $(id).addEventListener("change", () => {
        if (!$(id).checked) $("log-everything").checked = false;
        markLoggingDirty();
      });
    }
    $("log-backend").addEventListener("change", () => {
      const backend = $("log-backend").value;
      const portEl = $("log-port");
      if (!portEl.value || ["5432", "3306", "1433"].includes(portEl.value)) {
        portEl.value = backend === "mysql" ? "3306" : backend === "sqlserver" ? "1433" : "5432";
      }
      const schemaEl = $("log-schema");
      if (!schemaEl.value || ["public", "dbo"].includes(schemaEl.value)) {
        schemaEl.value = backend === "postgresql" ? "public" : backend === "sqlserver" ? "dbo" : "";
      }
      syncLogBackendFields();
      markLoggingDirty();
    });
    [
      "log-enabled", "log-cat-polls", "log-retention-days", "log-sqlite-path",
      "log-host", "log-port", "log-database", "log-schema", "log-table",
      "log-username", "log-password", "log-password-env", "log-ssl-mode",
      "log-odbc-driver", "log-timeout", "log-auto-create", "log-fallback",
      "log-clear-password",
    ].forEach((id) => {
      $(id).addEventListener("input", markLoggingDirty);
      $(id).addEventListener("change", markLoggingDirty);
    });
    $("log-reload-btn").addEventListener("click", () => {
      state.loggingDirty = false;
      state.loggingDraft = null;
      $("log-password").value = "";
      showLogBanner("");
      refreshAll();
    });
    $("log-goto-logs-btn").addEventListener("click", () => {
      state.eventsTab = "logs";
      $("events-tab-audit").classList.remove("active");
      $("events-tab-audit").setAttribute("aria-pressed", "false");
      $("events-tab-logs").classList.add("active");
      $("events-tab-logs").setAttribute("aria-pressed", "true");
      $("events-audit-panel").classList.add("hidden");
      $("events-logs-panel").classList.remove("hidden");
      switchView("events");
    });
    $("log-test-btn").addEventListener("click", async () => {
      const btn = $("log-test-btn");
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      try {
        const res = await api("/api/logging/test", { method: "POST", body: { config: readLoggingDraftFromForm() } });
        if (res.ok) {
          const msg = `Connected to ${res.target_label} in ${res.latency_ms} ms (${res.driver}${res.server_version ? " · " + res.server_version : ""}). Table ${res.table_exists ? "exists" : "will be created on save"}.`;
          showLogBanner(msg, "ok");
          toast("Database connection succeeded", "success");
        } else {
          const msg = `Connection failed (${res.error}): ${res.detail || "Unable to reach database."}`;
          showLogBanner(msg, "err");
          toast(msg, "error");
        }
      } catch (err) {
        const msg = err.detail ? `${err.message}: ${err.detail}` : `Connection test failed: ${err.message}`;
        showLogBanner(msg, "err");
        toast(msg, "error");
      } finally {
        btn.disabled = false;
        btn.removeAttribute("aria-busy");
      }
    });
    $("log-save-btn").addEventListener("click", async () => {
      if (!state.loggingConfig || !hasPerm("logging:manage")) return;
      const btn = $("log-save-btn");
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      try {
        const res = await api("/api/logging/config", {
          method: "POST",
          body: {
            base_version: state.loggingConfig.version ?? 0,
            test_before_save: true,
            migrate_existing: $("log-migrate-on-save").checked,
            config: readLoggingDraftFromForm(),
          },
        });
        state.loggingConfig = res;
        state.loggingDraft = cloneLoggingConfig(res.config);
        state.loggingDirty = false;
        $("log-password").value = "";
        $("log-clear-password").checked = false;
        $("log-migrate-on-save").checked = false;
        renderLoggingConfig(false);
        let msg = `Saved database logging config v${res.version} (${res.config.target_label}).`;
        if (res.migration) {
          msg += ` Migrated ${res.migration.migrated} row(s), skipped ${res.migration.skipped}.`;
        }
        if (res.migration_error) {
          msg += ` Migration error: ${res.migration_error}`;
          showLogBanner(msg, "err");
          toast(msg, "error");
        } else {
          showLogBanner(msg, "ok");
          toast(`Saved logging config v${res.version}`, "success");
        }
      } catch (err) {
        const msg = err.message === "config_version_conflict"
          ? "Logging config changed remotely. Click Reload and retry."
          : err.detail
            ? `Could not save logging config: ${err.detail}`
            : `Could not save logging config: ${err.message}`;
        showLogBanner(msg, "err");
        toast(msg, "error");
      } finally {
        btn.disabled = false;
        btn.removeAttribute("aria-busy");
      }
    });
    $("log-migrate-btn").addEventListener("click", async () => {
      if (!await confirmAction("Migrate local logs", "Copy existing logs and audit events from local storage into the currently saved target log database? Duplicate records are skipped automatically.", "Migrate logs")) return;
      const btn = $("log-migrate-btn");
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      try {
        const res = await api("/api/logging/migrate", { method: "POST", body: {} });
        const msg = `Migration complete: ${res.migrated} copied, ${res.skipped} skipped (${res.total_target} total in target).`;
        showLogBanner(msg, "ok");
        toast(msg, "success");
        refreshAll();
      } catch (err) {
        const msg = err.detail ? `Migration failed: ${err.detail}` : `Migration failed: ${err.message}`;
        showLogBanner(msg, "err");
        toast(msg, "error");
      } finally {
        btn.disabled = Boolean(state.loggingConfig?.config?.uses_builtin_ledger);
        btn.removeAttribute("aria-busy");
      }
    });
    $("log-purge-btn").addEventListener("click", async () => {
      const days = Number.parseInt($("log-retention-days").value, 10);
      if (!Number.isInteger(days) || days <= 0) {
        toast("Enter a retention period of at least 1 day to purge old logs.", "error");
        return;
      }
      if (!await confirmAction("Purge expired logs", `Delete activity log entries older than ${days} day${days === 1 ? "" : "s"} from the active log database? This cannot be undone.`, "Purge logs")) return;
      const btn = $("log-purge-btn");
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      try {
        const res = await api("/api/logging/purge", { method: "POST", body: { retention_days: days } });
        const msg = `Purged ${res.deleted} log row(s) older than ${res.retention_days} days.`;
        showLogBanner(msg, "ok");
        toast(msg, "success");
        refreshAll();
      } catch (err) {
        toast(`Purge failed: ${err.message}`, "error");
      } finally {
        btn.disabled = false;
        btn.removeAttribute("aria-busy");
      }
    });
    $("access-tab-users").addEventListener("click", () => setAccessTab("users"));
    $("access-tab-roles").addEventListener("click", () => setAccessTab("roles"));
    ["users-search", "users-role-filter", "users-status-filter"].forEach((id) => {
      $(id).addEventListener("input", renderUsers);
    });
    $("roles-search").addEventListener("input", renderRoles);

    $("user-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const editing = state.editingUsername;
      if (editing) {
        const body = {
          display_name: $("usr-display").value.trim(),
          email: $("usr-email").value.trim(),
          role_id: $("usr-role").value,
          tenant: $("usr-tenant").value.trim(),
          environment: $("usr-env").value.trim(),
          pool: $("usr-pool").value.trim(),
          binding: $("usr-binding").value.trim(),
          enabled: $("usr-enabled").checked,
        };
        await submitOperation(e.currentTarget, `/api/users/${encodeURIComponent(editing)}/update`, body, `Updated user ${editing}`);
      } else {
        const body = {
          username: $("usr-username").value.trim(),
          display_name: $("usr-display").value.trim(),
          email: $("usr-email").value.trim(),
          role_id: $("usr-role").value,
          password: $("usr-password").value,
          tenant: $("usr-tenant").value.trim(),
          environment: $("usr-env").value.trim(),
          pool: $("usr-pool").value.trim(),
          binding: $("usr-binding").value.trim(),
          enabled: $("usr-enabled").checked,
        };
        await submitOperation(e.currentTarget, "/api/users", body, `Created user ${body.username}`);
      }
    });

    $("user-password-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const uname = $("pw-username").value.trim();
      await submitOperation(
        e.currentTarget,
        `/api/users/${encodeURIComponent(uname)}/password`,
        { password: $("pw-new").value },
        `Updated password for ${uname}`
      );
    });

    $("role-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const perms = [...$("role-perms-grid").querySelectorAll("input[name=perm]:checked")].map((i) => i.value);
      const body = {
        role_id: $("role-id").value.trim(),
        name: $("role-name").value.trim(),
        description: $("role-desc").value.trim(),
        permissions: perms,
      };
      await submitOperation(e.currentTarget, "/api/roles", body, `Saved role ${body.name}`);
    });

    const markConfigDirty = () => {
      if (!state.configDraft) return;
      const ttl = Number.parseInt($("cfg-ttl").value, 10);
      state.configDraft.publish_defaults = {
        tenant: $("cfg-tenant").value.trim(),
        environment: $("cfg-env").value.trim(),
        pool: $("cfg-pool").value.trim(),
        binding: $("cfg-binding").value.trim(),
        os: $("cfg-os").value,
        ttl_days: Number.isFinite(ttl) ? ttl : 30,
        enqueue_now: $("cfg-enqueue").checked,
        pair_local_keys: $("cfg-pair-keys").checked,
        sync_local_db_bindings: false,
        bundle_db_connections: $("cfg-bundle-db").checked,
      };
      state.configDirty = true;
      const sharedVer = state.studioConfig?.shared?.version || 0;
      $("cfg-version-label").textContent = `Shared config · v${sharedVer} (unsaved edits)`;
    };
    ["cfg-tenant", "cfg-env", "cfg-pool", "cfg-binding", "cfg-os", "cfg-ttl", "cfg-enqueue", "cfg-pair-keys", "cfg-bundle-db"].forEach((id) => {
      $(id).addEventListener("input", markConfigDirty);
      $(id).addEventListener("change", markConfigDirty);
    });
    $("cfg-reload-btn").addEventListener("click", () => {
      state.configDirty = false;
      state.configDraft = null;
      refreshAll();
    });
    $("cfg-copy-url").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($("cfg-console-url").value);
        toast("Console URL copied", "success");
      } catch {
        toast(`Copy URL manually: ${$("cfg-console-url").value}`, "error");
      }
    });
    $("cfg-add-context").addEventListener("click", () => openCfgContextModal());
    $("cfg-add-conn").addEventListener("click", () => openCfgConnModal());
    $("cfg-context-form").addEventListener("submit", (e) => {
      e.preventDefault();
      if (!state.configDraft) state.configDraft = cloneSharedConfig({});
      const name = $("ctx-name").value.trim();
      state.configDraft.contexts[name] = $("ctx-body").value;
      state.configDirty = true;
      closeModals();
      renderStudioConfig(true);
      toast(`Context "${name}" added to draft`, "info");
    });
    $("cfg-conn-form").addEventListener("submit", (e) => {
      e.preventDefault();
      if (!state.configDraft) state.configDraft = cloneSharedConfig({});
      const profile = {
        name: $("conn-name").value.trim(),
        provider: $("conn-provider").value,
        driver: $("conn-driver").value.trim(),
        host: $("conn-host").value.trim(),
        port: $("conn-port").value.trim(),
        database: $("conn-db").value.trim(),
        username: $("conn-user").value.trim(),
        password_env: $("conn-pw-env").value.trim(),
        extra: $("conn-extra").value.trim(),
        use_tls: $("conn-tls").checked,
        integrated_auth: $("conn-integrated").checked,
      };
      const idx = state.configDraft.connections.findIndex((c) => c.name === profile.name);
      if (idx >= 0) state.configDraft.connections[idx] = profile;
      else state.configDraft.connections.push(profile);
      state.configDirty = true;
      closeModals();
      renderStudioConfig(true);
      toast(`Profile "${profile.name}" added to draft`, "info");
    });
    $("cfg-save-btn").addEventListener("click", async () => {
      if (!state.studioConfig || !hasPerm("studio:sync_write")) return;
      markConfigDirty();
      const btn = $("cfg-save-btn");
      btn.disabled = true;
      try {
        const res = await api("/api/studio/config", {
          method: "POST",
          body: {
            scope: "shared",
            base_version: state.studioConfig.shared?.version ?? 0,
            config: state.configDraft,
          },
        });
        state.studioConfig = res;
        state.configDraft = cloneSharedConfig(res.shared?.config || {});
        state.configDirty = false;
        renderStudioConfig(false);
        toast(`Saved shared Studio config v${res.shared?.version || 0}`, "success");
      } catch (err) {
        toast(err.message === "config_version_conflict"
          ? "Shared config changed remotely. Click Reload and retry."
          : `Could not save config: ${err.message}`, "error");
      } finally {
        btn.disabled = !hasPerm("studio:sync_write");
      }
    });

    $("ag-auth").addEventListener("change", toggleAuthFields);
    ["ag-id", "ag-tenant", "ag-env", "ag-pool"].forEach((id) => {
      $(id).addEventListener("input", updateInstallSnippet);
    });

    $("enqueue-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("enqueue-error").classList.add("hidden");
      const dueRaw = $("enq-due").value.trim();
      const selectedJob = $("enq-job").value;
      const body = {
        run_id: $("enq-run-id").value.trim(),
        digest: $("enq-digest").value.trim().toLowerCase(),
        tenant: $("enq-tenant").value.trim(),
        environment: $("enq-env").value.trim(),
        pool: $("enq-pool").value.trim(),
        binding: $("enq-binding").value.trim(),
        os: $("enq-os").value,
      };
      if (selectedJob) body.job_id = selectedJob;
      if (dueRaw) body.due = Number(dueRaw);
      await submitOperation(e.currentTarget, "/api/runs/enqueue", body,
        run => `Run ${run.run_id} · ${runLabels[run.state]}`);
    });

    $("job-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("job-error").classList.add("hidden");
      const body = {
        job_id: $("job-id").value.trim(),
        name: $("job-name").value.trim(),
        digest: $("job-digest").value.trim().toLowerCase(),
        tenant: $("job-tenant").value.trim(),
        environment: $("job-env").value.trim(),
        pool: $("job-pool").value.trim(),
        binding: $("job-binding").value.trim(),
        os: $("job-os").value,
        description: $("job-desc").value.trim(),
      };
      const form = e.currentTarget;
      const existing = state.jobs.find(job => job.job_id === body.job_id);
      if (existing && !await confirmAction("Update job",
        `This will replace the catalog entry for “${existing.name}” (${body.job_id}). Existing runs and schedules will keep their release.`, "Update job")) return;
      await submitOperation(form, "/api/jobs", body, `Saved job ${body.name}`);
    });

    $("schedule-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      $("schedule-error").classList.add("hidden");
      const dueRaw = $("sch-due").value.trim();
      const body = {
        schedule_id: $("sch-id").value.trim(),
        digest: $("sch-digest").value.trim().toLowerCase(),
        tenant: $("sch-tenant").value.trim(),
        environment: $("sch-env").value.trim(),
        pool: $("sch-pool").value.trim(),
        binding: $("sch-binding").value.trim(),
        os: $("sch-os").value,
        every_seconds: Number($("sch-every").value),
      };
      if (dueRaw) body.due = Number(dueRaw);
      if (!$("sch-backlog").hidden && !await confirmAction("Start schedule in the past",
        $("sch-backlog").textContent, "Create schedule")) return;
      await submitOperation(form, "/api/schedules", body,
        schedule => `Schedule ${schedule.schedule_id} · ${schedule.enabled ? "Enabled" : "Paused"}`);
    });

    $("enroll-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("enroll-error").classList.add("hidden");
      const auth = $("ag-auth").value;
      const body = {
        agent: $("ag-id").value.trim(),
        tenant: $("ag-tenant").value.trim(),
        environment: $("ag-env").value.trim(),
        pool: $("ag-pool").value.trim(),
        volume: $("ag-volume").value.trim() || null,
        auth,
      };
      if (auth === "cert") body.client_cert_pem = $("ag-cert-pem").value;
      else body.token = $("ag-token").value;
      await submitOperation(e.currentTarget, "/api/agents/allow", body, `${$("ag-id").readOnly ? "Updated" : "Enrolled"} agent ${body.agent}`);
    });

    $("pool-lb-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      const body = {
        tenant: $("lb-tenant").value.trim(),
        environment: $("lb-env").value.trim(),
        pool: $("lb-pool").value.trim(),
        strategy: $("lb-strategy").value,
        grace_seconds: Number($("lb-grace").value),
        online_window_seconds: Number($("lb-online").value),
        reset_counters: $("lb-reset").checked,
      };
      const scope = recordScope(body);
      if (body.reset_counters && !await confirmAction("Reset dispatch counters",
        `Saving this policy will reset the dispatch history used for load balancing for every worker in ${scope}. This cannot be undone.`, "Save and reset")) return;
      await submitOperation(form, "/api/pools/policy", body, `Saved ${strategies[body.strategy]} policy for ${scope}`);
    });

    $("export-events-btn").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(state.events, null, 2)], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = el("a", { href: url, download: "pipecraft-audit-events.json" });
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });
  }

  async function init() {
    bindEvents();
    try {
      const session = await api("/api/auth/session");
      state.namedOnly = session.named_accounts_only === true;
      syncPasswordPolicy(session.password_min_length);
      if (state.namedOnly) {
        $("auth-tab-token").parentElement.classList.add("hidden");
        $("login-subtitle").textContent = "Sign in with your individual account.";
        document.querySelector(".auth-help p").textContent = "Contact your PipeCraft administrator for account access.";
        setLoginMode("user");
      }
      if (session.authenticated) setSignedIn(session);
      else setSignedOut();
    } catch (_) {
      setSignedOut();
    }
  }

  init();
})();
