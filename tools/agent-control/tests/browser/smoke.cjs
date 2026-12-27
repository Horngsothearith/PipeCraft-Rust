"use strict";
const { chromium } = require("playwright-core");
const path = require("node:path");
const fs = require("node:fs");
const assert = require("node:assert/strict");
const args = JSON.parse(fs.readFileSync(0, "utf8"));
const warnings = [],
  errors = [],
  shots = [];
const heights = {
  320: 658,
  360: 740,
  375: 812,
  390: 844,
  412: 915,
  430: 932,
  568: 320,
  768: 1024,
  844: 390,
  932: 430,
  1024: 768,
  1280: 800,
  1366: 768,
  1440: 960,
  1536: 864,
  1920: 1080,
};
const warn = (scope, msg) => {
  const it = scope + ": " + msg;
  warnings.push(it);
  console.log("WARN " + it);
};
const error = (scope, msg) => {
  const it = scope + ": " + msg;
  errors.push(it);
  console.log("ERROR " + it);
};
const file = (name) => path.join(args.out, name);
const settle = async (page) =>
  page.evaluate(async () => {
    await document.fonts.ready;
    await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  });
async function snapshot(page, name, fullPage = false) {
  await settle(page);
  const measurements = await page.evaluate(() => {
    const root = document.documentElement,
      viewWidth = root.clientWidth;
    const issues = [];
    const signIn = document.querySelector("#login-submit");
    if (
      signIn.getClientRects().length &&
      root.clientHeight >= 320 &&
      document.querySelector("#login-error").classList.contains("hidden") &&
      signIn.getBoundingClientRect().bottom > root.clientHeight + 1
    )
      issues.push("sign in below fold");
    if (root.scrollWidth > viewWidth + 1)
      issues.push("document overflow " + (root.scrollWidth - viewWidth) + "px");
    const content = document.querySelector(".content");
    if (
      content.getClientRects().length &&
      getComputedStyle(content).overflowY === "auto" &&
      (root.scrollHeight > root.clientHeight + 1 || window.scrollY > 0)
    )
      issues.push("mobile document scrolls outside the content area");
    const activeDialog = document.querySelector("dialog[open]");
    const ids = new Set();
    for (const el of document.querySelectorAll("[id]")) {
      if (ids.has(el.id)) issues.push("duplicate id " + el.id);
      ids.add(el.id);
    }
    for (const el of document.querySelectorAll(
      "main,.content,.main-area,.app-shell,.topbar,.panel,.modal,.drawer,dialog,.table-wrap,button,input:not([type=hidden]),textarea,select",
    )) {
      const box = el.getBoundingClientRect();
      if (!el.getClientRects().length || box.width === 0 || box.height === 0) continue;
      if (el.closest("[inert]") || (activeDialog && !activeDialog.contains(el))) continue;
      const label = el.id || el.className || el.tagName;
      if (
        el.scrollWidth > el.clientWidth + 2 &&
        el.matches(
          "main,.content,.main-area,.app-shell,.topbar,.panel,.modal,.drawer,dialog,.table-wrap,button",
        )
      ) {
        issues.push(label + " overflow " + (el.scrollWidth - el.clientWidth) + "px");
      }
      if (
        !el.closest(".table-wrap,aside,.sidebar,.nav,.toolbar-filters") &&
        (box.left < -1 || box.right > viewWidth + 1)
      )
        issues.push(label + " outside viewport");
      if (
        el.matches("button") &&
        !(
          el.innerText.trim() ||
          el.getAttribute("aria-label") ||
          el.getAttribute("aria-labelledby") ||
          el.title
        )
      )
        issues.push(label + " missing accessible name");
    }
    return {
      issues: [...new Set(issues)].slice(0, 15),
      width: viewWidth,
      height: root.clientHeight,
      scroll: root.scrollHeight,
    };
  });
  for (const issue of measurements.issues) warn(name, issue);
  await page.screenshot({ path: file(name + ".png"), fullPage, animations: "disabled", caret: "hide" });
  if (args.axe) {
    const violations = await page.evaluate(async () => {
      const result = await window.axe.run(document, {
        runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] },
      });
      return result.violations.map((v) => ({
        id: v.id,
        impact: v.impact,
        nodes: v.nodes.map((n) => ({ target: n.target, why: n.failureSummary })).slice(0, 10),
      }));
    });
    for (const v of violations) warn(name, v.id + " " + v.nodes[0].target.join(" ") + " " + v.nodes[0].why);
    measurements.axe = violations;
  }
  shots.push({ name, ...measurements });
}
async function navigate(page, view) {
  const item = page.locator('[data-view="' + view + '"]').first();
  const mobile = page.locator("#nav-toggle");
  if ((await mobile.isVisible()) && (await mobile.getAttribute("aria-expanded")) !== "true")
    await mobile.click();
  await item.click();
  await page.locator("#view-" + view).waitFor({ state: "visible" });
  await page.locator("#loading-view").waitFor({ state: "hidden" });
  if (view !== "overview")
    await page
      .locator("#" + view + "-table-body tr")
      .first()
      .waitFor({ state: "visible" });
  await settle(page);
}
async function testDialog(page, name, trigger, selector) {
  if (!(await trigger.count())) {
    warn(name, "missing dialog trigger");
    return;
  }
  await trigger.first().click();
  const dlg = page.locator(selector);
  await dlg.waitFor({ state: "visible" });
  const check = async () => dlg.evaluate((el) => el.contains(document.activeElement));
  if (!(await check())) warn(name, "focus not moved into dialog");
  if (selector === "#run-drawer-backdrop") {
    await page.locator("#drawer-body > *").first().waitFor();
    const button = page.locator("#drawer-refresh");
    if (await button.isVisible()) {
      const runId = await page.locator("#drawer-run-id").textContent();
      await Promise.all([
        page.waitForResponse((r) => new URL(r.url()).pathname === "/api/runs/" + runId),
        button.click(),
      ]);
      await page.locator("#drawer-body:not([aria-busy=true])").waitFor();
      if (!(await check())) warn(name, "drawer refresh lost keyboard focus");
    }
  }
  await snapshot(page, name);
  await page.keyboard.press("Shift+Tab");
  if (
    !(await check()) &&
    !(await page.evaluate(() => document.activeElement === document.body && !document.hasFocus()))
  )
    warn(name, "focus escaped dialog");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Escape");
  try {
    await dlg.waitFor({ state: "hidden", timeout: 500 });
  } catch {
    warn(name, "Escape did not dismiss");
    const closer = dlg.locator("[data-close-modal], #drawer-close, [data-close-dialog]").first();
    await closer.click();
  }
  if (
    !(await trigger
      .first()
      .evaluate((el) => el === document.activeElement || el.contains(document.activeElement)))
  )
    warn(name, "focus did not return to trigger");
}
async function mutations(page, prefix) {
  const crypto = require("node:crypto");
  const random = () => crypto.randomBytes(32).toString("hex");
  const submitted = [];
  const name = "qa-" + random().slice(0, 8);
  const digest = random();
  async function post(endpoint, action) {
    const [resp] = await Promise.all([
      page.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === endpoint),
      action(),
    ]);
    assert.equal(resp.status(), 200, endpoint + " response status");
    assert.ok((await resp.request().allHeaders())["x-pipecraft-csrf"], "missing CSRF on " + endpoint);
    submitted.push(endpoint);
    return resp.json();
  }
  async function submit(id, endpoint) {
    const result = await post(endpoint, () => page.locator("#" + id + "-form [type=submit]").click());
    await page.locator("#modal-" + id).waitFor({ state: "hidden" });
    return result;
  }
  async function open(id) {
    await page
      .locator('[data-open-modal="' + id + '"]:visible')
      .first()
      .click();
    await page.locator("#modal-" + id).waitFor({ state: "visible" });
  }
  const fill = (id, text) => page.locator("#" + id).fill(text);
  const select = (id, text) => page.locator("#" + id).selectOption(text);
  const row = (id) =>
    page
      .locator("#" + id + "-table-body tr")
      .filter({ hasText: name })
      .first();
  await page.locator(".pool-config:visible, .pool-foot button:visible").first().click();
  await select("lb-strategy", "fifo");
  await fill("lb-grace", "8");
  const policy = await submit("pool-lb", "/api/pools/policy");
  assert.equal(policy.strategy, "fifo");
  assert.equal(policy.grace_seconds, 8);
  await navigate(page, "jobs");
  await open("job");
  await fill("job-name", "Smoke " + name);
  await fill("job-id", name);
  await fill("job-digest", "bad-digest");
  assert.equal(
    await page.locator("#job-form").evaluate((f) => f.checkValidity()),
    false,
    "malformed digest accepted",
  );
  await fill("job-digest", digest);
  const job = await submit("job", "/api/jobs");
  assert.equal(job.job_id, name);
  await row("jobs").waitFor();
  await row("jobs")
    .getByRole("button", { name: /run|enqueue/i })
    .first()
    .click();
  assert.equal(await page.locator("#enq-digest").inputValue(), digest);
  await fill("enq-run-id", name + "-attempt");
  const result = await submit("enqueue", "/api/runs/enqueue");
  assert.equal(result.digest, digest);
  assert.equal(result.state, "queued");
  assert.equal(result.run_id, name + "-attempt");
  await navigate(page, "schedules");
  await open("schedule");
  await select("sch-job", name);
  await fill("sch-id", name + "-timer");
  await fill("sch-every", "3640");
  await fill("sch-due", String(Math.round(Date.now() / 1000) + 10000));
  const schedule = await submit("schedule", "/api/schedules");
  assert.equal(schedule.digest, digest);
  assert.equal(schedule.every_seconds, 3640);
  await row("schedules").waitFor();
  for (const action of ["pause", "resume"]) {
    const r = await post("/api/schedules/" + schedule.schedule_id + "/" + action, () =>
      row("schedules")
        .getByRole("button", { name: new RegExp(action, "i") })
        .click(),
    );
    assert.equal(r.enabled, action === "resume");
  }
  await navigate(page, "agents");
  await open("enroll");
  await fill("ag-id", name);
  await select("ag-auth", "token");
  await fill("ag-token", random());
  const agent = await submit("enroll", "/api/agents/allow");
  assert.equal(agent.agent, name);
  assert.equal(agent.enabled, true);
  await row("agents").waitFor();
  async function approve(action) {
    const dialog = page.locator("#action-prompt");
    await dialog.waitFor();
    const submit = page.locator("#prompt-submit");
    assert.match((await submit.innerText()).trim(), action);
    await submit.click();
    await dialog.waitFor({ state: "hidden" });
  }
  if (args.deep) {
    const agentRow = row("agents");
    const agentUri = "/api/agents/" + name + "/";
    await agentRow.getByRole("button", { name: /edit weight/i }).click();
    await page.locator("#action-prompt").waitFor();
    await snapshot(page, prefix + "-weight");
    await page.locator("#weight-value").fill("4");
    const weight = await post(agentUri + "weight", () => page.locator("#prompt-submit").click());
    assert.equal(weight.weight, 4);
    for (const act of ["drain", "undrain"]) {
      const payload = await post(agentUri + act, () =>
        agentRow.getByRole("button", { name: new RegExp("^" + act, "i") }).click(),
      );
      assert.equal(payload.draining, act === "drain");
    }
    await agentRow.getByRole("button", { name: /rotate/i }).click();
    assert.equal(await page.locator("#ag-id").evaluate((e) => e.readOnly), true);
    await select("ag-auth", "token");
    await fill("ag-token", random());
    const rotated = await submit("enroll", "/api/agents/allow");
    assert.equal(rotated.agent, name);
    assert.equal(await page.locator("#ag-token").inputValue(), "");
    await agentRow.getByRole("button", { name: /revoke/i }).click();
    await page.locator("#prompt-cancel").click();
    await page.locator("#action-prompt").waitFor({ state: "hidden" });
    await agentRow.getByRole("button", { name: /revoke/i }).click();
    const revoked = await post(agentUri + "revoke", () => approve(/^revoke/i));
    assert.equal(revoked.enabled, false);
  }
  await navigate(page, "runs");
  await fill("runs-search", name);
  await row("runs").waitFor();
  if (args.deep) {
    const cancelButton = row("runs").getByRole("button", { name: /cancel/i });
    await cancelButton.click();
    await page.locator("#action-prompt").waitFor();
    await snapshot(page, prefix + "-confirmation");
    await page.keyboard.press("Escape");
    await page.locator("#action-prompt").waitFor({ state: "hidden" });
    assert.equal(await cancelButton.isEnabled(), true);
    await cancelButton.click();
    const cancelled = await post("/api/runs/" + name + "-attempt/cancel", () => approve(/^cancel run/i));
    assert.equal(cancelled.state, "cancelled");
    await navigate(page, "jobs");
    await row("jobs")
      .getByRole("button", { name: /delete/i })
      .click();
    const deleted = await post("/api/jobs/" + name + "/delete", () => approve(/^delete/i));
    assert.equal(deleted.deleted, true);
    await row("jobs").waitFor({ state: "hidden" });
  }
  if (!args.deep) await fill("runs-search", "");
  await navigate(page, "overview");
  console.log("PASS " + prefix + " " + submitted.length + " CSRF-protected changes");
}

async function overviewChecks(page, prefix, mode) {
  const updated = async () => {
    await page.locator("#refresh-btn[aria-busy=true]").waitFor({ state: "hidden" });
    await page.locator("#loading-view").waitFor({ state: "hidden" });
  };
  await updated();
  // Keep a scheduled poll from consuming the one-shot test responses.
  if (await page.locator("#auto-refresh").isChecked()) await page.locator("#live-control").click();
  if (mode === "stress") {
    // A mature installation can have millions of historical runs. Test its counters
    // without creating a huge temporary database or changing the actual service.
    await page.route(
      "**/api/overview",
      async (route) => {
        const response = await route.fetch();
        const json = await response.json();
        json.summary.runs_total += 12345678;
        json.summary.runs_by_state.done += 12345678;
        await route.fulfill({ response, json });
      },
      { times: 1 },
    );
    await page.locator("#refresh-btn").click();
    await updated();
    assert.equal(await page.locator("#nav-runs-badge").getAttribute("title"), "12,345,862");
    assert.equal(await page.locator(".ring-caption strong").textContent(), "12.3M");
    // Scroll the next keyboard target above the mobile content area, then tab to it.
    const config = page.locator(".pool-config").nth(2);
    if (await page.locator(".content").evaluate((el) => getComputedStyle(el).overflowY === "auto")) {
      await page.locator(".pool-summary").nth(2).focus();
      await config.evaluate((el) => {
        const bottom = document.querySelector(".topbar").getBoundingClientRect().bottom;
        document.querySelector(".content").scrollBy(0, el.getBoundingClientRect().top - bottom + 32);
      });
      await page.keyboard.press("Tab");
      assert.ok(
        await config.evaluate(
          (el) =>
            document.activeElement === el &&
            el.getBoundingClientRect().top >=
              document.querySelector(".topbar").getBoundingClientRect().bottom,
        ),
      );
      await snapshot(page, prefix + "-focus");
    }
    await page.locator(".distribution-panel").evaluate((el) => el.scrollIntoView({ block: "start" }));
    await snapshot(page, prefix + "-volume");
    await page.locator("#refresh-btn").click();
    await updated();
    await page.locator("#pool-next").click();
    assert.equal(await page.locator("#pool-range").textContent(), "6–10 of 12");
    await page.fill("#pool-search", "runner-7");
    assert.equal(await page.locator(".pool-name strong").textContent(), "qa-7");
    await page.fill("#pool-search", "");
  }
  if (mode !== "empty") {
    const pool = page.locator(".pool-summary").first();
    await pool.click();
    const detail = page.locator(".pool-detail:visible");
    await detail.waitFor();
    assert.ok(await detail.locator(".worker-row").count());
    await page.locator("#refresh-btn").click();
    await updated();
    assert.equal(await pool.getAttribute("aria-expanded"), "true");
    await snapshot(page, prefix + "-workers");
    await pool.click();
    for (const [selector, view, expected] of [
      [".metric.blue", "agents", 8],
      [".metric.violet", "runs", 4],
      [".metric.amber", "runs", 3],
      [".legend-item.failed", "runs", 4],
    ]) {
      await page.locator(selector).click();
      await updated();
      assert.equal(
        await page.locator("#" + view + "-table-body tr[data-row-key]").count(),
        expected,
        selector,
      );
      if (view === "agents") {
        await page
          .locator("#view-agents .records-summary")
          .getByRole("button", { name: "Clear filters" })
          .click();
        assert.equal(await page.locator("#agents-health-filter").inputValue(), "");
      }
      await page.goBack();
      await page.locator("#view-overview").waitFor();
      await updated();
    }
    await page.locator('[data-goto-view="runs"]').click();
    await updated();
    const first = page.locator("#runs-table-body tr").first();
    const recent = await first.getAttribute("data-row-key");
    const sort = page.locator("#view-runs .record-sort");
    await sort.selectOption({ label: "Earliest due" });
    assert.notEqual(await first.getAttribute("data-row-key"), recent);
    await sort.selectOption({ index: 0 });
    await navigate(page, "overview");
  }
  if (!args.deep) {
    await page.locator("#live-control").click();
    return;
  }
  // Exercise a failed refresh without changing service data or the browser network.
  await page.route("**/api/overview", (route) => route.fulfill({ json: {} }), { times: 1 });
  await page.locator("#refresh-btn").click();
  await page.locator("#sync-error").waitFor();
  assert.equal(await page.locator("#live-label").textContent(), "Stale");
  await page.locator("#retry-sync").click();
  await page.locator("#sync-error").waitFor({ state: "hidden" });
  await page.locator("#live-control").click();
  await updated();
}

async function checkExpiry(page, prefix, token) {
  // Expire only this disposable browser's session with the enrollment form open.
  await page.locator('[data-open-modal="enroll"]:visible').first().click();
  await page.fill("#ag-id", "expired-test-only");
  await page.selectOption("#ag-auth", "token");
  await page.fill("#ag-token", "temporary-test-only");
  await page.context().clearCookies();
  const [expired] = await Promise.all([
    page.waitForResponse((r) => new URL(r.url()).pathname === "/api/agents/allow"),
    page.locator("#enroll-form [type=submit]").click(),
  ]);
  assert.equal(expired.status(), 401);
  await page.locator("#login-error").waitFor();
  assert.match(await page.locator("#login-error").textContent(), /session expired/i);
  assert.equal(await page.locator("dialog[open]").count(), 0);
  assert.equal(await page.locator("#ag-token").inputValue(), "");
  assert.equal(await page.locator("#kpi-grid > *, .records tbody tr").count(), 0);
  assert.equal(await page.locator("#login-token").evaluate((el) => document.activeElement === el), true);
  await snapshot(page, prefix + "-expired");
  await page.locator("#login-token").fill(token);
  await page.locator("#login-submit").click();
  await page.locator("#kpi-grid > *").first().waitFor();
  assert.equal(await page.locator("#login-token").inputValue(), "");
}

async function exercise(page, prefix, mode, width, token) {
  await overviewChecks(page, prefix, mode);
  await testDialog(
    page,
    prefix + "-enqueue",
    page.locator("#quick-enqueue-btn:visible, [data-open-modal=enqueue]:visible"),
    "#modal-enqueue",
  );
  if (mode !== "empty") {
    await testDialog(
      page,
      prefix + "-pool",
      page.locator(".pool-config:visible, .pool-foot button:visible"),
      "#modal-pool-lb",
    );
    if (args.deep) {
      await page.locator(".pool-config").first().click();
      await page.locator("#lb-reset").check();
      await page.locator("#pool-lb-form [type=submit]").click();
      await page.locator("#action-prompt").waitFor();
      assert.match(await page.locator("#prompt-title").textContent(), /reset dispatch/i);
      await page.locator("#prompt-cancel").click();
      await page.locator("#action-prompt").waitFor({ state: "hidden" });
      assert.equal(await page.locator("#modal-pool-lb").isVisible(), true);
      await page.keyboard.press("Escape");
    }
  }
  for (const [view, modal] of Object.entries({
    jobs: "job",
    runs: null,
    schedules: "schedule",
    agents: "enroll",
    events: null,
  })) {
    await navigate(page, view);
    await snapshot(page, prefix + "-" + view);
    const pager = page.locator("#view-" + view + " .records-pager:visible");
    if (await pager.count()) {
      const firstRow = page.locator("#" + view + "-table-body tr").first();
      const key = await firstRow.getAttribute("data-row-key");
      await pager.getByRole("button", { name: /next/i }).click();
      assert.notEqual(await firstRow.getAttribute("data-row-key"), key, "pagination did not change rows");
      await pager.getByRole("button", { name: /previous/i }).click();
      assert.equal(await firstRow.getAttribute("data-row-key"), key, "pagination did not restore rows");
    }
    const search = page.locator("#" + view + "-search");
    await search.fill("test-zero-rows-now");
    await settle(page);
    if ((await page.locator("#" + view + "-table-body tr").count()) > 1)
      warn(prefix + "-" + view, "search did not filter");
    await search.fill("");
    if (modal) {
      await testDialog(
        page,
        prefix + "-" + modal,
        page.locator('[data-open-modal="' + modal + '"]:visible'),
        "#modal-" + modal,
      );
    }
    if (args.deep && mode !== "empty" && view === "agents") {
      await page.locator('[data-open-modal="enroll"]:visible').click();
      await page.fill("#ag-id", "linux-01");
      await page.selectOption("#ag-auth", "token");
      await page.fill("#ag-token", "temporary-test-only");
      await page.locator("#enroll-form [type=submit]").click();
      await page.locator("#ag-id-problem").waitFor();
      await page.keyboard.press("Escape");
    }
    if (args.deep && mode !== "empty" && view === "schedules") {
      await page.locator('[data-open-modal="schedule"]:visible').click();
      await page.fill("#sch-id", "never-submit-backlog");
      await page.fill("#sch-due", "1");
      await page.locator("#sch-backlog").waitFor();
      await page.locator("#schedule-form [type=submit]").click();
      await page.locator("#prompt-cancel").click();
      await page.keyboard.press("Escape");
    }
    if (mode !== "empty") {
      const filters = {
        agents: [
          ["agents-os-filter", "windows", 5],
          ["agents-health-filter", "revoked", 1],
        ],
        schedules: [["schedules-status-filter", "paused", 1]],
      };
      for (const [id, value, expected] of filters[view] || []) {
        if (!(await page.locator("#" + id).count())) continue;
        await page.selectOption("#" + id, value);
        const count = await page.locator("#" + view + "-table-body tr").count();
        if (count !== expected)
          warn(prefix + "-" + view, id + " expected " + expected + " rows, got " + count);
        await page.selectOption("#" + id, "");
      }
    }
    if (view === "runs" && mode !== "empty") {
      await page.selectOption("#runs-state-filter", "failed");
      await page.locator("#refresh-btn[aria-busy=true]").waitFor({ state: "hidden" });
      const rows = page.locator("#runs-table-body tr");
      const n = await rows.count();
      if (n !== 4) warn(prefix + "-runs", "expected 4 failed runs, got " + n);
      assert.equal(await rows.getByRole("button", { name: /^Cancel run/i }).count(), 0);
      assert.equal(await rows.getByRole("button", { name: /^Details for run/i }).count(), 4);
      await snapshot(page, prefix + "-filtered");
      const first = rows.first().locator("td:first-child");
      const button = first.locator("button:visible, a:visible").first();
      await testDialog(
        page,
        prefix + "-drawer",
        (await button.count()) ? button : first,
        "#run-drawer-backdrop",
      );
      await page.selectOption("#runs-state-filter", "");
      await page.locator("#refresh-btn[aria-busy=true]").waitFor({ state: "hidden" });
    }
    if (view === "events" && mode !== "empty") {
      const [download] = await Promise.all([
        page.waitForEvent("download"),
        page.locator("#export-events-btn").click(),
      ]);
      const exported = JSON.parse(await fs.promises.readFile(await download.path(), "utf8"));
      assert.ok(
        Array.isArray(exported) && exported.length > 0 && exported[0].action,
        "audit export returned no actions",
      );
      await download.delete();
    }
  }
  await navigate(page, "overview");
  if (args.mutate && mode !== "empty" && width === args.widths.at(-1)) await mutations(page, prefix);
  if (args.deep) await checkExpiry(page, prefix, token);
  if (await page.locator("#nav-toggle").isVisible()) {
    const logout = page.locator("#logout-btn");
    const available = await logout.evaluate((el) => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.right > 0 && r.left < innerWidth && !el.closest("[inert]");
    });
    if (!available) await page.locator("#nav-toggle").click();
  }
  await page.locator("#logout-btn").click();
  await page.locator("#auth-screen").waitFor({ state: "visible" });
  await page.reload();
  await page.locator("#auth-screen").waitFor({ state: "visible" });
  assert.equal(await page.locator("#login-token").inputValue(), "");
}
async function scenario(browser, sc, width) {
  const { mode, url, token } = sc;
  const prefix = mode + "-" + width;
  const height = heights[width] || 900;
  const mobile = width < 850 || height < 500;
  const context = await browser.newContext({
    viewport: { width, height },
    deviceScaleFactor: 1,
    hasTouch: mobile,
    isMobile: mobile,
    reducedMotion: "reduce",
    timezoneId: "UTC",
    locale: "en-US",
    acceptDownloads: true,
  });
  if (args.axe) await context.addInitScript({ path: require.resolve("axe-core/axe.min.js") });
  const page = await context.newPage();
  page.setDefaultTimeout(8500);
  page.on("pageerror", (e) => error(prefix, e.message));
  page.on("console", (m) => {
    if (m.type() === "error" && !m.text().includes("status of 401")) error(prefix, m.text());
  });
  page.on("response", (r) => {
    if (
      args.deep &&
      r.status() === 401 &&
      new URL(r.url()).pathname === "/api/agents/allow" &&
      r.request().postDataJSON()?.agent === "expired-test-only"
    )
      return;
    if (r.status() >= 400 && r.url().includes("/api/"))
      error(prefix, r.status() + " " + new URL(r.url()).pathname);
  });
  await page.route("**/*", (r) => {
    if (
      r
        .request()
        .url()
        .startsWith(url + "/")
    )
      return r.continue();
    error(prefix, "unexpected remote request");
    return r.abort();
  });
  try {
    await page.goto(url);
    await page.locator("#login-token").waitFor({ state: "visible" });
    if (mode !== "empty") await snapshot(page, prefix + "-login");
    await page.locator("#login-token").fill(token);
    const [ov] = await Promise.all([
      page.waitForResponse(url + "/api/overview"),
      page.locator("#login-form button[type=submit]").click(),
    ]);
    assert.equal(ov.status(), 200);
    await page.locator("#view-overview").waitFor({ state: "visible" });
    await page.locator("#kpi-grid > *").first().waitFor({ state: "visible" });
    await page.reload();
    await page.locator("#kpi-grid > *").first().waitFor({ state: "visible" });
    await snapshot(page, prefix + "-overview");
    // Only the supplemental full-length capture expands the mobile scroll area.
    await page.screenshot({
      path: file(prefix + "-full.png"),
      animations: "disabled",
      fullPage: true,
      style: ".main-area { height: auto !important; }",
    });
    if (!args.quick) {
      const toggle = page.locator("#nav-toggle");
      if ((await toggle.isVisible()) && (await toggle.getAttribute("aria-expanded")) === "false") {
        await toggle.click();
        await snapshot(page, prefix + "-navigation");
        await page.keyboard.press("Escape");
        if ((await toggle.getAttribute("aria-expanded")) === "true") {
          warn(prefix + "-navigation", "Escape did not close menu");
          await toggle.click();
        }
      } else if (await toggle.isVisible()) {
        await toggle.click();
        await page.locator("#app-shell.compact").waitFor();
        await snapshot(page, prefix + "-compact");
        await toggle.click();
        assert.equal(await toggle.getAttribute("aria-expanded"), "true");
      }
      const live = page.locator("#live-control");
      if (await live.isVisible()) {
        await live.click();
        assert.equal(await page.locator("#auto-refresh").isChecked(), false);
        await Promise.all([
          page.waitForResponse(url + "/api/overview"),
          page.locator("#refresh-btn").click(),
        ]);
        await live.click();
        assert.equal(await page.locator("#auto-refresh").isChecked(), true);
      }
      await exercise(page, prefix, mode, width, token);
    }
    console.log("PASS " + prefix);
  } catch (e) {
    error(prefix, e.stack.replaceAll(token, "[temporary test token]").slice(0, 2000));
    await page.screenshot({ path: file(prefix + "-error.png") }).catch(() => {});
  } finally {
    await context.close();
  }
}
async function main() {
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  try {
    for (const sc of args.scenarios) {
      for (const width of args.widths) await scenario(browser, sc, width);
    }
    fs.writeFileSync(file("report.json"), JSON.stringify({ shots, warnings, errors }, null, 2));
    console.log(
      "Screens checked: " + shots.length + ", warnings: " + warnings.length + ", errors: " + errors.length,
    );
    process.exitCode = Number(errors.length > 0 || (args.strict && warnings.length > 0));
  } finally {
    await browser.close();
  }
}
main().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
