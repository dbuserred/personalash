// Drives the web console in Chromium: sign in with a token, create a project from a template,
// wait for its operation, open it; then, as the operator, run a recovery drill and open its result.
// Usage: node console_e2e.js <url> <token> [operator-token]
const { chromium } = require("playwright");

(async () => {
  const [url, token, operator] = process.argv.slice(2);
  const browser = await chromium.launch();
  const page = await browser.newPage();
  // The console is also opened over plain http at an instance's address (a staging demo), where
  // browsers don't offer crypto.randomUUID (secure contexts only). The test server is on 127.0.0.1,
  // which counts as secure, so take it away to behave as that page does.
  await page.addInitScript(() => { Object.defineProperty(Crypto.prototype, "randomUUID", { value: undefined }); });
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  try {
    await page.goto(url + "/console");
    // A token that no longer works says so on the sign-in page (it used to fail silently).
    await page.fill("#token", "cpk_notarealtoken_0000000000000000");
    await page.click("#go");
    await page.waitForSelector("#err:has-text('isn\\'t valid')", { timeout: 10000 });
    await page.fill("#token", token);
    await page.click("#go");
    await page.waitForSelector("#app:not([hidden])");
    await page.fill("#pname", "from-console");
    await page.selectOption("#template", "web-app");
    await page.click("#create");
    await page.waitForSelector("#op.state-succeeded", { timeout: 30000 });
    const row = await page.waitForSelector("tr:has-text('from-console')");
    if (!(await row.innerText()).includes("ready")) throw new Error("project not shown as ready");
    await (await row.$("button")).click();
    await page.waitForSelector("#resources tr:has-text('uploads')");
    // Connection details come from the audited reveal call.
    await page.click("#resources tr:has-text('main-rw') button:has-text('Connect')");
    await page.waitForSelector("#conn:not([hidden])");
    const conn = await page.textContent("#connstr");
    if (!/postgresql:\/\/|password/.test(conn)) throw new Error("no connection details shown: " + conn);
    await page.waitForSelector("#ops tr:has-text('project.create')");
    // Scale to zero from the console: suspend the endpoint, then resume it.
    await page.click("#resources tr:has-text('main-rw') button:has-text('Suspend')");
    await page.waitForSelector("#resources tr:has-text('main-rw') button:has-text('Resume')", { timeout: 30000 });
    await page.click("#resources tr:has-text('main-rw') button:has-text('Resume')");
    await page.waitForSelector("#resources tr:has-text('main-rw') button:has-text('Suspend')", { timeout: 30000 });
    await page.waitForSelector("#ops tr:has-text('resource.resume')");
    // The tenant view: plan, usage and the audit log, including this console's own actions.
    await page.click('[data-tab="tenant"]');
    await page.waitForSelector("#tinfo dt");
    await page.waitForSelector("#audit tr:has-text('credentials.reveal')");
    if (operator) {
      // The operator view: run a drill, see it running, then what it measured against its targets.
      await page.click("#signout");
      await page.waitForSelector("#signin:not([hidden])");
      await page.fill("#token", operator);
      await page.click("#go");
      await page.waitForSelector("#drillbtns button:has-text('Run zone_loss')");
      await page.click("#drillbtns button:has-text('Run zone_loss')");
      await page.waitForSelector("#drills tr[data-drill='zone_loss'] >> text=▾ zone_loss");
      await page.waitForSelector("#drills .drill >> text=passed", { timeout: 60000 });
      await page.waitForSelector("#drills .drill >> text=measured");
      // Another drill opens on click, and closes again.
      await page.click("#drills tr[data-drill='region_loss']");
      await page.waitForSelector("#drills tr[data-drill='region_loss'] >> text=▾ region_loss");
      await page.click("#drills tr[data-drill='region_loss']");
      await page.waitForSelector("#drills .drill", { state: "detached" });
      // Tenants: active ones by default, with counts; offboarded ones on request.
      await page.waitForSelector("#tcount >> text=active");
      await page.check("#showgone");
      await page.waitForSelector("#tenants tr");
    }
    if (errors.length) throw new Error("page errors: " + errors.join("; "));
    console.log("CONSOLE-OK");
  } catch (e) {
    console.error(e.stack || String(e));
    console.error(await page.content());
    process.exitCode = 1;
  } finally {
    await browser.close();
  }
})();
