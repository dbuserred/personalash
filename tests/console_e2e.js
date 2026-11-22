// Drives the web console in Chromium: sign in with a token, create a project from a template,
// wait for its operation, open it. Usage: node console_e2e.js <url> <token>
const { chromium } = require("playwright");

(async () => {
  const [url, token] = process.argv.slice(2);
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  try {
    await page.goto(url + "/console");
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
    // The tenant view: plan, usage and the audit log, including this console's own actions.
    await page.click('[data-tab="tenant"]');
    await page.waitForSelector("#tinfo dt");
    await page.waitForSelector("#audit tr:has-text('credentials.reveal')");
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
