# Demo script: the control plane on AWS staging

This is a step-by-step script for a live demo of the control plane running on AWS staging. It
says what to show, in what order, what to say, and exactly what to type. Plan for **about 25
minutes**: 2 to get ready, 18 for the demo, and 5 for questions.

Setup is done **once** ([Part 2](#part-2-one-time-setup-20-minutes)). After that, every demo is the
short checklist in [Part 3](#part-3-before-each-demo-2-minutes), as many times as you like.

You don't need to understand Kubernetes or AWS to run it. Copy each command exactly as written. Where
an instruction contains something in `<angle brackets>`, replace the **whole thing, brackets
included**, with your own value. For example, `http://<public-ip>:8080` becomes
`http://3.91.20.15:8080`.

The script assumes you use **EC2 Instance Connect**, the terminal that opens in a browser tab from
the AWS console, to work on the EC2 instance you deploy from.

**Copying and pasting in an EC2 Instance Connect terminal:** select text with the mouse, then press
`Ctrl C` (`⌘ C` on a Mac). To paste, press `Ctrl Shift V` (`⌘ V` on a Mac), or right-click and
choose **Paste**. If your browser asks for permission to use the clipboard, click **Allow**.

> Running the demo on a laptop with no AWS? That is a different, offline demo: see
> [`demo/README.md`](../demo/README.md). This script is for the real AWS staging deployment.

---

## Part 1: The story you are telling

Read this once before the demo. It is what you say between the commands.

**The problem.** A database platform (think "Postgres as a service") has thousands of customers,
called *tenants*. Each tenant creates *projects*, and each project has databases. Something has to
create those databases, keep tenants from seeing each other, meter usage, enforce limits, take
backups, restore them, and keep all of it working when a machine, a zone or a whole AWS region
fails. That something is the **control plane**.

**The key idea.** The control plane *manages* databases, but it is **not on the data path**.
Customers' applications talk to their databases directly. If the control plane goes down, every
running database keeps serving. That is why the control plane can be upgraded, failed over or
restarted without customers noticing.

**What is running right now.**

```
                 AWS us-east-1 (primary)                     AWS us-east-2 (recovery)
   ┌──────────────────────────────────────────┐     ┌──────────────────────────────────────────┐
   │ Control plane: API ×2, controller        │     │ Control plane: standby (takes over if    │
   │ Engine: Postgres, 3 instances, 3 zones   │ ──► │ us-east-1 is lost)                       │
   │ Control plane store: RDS, Multi-AZ       │sync │ Engine: replica of us-east-1             │
   │ Monitoring: Prometheus + Alertmanager    │     │ Monitoring: Prometheus + Alertmanager    │
   └──────────────────────────────────────────┘     └──────────────────────────────────────────┘
```

- Two AWS regions, each with a Kubernetes cluster (EKS) across three availability zones.
- Every change a customer is told succeeded (a "confirmed write") is already copied to the
  recovery region before the customer hears "done". Losing us-east-1 loses **zero** confirmed
  writes.
- Everything was deployed from this repository by Terraform and one script, `deploy/aws/deploy.sh`.
  A GitHub Actions workflow builds, deploys and verifies it.

**The demo in one sentence.** "Watch a developer go from signing up to running SQL in seconds, then
watch the platform protect that data: from a bad `DELETE`, from a customer pulling their encryption
key, and from losing a whole region."

**How the demo works.** A *guided tour* program runs inside the cluster. It behaves like real
customers: it signs up, creates projects and runs SQL, using **only the public API**, the same one
the web console, CLI and SDK use. It **pauses before each chapter** and names what comes next: you
tell that part of the story, then press Enter and the audience watches it happen. Afterwards, you
open the web console in a browser and show the same tenants from the customer's side.

---

## Part 2: One-time setup (20 minutes)

Do this once, ideally the day before your first demo. Nothing here needs repeating for later demos,
except the IP address in step 2.2 when you present from a different network.

### 2.1 Check that staging is healthy

1. In the AWS console, go to **EC2 → Instances**, select the instance you deploy from, click
   **Connect**, choose the **EC2 Instance Connect** tab, and click **Connect**. A terminal opens in a
   new browser tab.
2. Get the latest code:

   ```bash
   cd /home/ec2-user/multitenantcontorlplane/personalash
   git checkout main && git pull
   ```

3. Check monitoring in both regions:

   ```bash
   bash deploy/aws/deploy.sh alerts-check primary
   bash deploy/aws/deploy.sh alerts-check recovery
   ```

   **What you want to see:** for each region, the last line says `firing: none; info: none; pending: none`.
   If an alert is listed, look up its name in [`docs/runbooks/`](runbooks/), or ask for help before
   the demo.

### 2.2 Let your browser reach the console

The console runs inside the cluster on AWS. The EC2 instance passes it on to your browser on port
8080. For that, the instance's firewall (its *security group*) must let **your computer, and only
your computer,** in on port 8080:

1. In the AWS console, go to **EC2 → Instances** and click your instance.
2. In the **Details** tab, find **Public IPv4 address** and write it down. This is your
   `<public-ip>`.
3. Click the **Security** tab, then the link under **Security groups** (it starts with `sg-`).
4. Click **Edit inbound rules**, then **Add rule**, and set:
   - **Type:** `Custom TCP`
   - **Port range:** `8080`
   - **Source type:** `My IP` (AWS fills in your computer's internet address, ending in `/32`)
   - **Description:** `control plane demo`
5. Click **Save rules**.

> **Present from somewhere else, such as an office or conference Wi-Fi?** Your internet address
> changes with the network. On the demo day, edit this rule, set **Source type** to **My IP** again
> while connected to that network, and save.
>
> **Why only your IP?** The console is served over plain HTTP, without encryption. That's fine for
> the demo's test tenants, which are deleted on the next tour run, but it is why you **never sign
> in to it with the platform operator token**. The operator view is shown in the tour's output
> instead (chapter 9).

### 2.3 Keep the console running for good

In the Instance Connect tab, run:

```bash
bash deploy/aws/deploy.sh console-service install
```

It asks the EC2 instance to keep the console link running in the background, so you don't have to.
It keeps running when you close Instance Connect, restarts itself if it drops, and starts again if
the instance reboots. It ends with:

```
==> console running: http://<public-ip>:8080/console (kept running, also after a reboot)
```

Open that address in your browser: you should see a page titled **Control Plane** with a
**Sign in** box. Type `http://`, not `https://`.

> If you started a console link by hand earlier (`kubectl … port-forward …`), stop it first with
> `Ctrl C`, or the service can't use port 8080.

### 2.4 Rehearse the demo once

Run through [Part 3](#part-3-before-each-demo-2-minutes) and [Part 4](#part-4-the-demo-18-minutes)
on your own once, so you know what each chapter looks like and how long it takes.

### 2.5 Know when not to present

Two tours at once get in each other's way: each one starts by removing the test tenants the
previous tour created. So while you present, **don't press "Run workflow"** in GitHub Actions
(Actions → staging), because that runs the same tour. The workflow's daily scheduled run
(06:17 UTC) only writes a report, so it is safe.

---

## Part 3: Before each demo (2 minutes)

You will use two browser windows, side by side, both shared on screen:

| Window | What it is |
|---|---|
| **Tour** | An EC2 Instance Connect tab that runs the guided tour |
| **Console** | `http://<public-ip>:8080/console` |

1. **Console window:** open `http://<public-ip>:8080/console`. You should see the **Sign in** box.
   Leave it there: you sign in after the tour has created its tenants. If it doesn't load, see
   [Troubleshooting](#troubleshooting).
2. **Tour window:** open EC2 Instance Connect (EC2 → Instances → your instance → **Connect** →
   **Connect**), then paste and run:

   ```bash
   cd /home/ec2-user/multitenantcontorlplane/personalash
   git pull -q
   clear
   ```

3. Make the tour text large enough for the audience: press `Ctrl +` (`⌘ +` on a Mac) a few times.
4. Type the command below, but **don't press Enter yet**:

   ```bash
   bash deploy/aws/deploy.sh demo
   ```

5. Share your screen.

You are ready. Instance Connect tabs disconnect after a while with no typing. If the tour window
shows a "connection closed" message before you start, reload the tab and repeat steps 2 to 4.

## Part 4: The demo (18 minutes)

### Act 1: Introduction (2 minutes, no commands)

Show the console's sign-in page (or the API reference at `/docs`) and say:

> "This is a control plane for a multi-tenant database platform. It is running on AWS right now: a
> primary region in Virginia, us-east-1, and a recovery region in Ohio, us-east-2. Each one is a
> Kubernetes cluster across three data centres.
>
> The control plane creates and manages customers' databases, but it is not on the data path:
> applications connect to their databases directly. I'll show you what that means.
>
> Instead of clicking around, I'll run a guided tour: a program that acts like real customers, using
> only the public API, the same API this console uses. Every step is checked, and if any check fails
> the tour says so."

### Act 2: The guided tour (9 minutes)

Switch to the **tour** window and press **Enter** to run the command. After a few seconds it says:

```
  The tour is ready. Press Enter to start. It pauses before each chapter:
  press Enter to go on. (Ctrl-C stops it.)
```

**How each chapter goes:** the tour stops at a line like `⏎ next chapter: 1. Sign-up to a query in
seconds`. **Say the "Before Enter" lines below, then press Enter.** The chapter runs: lines with
**✓** are checks that passed, and lines with **⊘** are requests the platform was *meant* to refuse
(a guardrail working). A real failure is a red **✗ FAILED**. Point out the "When it prints" details, then the tour pauses again
before the next chapter. Take as long as you like at each pause.

Press **Enter** once to start: the tour first removes the previous tour's test tenants
(`earlier tour tenants offboarded: …`), then pauses before chapter 0.

**Chapter 0: The platform**
- *Before Enter:* "First, what we're talking to."
- *When it prints:* "It's the primary region, us-east-1, in the writer role. The engines
  (Postgres, analytics, auth, storage) all plug into the control plane through one adapter
  contract."

**Chapter 1: Sign-up to a query in seconds**
- *Before Enter:* "A developer, Dana, signs up with just an email address: no credit card. She'll
  create a project from a template and run real SQL. Watch the clock."
- *When it prints:* "Sign-up, a project from the web-app template, and a real query against a real
  Postgres database, in a few seconds." Point at the `first SQL result … after sign-up` line.

**Chapter 2: Environments are branches**
- *Before Enter:* "Production is the main branch. Dana wants a development environment to
  experiment in."
- *When it prints:* "Development is a copy of production with its own endpoint and credentials.
  Dana dropped a table there, and production still has all its rows."

**Chapter 3: Scale to zero, resume on connect**
- *Before Enter:* "Databases that sit idle shouldn't cost anything."
- *When it prints:* "Suspended: no compute running, nothing billed, and logins are refused. The next
  connection woke it up in about a second, with the same address and password. Those last lines
  are the metered usage."

**Chapter 4: Guardrails explain themselves**
- *Before Enter:* "What happens when someone asks for something they can't have?"
- *When it prints:* "Every refusal says why and what to do next. An estimate comes first. A
  database too big for the free plan is refused, and so is a region outside the tenant's policy.
  Another tenant's project looks exactly like one that doesn't exist: tenants can't even confirm
  that each other exist."

**Chapter 5: Agents act with a person's delegation**
- *Before Enter:* "AI agents are first-class. Dana gives an agent read-only access and lets it act
  for her."
- *When it prints:* "The agent reaches the platform through MCP, the protocol AI assistants use. It
  can list projects, but its attempt to suspend one is refused: an agent can never do more than
  both it and the person it acts for may do."

**Chapter 6: Point-in-time restore** (about 15 seconds)
- *Before Enter:* "Now a business customer, Acme, on a contract. Acme is about to have a very bad
  day."
- *When it prints:* "500 orders, a backup, 25 more orders, and then `DELETE FROM orders` with no
  WHERE clause. Acme restores to the second before the mistake, into a new branch: all 525 orders
  are back. The live database is never overwritten without confirmation."

**Chapter 7: Customer-managed keys** (about 2 minutes: the platform checks the key every 60 seconds)
- *Before Enter:* "Some customers must hold their own encryption key, so that even we can't read
  their data without them. Acme keeps its key in its own Vault. Acme is about to take our access
  away."
- *While it waits:* "The platform checks the key every 60 seconds. When it sees the refusal, it cuts
  Acme off and seals the data. The promise is: within 10 minutes of a refusal, Acme's data is
  unreadable, even to us."
- *When it prints:* "Sealed: the database and the API both refuse. Then Acme gives access back, and
  every invoice returns, with the same endpoint and the same password."

**Chapter 9: What the operator sees** (about 30 seconds)
- *Before Enter:* "Finally, the view from the people who run the platform."
- *When it prints:* "Availability against target for each kind of request. Then four recovery
  drills, each run right now in a sandbox built from this exact release: losing a zone, losing a
  whole region with zero confirmed writes lost, losing a dependency, and databases keeping running
  while the control plane is down. 'Launch-ready' means every drill is current."

(There is no chapter 8 on staging: it stops the control plane, which is the laptop demo's job. The
`data_plane_independence` drill in chapter 9 shows the same thing.)

The tour ends with:

```
Every check passed.
==> tour finished: deploy.sh tokens shows the console tokens again
```

> "Every check passed. Everything you just saw went through the public API, against real Postgres
> on AWS."

Just above that, it lists **console tokens** for Dana and Acme. You need them in the next act. The
operator line says `(not printed here)` on purpose: that token never goes on screen, and you don't
use it in the console.

### Act 3: The same story in the console (5 minutes)

**1. Dana's view (a developer)**

1. In the tour window, find the line `Dana (developer, free plan)   cpk_…`. Select the token that
   starts with `cpk_` (the whole word, up to the end of the line) and copy it. If it has scrolled
   away, run `bash deploy/aws/deploy.sh tokens`: it prints both tokens again.
2. Switch to the console tab, paste it into the token box and click **Sign in**.
3. Show:
   - **Projects**: `weekend-app`. Click it.
   - **Environments**: `production` and `development`.
   - **Resources**: the branch and endpoint. On the `main-rw` endpoint, click **Suspend**, and a
     few seconds later **Resume** (or the other way round, depending on its state): scale to zero,
     live.
   - **Backups** and **Operations**: every action the tour took, each with its steps.
   - The **Tenant** tab, then **Audit log**: who did what, and whether it was allowed.

> "Everything the tour did is visible to the customer, and every decision is in the audit log."

**2. Acme's view (a business customer with its own key)**

1. Click **Sign out** (top right), copy the token on the line `Acme (committed plan, own key)`, paste it, **Sign in**.
2. Open the project **orders**. Under **Resources**, the branch **before-delete** is the restored
   copy from chapter 6.
3. Click the **Tenant** tab. **Customer-managed key** shows the key's recent history, each with its time.
   Read it from the bottom up: `refused` → `access cut` → `sealed` → `accepted again` → `restored`.

> "That's the cut-off and the recovery you just watched, recorded for Acme and for its auditors."

### Act 4: Two regions, and how this was built (2 minutes, optional)

Show the GitHub repository in the browser:

- **Actions → staging**: the workflow that builds the image, deploys us-east-1, runs this exact tour
  as a check, verifies monitoring, then deploys us-east-2. Green runs are working deployments.
- **`deploy/aws/terraform`**: all the AWS infrastructure (two regions, Kubernetes, databases,
  networking, the deploy role) as code.
- **`docs/runbooks/`**: what an on-call engineer does for every alert, including failing over to
  us-east-2.

> "Nothing here was set up by hand: one Terraform apply and one deploy script, and a GitHub workflow
> that runs them and checks the result. If us-east-1 disappeared, there is a runbook and a single
> command to make us-east-2 the writer."

### Wrap up

> "To recap: sign-up to SQL in seconds; branches, scale to zero and guardrails for developers;
> point-in-time restore and customer-held keys for businesses; agents that can't exceed their grant;
> and a control plane that runs in two regions, loses no confirmed writes and stays off the data
> path. Questions?"

---

## Part 5: After the demo

**Nothing needs cleaning up between demos.** The console keeps running, and the test tenants stay
until the next tour removes them.

**Another demo later, without running the tour again?** Open the console and get the current
tokens with:

```bash
bash deploy/aws/deploy.sh tokens
```

They stay valid until the next tour runs (your next `deploy.sh demo`, or a staging **Run
workflow**). If it says the last tour ran in GitHub Actions, which hides tokens, run
`bash deploy/aws/deploy.sh demo` once to get usable ones.

**Done with demos for good?**
1. Stop the console service: `bash deploy/aws/deploy.sh console-service remove`.
2. Remove the port 8080 rule: EC2 → your instance → **Security** → the security group → **Edit
   inbound rules** → **Delete** next to the `control plane demo` rule → **Save rules**.

---

## Likely questions and short answers

| Question | Answer |
|---|---|
| "Is that a real database?" | Yes: Postgres 17 on AWS, running in Kubernetes with CloudNativePG, three instances across three zones. |
| "What if us-east-1 goes down?" | us-east-2 has the control plane's data, synchronously for anything confirmed, and a replica of the engine. The operator follows `docs/runbooks/region-failover.md` and redeploys us-east-2 as the writer. The `region_loss` drill tests this on every run. |
| "What happens to customers if the control plane is down?" | Their databases keep serving. They can't create or change things until it is back. |
| "How do you keep tenants apart?" | Every request is checked against the tenant, workspace and project it touches, and other tenants' things look like they don't exist (chapter 4). Each environment has its own database credentials. |
| "How long did sign-up to SQL take?" | Read it off chapter 1's output: it prints the time. |
| "Can customers use Terraform / an SDK / AI agents?" | Yes: there is a Python SDK, a CLI, a Terraform provider and an MCP server. All use the same API (`/docs`). |
| "How is it monitored?" | Prometheus and Alertmanager in each region, 24 alert rules, each with a runbook in `docs/runbooks/`. |

---

## Troubleshooting

| What you see | What to do |
|---|---|
| The browser keeps loading and then says "This site can't be reached" or "took too long to respond" | (1) Check the service: `bash deploy/aws/deploy.sh console-service status` should say `active (running)`. If it doesn't, run `bash deploy/aws/deploy.sh console-service install` again. (2) Check the address: `http://` (not `https`), the instance's **current** Public IPv4 address (it changes if the instance was stopped and started), and `:8080`. (3) The security group rule must allow **your current** IP: edit it and choose **My IP** again (step 2.2). (4) Some office and venue networks block port 8080: try a phone hotspot. |
| The browser says "This site can't be reached" for `cp-control-plane:8080` | That is the console's address inside the cluster, which older versions of the tour printed. Use `http://<public-ip>:8080/console`, and bookmark it. |
| The page worked, then stopped right after a deploy | The API restarted and the console link follows it within a few seconds. Reload the page. If it still fails, see the row above. |
| `console-service install` says the service didn't start | Usually a console link you started by hand is still using port 8080: close other Instance Connect tabs, run `pkill -f port-forward`, then install again. |
| An Instance Connect tab shows that the connection closed | It timed out after a while with no typing. Reload the tab (or reconnect from the EC2 console). If it happened during the tour, run `kubectl -n cp attach -it tour-live -c tour` to rejoin it where it was, and press Enter. |
| Sign-in says the token isn't valid, or nothing happens when you click **Sign in** | The token is from an earlier tour: each tour removes the previous tour's tenants. Run `bash deploy/aws/deploy.sh tokens` (in a second Instance Connect tab if the tour is still running) and paste the token it prints. |
| The console says the token is invalid | Copy it again with nothing extra: no spaces and no line break. Tenant tokens start with `cpk_`. Tokens stop working when the next tour removes their tenants: run `bash deploy/aws/deploy.sh tokens` for the current ones. |
| `deploy.sh tokens` says the last tour ran in GitHub Actions | GitHub Actions hides tokens in its log. Run `bash deploy/aws/deploy.sh demo` once, and use the tokens it prints. |
| The tour prints `✗` or `FAILED` | Stay calm: "This is a live system, and the tour checks itself; here's the check that failed." Carry on to the console. Afterwards, run `bash deploy/aws/deploy.sh alerts-check primary` and look up the alert in `docs/runbooks/`. |
| The tour seems stuck in chapter 7 for a minute | That's normal: the platform checks the key every 60 seconds. Keep talking (see the chapter 7 script). |
| The tour fails partway, with tenants missing | Another tour started at the same time (usually a staging **Run workflow**), and it removed this tour's tenants. Wait until the workflow finishes, then run `bash deploy/aws/deploy.sh demo` again. |
| The tour doesn't pause between chapters | It isn't running in a terminal (for example, its output was piped into another command). Run `bash deploy/aws/deploy.sh demo` on its own in Instance Connect. |
| `Unable to locate credentials` or `ExpiredToken` | The EC2 instance's AWS credentials aren't set up in this terminal. Use the same terminal setup you used to deploy. |
