# Demo script: the control plane on AWS staging

This is a step-by-step script for a live demo of the control plane running on AWS staging. It
says what to show, in what order, what to say, and exactly what to type. Plan for **about 25
minutes**: 5 to set up before the audience joins, 15 for the demo, and 5 for questions.

You don't need to understand Kubernetes or AWS to run it. Copy each command exactly as written. Where
a command contains something in `<angle brackets>`, replace the **whole thing, brackets included**,
with your own value. For example, `<your-key.pem>` becomes `~/Downloads/staging.pem`.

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
the web console, CLI and SDK use. As it runs, you narrate. Afterwards, you open the web console in a
browser and show the same tenants from the customer's and the operator's side.

---

## Part 2: The day before (15 minutes, once)

Do a full rehearsal the day before. That way you know what to expect, and you find any problem
while there is still time to fix it.

### 2.1 Check that staging is healthy

1. Open a terminal on your laptop (on a Mac: press `⌘ Space`, type `Terminal`, press Enter).
2. Connect to the EC2 instance you have been deploying from, as you normally do. For example:

   ```bash
   ssh -i <your-key.pem> ec2-user@<ec2-public-address>
   ```

3. Get the latest code:

   ```bash
   cd /home/ec2-user/multitenantcontorlplane/personalash
   git checkout main && git pull
   ```

4. Check monitoring in both regions:

   ```bash
   bash deploy/aws/deploy.sh alerts-check primary
   bash deploy/aws/deploy.sh alerts-check recovery
   ```

   **What you want to see:** for each region, the last line says `firing: none; info: none; pending: none`.
   If an alert is listed, look up its name in [`docs/runbooks/`](runbooks/), or ask for help before
   the demo.

### 2.2 Rehearse the tour

1. Run the demo tour, exactly as you will during the demo:

   ```bash
   bash deploy/aws/deploy.sh demo
   ```

2. It takes about 5 minutes. It prints chapters 0 to 9 and ends with:

   ```
   Every check passed.
   ==> verification passed
   ```

3. While it runs, read the output alongside [Part 4](#part-4-the-demo-15-minutes) below, so you
   know which part of the story each chapter is.

Each run first offboards the test tenants that earlier runs created, so the console only ever shows
the latest run.

### 2.3 Rehearse the console

Do [Part 3](#part-3-30-minutes-before-the-audience-joins) once now, end to end, so you have seen the
console work from your laptop's browser.

### 2.4 Make sure nothing else runs the tour at demo time

The staging GitHub workflow runs the same tour every day at its scheduled time, and two tours at
once get in each other's way. On the day of the demo, **don't press "Run workflow"** in GitHub
Actions while you present. The scheduled run starts every day at **06:17 UTC** (01:17 New York
time in winter): don't present between 06:15 and 06:45 UTC.

---

## Part 3: 30 minutes before the audience joins

You will use **two terminal windows** on your laptop and **one browser window**:

| Window | Purpose | Shared on screen? |
|---|---|---|
| Terminal 1, "tunnel" | Connects your browser to the console on AWS. Leave it running. | **No** |
| Terminal 2, "tour" | Runs the guided tour | Yes |
| Browser | The web console | Yes |

### 3.1 Terminal 1: open the tunnel to the console

1. Open a new terminal window on your laptop.
2. Connect to the EC2 instance **with port forwarding**. This is the same SSH command as usual,
   plus `-L 8080:localhost:8080`:

   ```bash
   ssh -i <your-key.pem> -L 8080:localhost:8080 ec2-user@<ec2-public-address>
   ```

   This makes `http://localhost:8080` on your laptop reach port 8080 on the EC2 instance.

3. On the EC2 instance, get the **operator token**. It is the platform operator's password for the
   console, so keep this window off the shared screen:

   ```bash
   cd /home/ec2-user/multitenantcontorlplane/personalash
   kubectl --context cp-staging-primary get secret -n cp cp-secrets \
     -o jsonpath='{.data.CP_ADMIN_TOKEN}' | base64 -d; echo
   ```

   It prints one long line. Select it and copy it (`⌘ C`); you'll paste it in step 3.3.

4. Start the connection from the EC2 instance to the control plane:

   ```bash
   bash deploy/aws/deploy.sh proxy primary
   ```

   It prints `API at http://localhost:8080 (console: /console) — Ctrl-C to stop` and then
   `Forwarding from 127.0.0.1:8080 -> 8080`. **Leave this window running for the whole demo.** It
   prints a line such as `Handling connection for 8080` each time the browser loads something.
   That's normal.

### 3.2 Open the console in the browser

1. In your browser, go to **http://localhost:8080/console**.
2. You should see a page titled **Control Plane**, with a **Sign in** box.
3. Also open **http://localhost:8080/docs** in a second tab. It is the interactive API reference,
   which helps if someone asks "what does the API look like?"

> If the page doesn't load, see [Troubleshooting](#troubleshooting).

### 3.3 Sign in as the platform operator

1. Click the token box in the console, paste the operator token (`⌘ V`), and click **Sign in**.
2. You'll see the **Platform** tab. It shows **Availability this month**, **Recovery drills** and
   **Tenants**.
3. Leave the browser on this page. When the tour runs, new tenants appear in the **Tenants** list by
   themselves (the console refreshes every 3 seconds while **live** is ticked, top right).

### 3.4 Terminal 2: get ready to run the tour

1. Open a second terminal window on your laptop and connect to the EC2 instance as usual (without
   `-L`):

   ```bash
   ssh -i <your-key.pem> ec2-user@<ec2-public-address>
   cd /home/ec2-user/multitenantcontorlplane/personalash
   ```

2. Make the text large enough for the audience to read: on a Mac, press `⌘ +` a few times.
3. Type the command below, but **don't press Enter yet**:

   ```bash
   bash deploy/aws/deploy.sh demo
   ```

4. Arrange your screen: Terminal 2 on the left, the browser on the right. Share only those two
   windows, or your whole screen with Terminal 1 minimized.

You are ready.

---

## Part 4: The demo (15 minutes)

### Act 1: Introduction (2 minutes, no commands)

Show the browser on the operator's **Platform** tab and say:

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

### Act 2: Run the tour (6 minutes)

Switch to **Terminal 2** and press **Enter**.

The first lines are setup (`configmap/tour configured`, `job.batch/tour created`). Then the tour
prints chapter after chapter. Lines with **✓** are checks that passed. Narrate each chapter as it
appears:

**Chapter 0: The platform** (instant)
> "It's talking to the primary region, us-east-1. The engines (Postgres, analytics, auth, storage)
> all plug into the control plane through one adapter contract."

**Chapter 1: Sign-up to a query in seconds** (about 3 seconds)
> "A developer, Dana, signs up with just an email: no credit card. She creates a project from the
> web-app template and runs real SQL against a real Postgres database. Look at the timing: from
> sign-up to the first query result is a few seconds."

Point to the browser: a tenant named `dana-…` has appeared in the **Tenants** list.

**Chapter 2: Environments are branches**
> "Production is the main branch. Dana makes a development environment, which is a copy of
> production with its own endpoint and credentials. She drops a table there, and production is
> untouched."

**Chapter 3: Scale to zero, resume on connect**
> "When the database is idle, its compute is suspended, so nothing runs and nothing is billed. The
> next connection wakes it up in about a second, with the same address and password. Usage is
> metered: those are the usage lines."

**Chapter 4: Guardrails explain themselves**
> "Every refusal says why and what to do next. You get an estimate before anything is created. Too
> large a database for the free plan is refused, so is a region outside the tenant's policy, and
> another tenant's project looks exactly like one that doesn't exist. Tenants can't even confirm
> that each other exist."

**Chapter 5: Agents act with a person's delegation**
> "AI agents are first-class. Dana creates an agent with read-only access. It reaches the platform
> through MCP, the protocol AI assistants use. It can list projects, but when it tries to suspend
> one, it is refused: the agent can never do more than both it and the person it acts for may do."

**Chapter 6: Point-in-time restore** (about 10–20 seconds)
> "Now a business customer, Acme, on a contract. Acme loads 500 orders, takes a backup, adds 25
> more, and then someone runs `DELETE FROM orders` with no WHERE clause: everything is gone.
>
> Acme restores to the second before the mistake, into a new branch, and all 525 orders are back.
> The live database is never overwritten without confirmation."

**Chapter 7: Customer-managed keys** (the slowest chapter, about 2 minutes: use the time to talk)
> "Some customers need to hold their own encryption key, so the platform never holds it. Acme keeps
> its key in its own Vault.
>
> Now Acme revokes our access to that key. Watch: the platform checks every 60 seconds here, and
> once it sees the refusal it cuts Acme's data off and seals it. The database refuses connections,
> and the API refuses credentials. The promise is: within 10 minutes of a refusal, Acme's data is
> unreadable, even to us.
>
> Then Acme restores access, and every row comes back: the same endpoint, the same password."

While you wait here, you can point to the browser: the `acme-…` tenant is in the **Tenants** list.

**Chapter 9: What the operator sees** (about 30 seconds)
> "Finally, the operator's view. Availability against target for each kind of request. Then four
> recovery drills, each run right now in a sandbox built from this exact release: losing a zone,
> losing a whole region with zero confirmed writes lost, losing a dependency, and the data plane
> keeping running while the control plane is down. 'Launch-ready' means every drill is current."

(There is no chapter 8 on staging: it stops the control plane, which is the laptop demo's job. The
`data_plane_independence` drill in chapter 9 shows the same thing.)

The tour ends with:

```
Every check passed.
==> verification passed
```

> "Every check passed. Everything you just saw went through the public API, against real Postgres
> on AWS."

The very end of the output also lists **console tokens** for Dana and Acme. You need them in the
next act. The operator line says `(not printed here)` on purpose: that token never goes on screen.

### Act 3: The same story in the console (5 minutes)

**1. The operator's view (you are already signed in)**

- Click the **Platform** tab. Show **Tenants**: `dana-…` (free plan) and `acme-…` (committed plan).
- Show **Recovery drills**: the four drills the tour just ran, each with today's date.
- Optional: click one of the **Run …** buttons (for example **Run zone_loss**) and watch it pass.

**2. Dana's view (a developer)**

1. Click **Sign out** (top right).
2. In Terminal 2, find the line `Dana (developer, free plan)   cpk_…`. Select the token that starts
   with `cpk_` (the whole word, up to the end of the line) and copy it.
3. Paste it into the console's token box and click **Sign in**.
4. Show:
   - **Projects**: `weekend-app`. Click it.
   - **Environments**: `production` and `development`.
   - **Resources**: the branch and endpoint. The endpoint state (`running` or `suspended`) is scale
     to zero, live.
   - **Backups** and **Operations**: every action the tour took, each with its steps.
   - The **Tenant** tab, then **Audit log**: who did what, and whether it was allowed.

> "Everything the tour did is visible to the customer, and every decision is in the audit log."

**3. Acme's view (a business customer with its own key)**

1. **Sign out**, copy the token on the line `Acme (committed plan, own key)`, paste it, **Sign in**.
2. Open the project **orders**. Under **Resources**, the branch **before-delete** is the restored
   copy from chapter 6.
3. Click the **Tenant** tab. **Customer-managed key** shows the key's recent history, newest first:
   `refused` → `access cut` → `sealed` → `accepted again` → `restored`, each with its time.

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

1. In **Terminal 1**, press `Ctrl C` to stop the tunnel, then type `exit`.
2. In **Terminal 2**, type `exit`.
3. Nothing else needs cleaning up. The test tenants stay until the next tour run (daily, or the next
   `deploy.sh demo`), which offboards them and retires Acme's key.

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
| The browser says "This site can't be reached" at `localhost:8080` | Terminal 1 must be running `deploy.sh proxy primary`, and you must have connected with `-L 8080:localhost:8080`. If Terminal 1 shows its prompt again (`$`), run `bash deploy/aws/deploy.sh proxy primary` again. If SSH itself dropped, redo step 3.1. |
| `bind: address already in use` when you SSH with `-L` | Something on your laptop already uses port 8080, such as the laptop demo (`demo/demo.sh down` stops it). Or use another port: `-L 9090:localhost:8080`, and then open `http://localhost:9090/console`. |
| Terminal 1 printed `lost connection to pod` | The API restarted (for example, because a deploy ran). Press `Ctrl C` if needed, then run `bash deploy/aws/deploy.sh proxy primary` again and reload the page. |
| The console says the token is invalid | Copy it again with nothing extra: no spaces and no line break. Tenant tokens start with `cpk_`. Dana's and Acme's tokens stop working when the next tour run offboards them, so use the tokens from the **latest** run. |
| The tour prints `✗` or `FAILED` | Stay calm: "This is a live system, and the tour checks itself; here's the check that failed." Carry on to the console. Afterwards, run `bash deploy/aws/deploy.sh alerts-check primary` and look up the alert in `docs/runbooks/`. |
| The tour seems stuck at chapter 7 for a minute | That's normal: the platform checks the key every 60 seconds. Keep talking (see the chapter 7 script). |
| `error: ... job.batch "tour" not found`, or the tour stops partway | Another tour started at the same time (usually the GitHub workflow). Wait until it finishes, then run `bash deploy/aws/deploy.sh demo` again. |
| `Unable to locate credentials` or `ExpiredToken` | The EC2 instance's AWS credentials aren't set up in this terminal. Use the same terminal setup you used to deploy. |
