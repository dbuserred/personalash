# Demo script: the control plane on AWS staging

This is a step-by-step script for a live demo of the control plane running on AWS staging. It
says what to show, in what order, what to say, and exactly what to type. Plan for **about 27
minutes**: 2 to get ready, 20 for the demo, and 5 for questions.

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
> the demo's test tenants, which are deleted on the next tour run. The platform operator token is
> different: it controls every tenant. If you sign in as the operator (Act 3, optional), do it only
> from your own network, never public Wi-Fi, and rotate the token after your demos.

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

Run through [Part 3](#part-3-before-each-demo-2-minutes) and [Part 4](#part-4-the-demo-20-minutes)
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

## Part 4: The demo (20 minutes)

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

### Act 2: The guided tour (12 minutes)

Switch to the **tour** window and press **Enter** to run the command. After a few seconds it says:

```
  The tour is ready. Press Enter to start. It pauses before each chapter:
  press Enter to go on. (Ctrl-C stops it.)
```

**How each chapter goes:** the tour stops at a line like `⏎ next chapter: 1. Sign-up to a query in
seconds`. Every chapter below has the same five parts:

1. **The use case:** the one idea this chapter proves. Know it; you don't have to read it out.
2. **Before Enter:** what you say at the pause, to set the scene. Then press **Enter**.
3. **What the audience sees:** the lines the tour prints, and what to say about each. Lines with
   **✓** are checks that passed. Lines with **⊘** are requests the platform was *meant* to refuse, a
   guardrail working (older versions of the tour show these as a yellow ✗). A real failure is a red
   **✗ FAILED**.
4. **The takeaway:** one sentence to land the point before you press Enter again.
5. **If someone asks:** short answers to likely questions.

Take as long as you like at each pause; nothing runs until you press Enter. Numbers such as
timings, IDs and counts differ from run to run: read them off the screen.

#### Console tabs that follow the tour live (recommended)

Each browser tab keeps its own sign-in, so you can have the operator, Dana and Acme signed in at
once, one tab each, and let the audience watch the console change while the tour runs. Each tab
can only be opened once its tenant exists: the operator exists already, the tour creates Dana in
chapter 1 and Acme in chapter 6. So sign in at three pauses:

| At the pause before | Sign in tab | Token from | What the audience then sees live |
|---|---|---|---|
| **Chapter 1** (before pressing Enter to start, or at `⏎ next chapter: 1.`) | 3: the **operator** | `bash deploy/aws/deploy.sh operator-token` | **Tenants**: Dana appears in chapter 1, Acme in chapter 6 |
| **Chapter 2** | 1: **Dana** | `bash deploy/aws/deploy.sh tokens` | **weekend-app**: the development environment appears (chapter 2); the endpoint goes `suspended`, then running again (chapter 3) |
| **Chapter 7** | 2: **Acme** | `bash deploy/aws/deploy.sh tokens` (it now lists Acme too) | **Tenant** tab, **Customer-managed key**: `active` → `sealed` → `active` (chapter 7) |

How to do each one:

1. Keep a **second** Instance Connect tab open **off the shared screen**, in the repository folder:

   ```bash
   cd /home/ec2-user/multitenantcontorlplane/personalash
   ```

2. At each pause in the table, run its command there and copy the token (`tokens` prints the
   `console token for …` lines; `operator-token` prints the token on its last line).
3. Open a new browser tab at `http://<public-ip>:8080/console`, paste the token (the box shows dots,
   so it never appears on the shared screen) and click **Sign in**. Then go back to the tour window
   and press **Enter**.

You can tell the audience: *"I'll open the console as each person as soon as they exist, so you
can watch what the tour does from their side."* While Acme's key is cut off (chapter 7), Acme's
tab shows errors for its data: that is the cutoff working; they clear when the key comes back.

> Tokens belong to one tour. A new tour (`deploy.sh demo`) removes the previous tour's tenants:
> close the Dana and Acme tabs and sign in again with the new tokens. The operator token doesn't
> change. Close the off-screen tab when you're done with it.

Press **Enter** once to start. The tour first removes the previous tour's test tenants
(`earlier tour tenants offboarded: …`), then pauses before chapter 0.

---

#### Chapter 0: The platform

**The use case:** one regional control plane, and every engine and service plugs into it the same
way.

**Before Enter:**
> "Before any customer shows up, let's see what we're talking to. Everything in this demo goes
> through one public API, the same one our console, CLI, SDK, Terraform provider and AI agents use.
> No back doors."

**What the audience sees:**

| Line | What to say |
|---|---|
| `✓ region us-east-1, role writer, release …` | "This is the primary region in Virginia. *Writer* means it's the one accepting changes; Ohio is the standby. The release ID is the exact build that's running." |
| `✓ engines and services joined through one adapter contract: analytics, auth, data_api, mercury, storage, workspace` | "Six services: Postgres (we call it Mercury), analytics, authentication, a data API, file storage and workspaces. Each one plugs in through the **same adapter contract**: one way to create, change, observe, meter and delete. Adding a new engine means writing one adapter, not rebuilding the platform." |
| `console … API docs …` | "The web console and the full API reference. We'll open the console after the tour." |

**The takeaway:**
> "One control plane, one contract, one API. Everything you're about to see is a client calling it."

**If someone asks:**
- *"Where is the data?"* The customer databases run on Postgres in this cluster; the control
  plane's own records are in a managed AWS database (RDS), copied to Ohio.

---

#### Chapter 1: Sign-up to a query in seconds

**The use case:** a developer goes from nothing to running SQL on a real database in a few seconds,
with no credit card and no ticket.

**Before Enter:**
> "Meet Dana, a developer with a weekend project. She has an email address and a few minutes. No
> credit card, no sales call, no waiting for someone to provision a database. Watch the clock."

**What the audience sees:**

| Line | What to say |
|---|---|
| `▸ POST /v1/signup  dana+…@example.com` | "Dana signs up with an email address. That's all." |
| `✓ free tenant dana-… ready in … — private workspace, no card` | "In about a second she has her own **tenant**: an isolated account, with a private workspace, on the free plan." |
| `a verification email went out; until it's followed, the account has restricted egress` (only where email is set up; staging doesn't send email, so it doesn't appear there) | "A verification email is on its way. Until she clicks it, her account can't send data out to the internet. That stops someone signing up with a throwaway address to abuse free compute." On staging, say it anyway if you like: *"Dana's account starts unverified, so it can't send data out to the internet until she confirms her email."* |
| `▸ POST /v1/projects  template=web-app` and `✓ project ready in …` | "She creates a project from the **web-app template**: one request." |
| `operation op_…: … → …` | "Every change is an **operation** with named steps. If any step fails, it says which one and why, and it can be retried safely." |
| `created: mercury:branch, mercury:database, mercury:endpoint, storage:bucket` | "One template gave her a Postgres database with its main branch and a compute endpoint to connect to, plus a file storage bucket for uploads. The template also switched on user authentication and a data API: a whole backend from one request." |
| `▸ POST …/credentials:reveal  (an audited editor action)` and the `psql "postgresql://…"` line | "She asks for the connection string. Revealing a password is **audited**: there's a record of who saw it, and when." |
| `✓ first SQL result … s after sign-up (Postgres 17.12 …, 3 rows)` | **Point at the time.** "From sign-up to her first query result on a real Postgres 17 database: that number. She created a table, inserted three to-dos, and read them back." |
| `console token for Dana  cpk_…` | "That's Dana's sign-in token. We'll use it in the console later." |

**The takeaway:**
> "Sign-up to a real SQL result in a few seconds, with no card and no human in the loop. That's
> the bar for a developer platform."

**If someone asks:**
- *"Is it really Postgres?"* Yes: Postgres 17, running on AWS with three copies across three data
  centres.
- *"What stops abuse of the free plan?"* Hard limits (chapter 4), restricted egress until the
  email is verified, and per-tenant rate limits.

---

#### Chapter 2: Environments are branches

**The use case:** a safe copy of production for development, created in seconds, where mistakes
can't reach production.

**Before Enter:**
> "Dana's app has real users now, so she can't experiment on production. In most setups, a
> development copy means a new server, a dump and a restore: an afternoon's work. Here,
> environments are **branches** of the database, like branches in Git."

**What the audience sees:**

| Line | What to say |
|---|---|
| `▸ POST /v1/projects/…/environments  development, from production` | "She asks for a development environment, copied from production." |
| `✓ development ready in …: branch env-development, endpoint ep-…` | "In seconds she has a new branch with its own **endpoint**, its own address to connect to." |
| `✓ the branch starts with production's data (3 rows)` | "It starts with production's data: the same three to-dos." |
| `✓ on development: DROP TABLE todos; CREATE TABLE experiments` | "Now the scary part. On development, she drops the to-dos table entirely, and creates a new one." |
| `✓ production is untouched (3 todos)` | "Production still has all three to-dos. The branch is a real copy, not a view." |
| `✓ separate credentials per environment` | "And the two environments have **different passwords**, so a development script can't accidentally connect to production." |

**The takeaway:**
> "A production-like environment in seconds, fully isolated, so developers can break things
> without breaking customers."

**If someone asks:**
- *"Does copying a big database take long?"* Branches are made from the engine's storage, not by
  copying row by row, which is why it's seconds rather than hours.

---

#### Chapter 3: Scale to zero, resume on connect

**The use case:** idle databases cost nothing, and wake up by themselves when someone connects.

**Before Enter:**
> "Most databases sit idle most of the time: overnight, at weekends, between test runs. Paying for
> idle compute is the biggest waste in the cloud. Watch what happens to Dana's database when
> nobody is using it."

**What the audience sees:**

| Line | What to say |
|---|---|
| `▸ POST …/resources/{endpoint}:suspend` and `✓ endpoint is suspended — no compute running, nothing billed` | "We suspend it, as the platform does by itself after a few idle minutes. **No compute is running, and nothing is billed.** The data stays safely stored." |
| `✓ Postgres refuses the login: …` | "While it's asleep, it really is off: a login is refused." |
| `▸ a client connects (the connection layer asks the control plane)` and `202 resuming: target … s` | "Now Dana's app connects, as normal. The connection layer notices the database is asleep, checks Dana is within her limits and budget, and wakes it." |
| `✓ resumed and queried in … (3 rows, same endpoint and password)` | **Point at the time.** "Awake and answering in about a second, with the **same address and the same password**. Her app didn't need to change anything." |
| `usage mercury compute.cu_s …` and `usage mercury backup.byte_hour …` | "And this is the meter: compute measured in compute-unit-seconds, storage in byte-hours. Customers pay for what they actually use." |

**The takeaway:**
> "Idle costs zero, and waking up is invisible to the application. That's what makes a free plan
> affordable to run, and a paid plan cheap to buy."

**If someone asks:**
- *"What about the first user after a quiet night?"* Their first connection waits about a second;
  everything after that is normal speed.
- *"Can a customer keep a database always on?"* Yes: the idle window is a per-project setting, and
  paid plans can turn suspension off.

---

#### Chapter 4: Guardrails explain themselves

**The use case:** limits and policies are enforced on every request, and every refusal says why
and what to do next.

**Before Enter:**
> "A platform also has to say no: to things that cost too much, break policy, or belong to someone
> else. The difference is *how* it says no. Watch Dana ask for four things."

**What the audience sees:**

| Line | What to say |
|---|---|
| `▸ POST …/resources?dry_run=true  a 2 CU read replica` and `✓ estimate: {'compute.cu_s': 3600.0} → $0.00 (first hour at the requested size); nothing started` | "First she asks: *what would a read replica cost?* A dry run gives her the estimate, an hour of compute and $0 on the free plan, **before anything is created**. Costs come before commitments." |
| `▸ POST …/resources  max_cu=64 on the free plan` and `⊘ refused: invalid_request — max_cu 64 exceeds the free plan limit of 2` / `next step: Lower max_cu or upgrade.` | "Then she asks for a machine 32 times bigger than her plan allows. Refused, and look at the message: **which limit** (2 on the free plan), **why**, and **what to do next**: lower it, or upgrade." |
| `▸ POST /v1/projects  region=us-west-2 (outside the tenant's policy)` and `⊘ refused: … region us-west-2 is not allowed for this tenant` / `next step: Use one of ['us-east-1'], or ask an administrator to allow it.` | "She tries to put a project in Oregon. Her organization's **data residency policy** only allows Virginia, so it's refused, and it tells her which regions she *can* use, and who can change the rule. This is how a company keeps EU data in the EU." |
| `▸ GET another tenant's project` and `⊘ indistinguishable from a missing project: not_found — not found` | "Finally, she tries to read a project that belongs to **another company**. She gets exactly the same answer as for a project that doesn't exist. She can't even find out that it exists, so she can't probe for other customers' IDs." |

**The takeaway:**
> "Every refusal names the reason and the next step, costs come before commitments, and tenants
> can't see each other, not even by guessing IDs."

**If someone asks:**
- *"Are these marks failures?"* No: **⊘** means the platform correctly refused. A real failure is a
  red **✗ FAILED**.
- *"Where are the limits defined?"* In the plan (free, pro, committed) and the tenant's own
  policies; every limit is reported back the same way.

---

#### Chapter 5: Agents act with a person's delegation

**The use case:** AI agents get their own identity and can act for a person, but never with more
power than both the agent and that person have.

**Before Enter:**
> "Dana wants an AI assistant to keep an eye on her project. The risk with AI agents is giving them
> your full password: then the agent can do anything you can. Here, an agent is a first-class
> identity with its own permissions, and it acts *on behalf of* Dana, with limits."

**What the audience sees:**

| Line | What to say |
|---|---|
| `▸ create agent 'ops-copilot', grant it viewer on weekend-app, delegate` and `✓ delegation dlg_…: person usr_… → agent …` | "Dana creates an agent called *ops-copilot* and gives it **viewer** access: it can look, not change. Then she **delegates** to it: it may act for her." |
| `▸ POST /v1/oauth/token  RFC 8693 exchange, audience cp-mcp` and `✓ access_token for cp-mcp, expires in 300 s` | "The agent exchanges its credentials for a **short-lived token** that only works on the AI-agent interface, using the industry-standard token exchange (RFC 8693). It expires in **5 minutes**, not months." |
| `✓ MCP server control-plane-management: 5 tools this agent may use — list_projects, get_project, list_resources, get_operation, query_database` | "The agent connects through **MCP**, the protocol AI assistants such as Claude use to call tools. It sees only the **5 read-only tools** its viewer role allows: no suspend, no delete, no create." |
| `✓ tools/call list_projects → ['weekend-app']` | "It lists Dana's projects: allowed, because viewing is within its grant." |
| `✓ suspend_project refused: 'project.suspend' requires editor access` and `the person could suspend it; the agent holds only viewer, so the delegated call is denied` | "Then it tries to **suspend** the project. Dana herself could do that, but the agent only holds viewer, so it's refused. A delegated call is allowed only where **both** the person and the agent may act." |

**The takeaway:**
> "AI agents are welcome, as accountable identities with their own permissions and short-lived
> tokens, never with more power than they were given. Every call they make is in the audit log
> under both names."

**If someone asks:**
- *"Can Dana see what the agent did?"* Yes: the audit log records the agent, the person it acted
  for, and every decision (Act 3 shows the log).
- *"Can she revoke it?"* Yes, at any time: delete the delegation or the agent, and its tokens stop
  working.

---

#### Chapter 6: Point-in-time restore

**The use case:** undo a human mistake by restoring the database to the exact second before it,
without touching the live database.

**Before Enter:**
> "Now a business customer: Acme, on a committed contract. An operator onboards them. Acme loads
> its orders, and then someone has a very bad day: they run `DELETE FROM orders` and forget the
> `WHERE` clause. Every order is gone. Let's see how bad that really is."

**What the audience sees:**

| Line | What to say |
|---|---|
| `▸ operator: POST /v1/tenants  acme-…, plan committed` and `✓ Acme ready: plan committed` | "Our operator onboards Acme on a contract plan: higher limits, longer backup retention, a support commitment." |
| `✓ 500 orders loaded` | "Acme loads 500 orders." |
| `▸ nightly base backup` and `✓ backup bk_… (encrypted: True)` | "The nightly backup runs: encrypted, as every backup is." |
| `✓ 25 more orders after the backup (only in the change journal)` | "Business goes on: 25 more orders come in. These are *not* in the backup. They exist only in the database's **change journal**, which records every change as it happens." |
| `✗ DELETE FROM orders; — oops, at HH:MM:SS+1s` | **Pause here.** "And there it is: every order deleted, at that exact second." |
| `recovery window: … days, earliest …, latest …` | "Acme's recovery window: any second in the last several days can be restored." |
| `▸ POST …/resources/{branch}:restore-to-point  at=HH:MM:SS` | "Acme asks for the database **as it was one second before the mistake**." |
| `✓ restored branch 'before-delete' has 525 orders (500 from the backup + 25 replayed) in … s` | **The key moment.** "**525 orders.** 500 came from last night's backup, and the 25 that arrived afterwards were **replayed from the change journal**, up to the second before the DELETE. Nothing lost." |
| `✓ main still shows 0 rows: the restore never overwrites without confirmation` | "And notice: the restore went into a **new branch**, *before-delete*. The live database was not overwritten. Acme can check the restored data first, then switch over, or copy back only what it needs." |

**The takeaway:**
> "A backup alone would have lost the 25 newest orders. Point-in-time restore loses nothing, down
> to the second, and it never overwrites live data without a person confirming."

**If someone asks:**
- *"How far back can you go?"* The recovery window depends on the plan; the tour prints Acme's.
- *"How long does it take?"* Seconds here; it grows with the database's size and the number of
  changes to replay.

---

#### Chapter 7: Customer-managed keys

**The use case:** a customer holds the encryption key to its own data. If it takes the key away,
its data becomes unreadable, even to us, within a published time; giving it back restores
everything.

**Before Enter:**
> "Banks, hospitals and governments often require that the *customer* holds the encryption key,
> not the cloud provider. Acme keeps its key in its own key vault. We never see the key: we can
> only ask Acme's vault to lock and unlock Acme's data. And Acme can take that permission away at
> any time. Let's see what happens when it does."

**What the audience sees:**

| Line | What to say |
|---|---|
| `▸ Acme, in its own Vault: enable Transit, create key cp-acme-…, a policy, a token for the platform` and `✓ Vault token …… may only encrypt/decrypt with cp-acme-…` | "In **Acme's own** vault, Acme creates a key and gives us a token that can only use that one key, only to lock and unlock." |
| `▸ PUT /v1/tenants/{tenant}/keys` and `✓ key active; existing backups re-encrypted under Acme's key: …` | "Acme connects the key to its account. Even the backups we already had are **re-encrypted under Acme's key**." |
| `published: checked every 60 s, cutoff within 10 min of a refusal` | "Our promise, published: we check the key every minute, and if Acme refuses us, its data is cut off **within 10 minutes**." |
| `✓ Acme writes 1000 invoices (sum 500500)` | "Acme writes 1,000 invoices. Remember the sum: 500,500." |
| `▸ Acme revokes the platform's access in Vault (policy → deny), at HH:MM:SS` | "Now Acme pulls the plug: it changes its vault's policy to deny us." |
| *(the tour waits; lines like `… s  key …` appear)* | **This takes about a minute.** "We're waiting for the next key check. When it sees the refusal, the platform cuts Acme off: it stops Acme's databases, locks the stored data with Acme's key, and **throws away** the unlocked copy of the key it was using." |
| `✓ cut off and sealed in … s (bound 10 min)` | "Sealed, well inside the 10-minute promise." |
| `⊘ API: customer_key_unavailable — …` | "Ask the platform for Acme's database password: refused, with a clear reason." |
| `✓ Postgres refuses the connection: …` | "Try to connect to the database directly: refused. The data is not reachable." |
| `the branch was dumped, encrypted under the data key, verified and dropped; that key is purged` | "Under the hood: the database was saved, encrypted, checked, and removed from the running engine. Without Acme's key, **nobody can read it, including us**." |
| `▸ Acme restores the policy` and `✓ key accepted again; data restored in … s` | "Acme changes its mind and gives access back. The platform notices at the next check, unlocks, and restores the database." |
| `✓ every invoice is back (1000, sum 500500), same endpoint and credentials` | "All 1,000 invoices, **same sum, same address, same password**. Nothing to reconfigure." |

**The takeaway:**
> "Acme holds the key. If Acme says stop, its data goes dark within a published time, even to us.
> If Acme says go, everything comes back intact. That's what *customer-controlled* really means."

**If someone asks:**
- *"Why does it take a minute?"* The key is checked every 60 seconds on staging; the published
  bound is 10 minutes.
- *"Which key services work?"* HashiCorp Vault here; the design takes any key service that can
  wrap and unwrap a key.

---

#### Chapter 9: What the operator sees

**The use case:** the people running the platform can prove it's reliable: measured availability,
recovery drills run against this exact release, documented failure behaviour, and compliance
evidence.

**Before Enter:**
> "So far we've been customers. Now let's look from the other side: the team that runs the
> platform, and the auditors who check them. *Reliable* has to be measured, not claimed."

**What the audience sees:**

| Line | What to say |
|---|---|
| `✓ critical  availability …% over … requests (target 99.9%, error budget left … min)` and the `standard` line | "Availability is measured on every real request, against a target: 99.9% for critical operations. The **error budget** is how much downtime is left this month before we'd miss it. It guides decisions: when the budget is low, we slow down risky changes." The ✓ means the measurement worked, not that the target was met: if the figure is below target, say so (*"real measurements, including our own incidents this month"*). |
| `▸ POST /v1/platform/drills  — each in a sandbox built from this release` | "Now four disaster drills, each run **right now** in an isolated copy built from **this exact release**, not from last quarter's version." |
| `✓ zone_loss  … workloads recovered in … s, endpoints unchanged` | "**A data centre fails.** Its databases move to another one in a fraction of a second, with the same addresses." |
| `✓ region_loss  standby promoted, Tier 0 recovered in … s, 0 confirmed writes lost, old writer fenced` | "**A whole AWS region fails.** The standby is promoted, **zero confirmed writes lost**, and the old region is *fenced*: blocked from writing, so the two regions can never both accept changes." |
| `✓ dependency_loss  behaviour matches what is published; 0 usage events lost` | "**A dependency fails**, such as identity or metering. The platform behaves exactly as documented, and no billing data is lost." |
| `✓ data_plane_independence  new connections served and suspended projects resumed with the control plane down` | "**The control plane itself goes down.** Customers' databases keep serving, and even sleeping databases still wake up." |
| `✓ every drill current: the region's recovery record says launch-ready` | "Every drill is current, so this region counts as launch-ready." |
| `✓ 6 dependencies with a published degraded mode, e.g. identity: fail closed: …` | "For each of six dependencies, we've published how the platform behaves when it's unavailable. For example, if identity checks can't be made, we **refuse** requests rather than let anyone in." |
| `✓ 10 controls mapped to SOC 2 (2017 TSC), ISO/IEC 27001:2022 Annex A; evidence on request` | "And for auditors: controls mapped to SOC 2 and ISO 27001, with evidence generated on request." |

(There is no chapter 8 on staging: it stops the control plane, which is the laptop demo's job. The
`data_plane_independence` drill above shows the same thing.)

**The takeaway:**
> "We don't just say it's reliable. We measure it on every request, rehearse every disaster against
> the code that's running, and can hand an auditor the evidence."

---

#### Chapter 10: Engines start in order, as one durable workflow

**The use case:** a customer enables an engine that needs another one: Vector search runs on
Elastic Compute (EC). The platform starts them in the right order, under one operation the
customer can follow, and says Ready only when both work. If something breaks halfway, nothing is
lost, nothing is charged twice, and it finishes from where it stopped. It works like a Temporal
workflow, built into the control plane.

**Before Enter:**
> "Real products are made of several engines that depend on each other. What happens when
> something breaks in the middle of setting them up? We'll break it on purpose."

**What the audience sees:**

| Line | What to say |
|---|---|
| `▸ operator: impair Vector's engine API` | "I'm the operator now, and I'm making Vector's engine refuse work, as if it had an outage, right in the middle of the setup." |
| `✓ operation op_…: ec: start → vector: start → all engines: readiness check` | "The customer asks for Vector. The platform plans the work: EC first, because Vector runs on it, then Vector, then a check that both are actually ready. **One operation ID** for all of it." |
| `✓ EC ready in … s: allocation eca_…, charged once` | "EC is up, with its own allocation, charged once." |
| `✓ the customer sees the pending step: vector: start (dependency unavailable: vector engine API is impaired)` | "Vector can't start. The customer isn't left guessing: the operation says exactly which step is pending, and why." |
| `✓ Vector not ready, so the operation isn't Ready either` | "And we don't pretend: until every engine passes its readiness check, it isn't Ready." |
| `▸ operator: the Vector engine API is back` | "Now the outage ends." |
| `✓ the same operation finished: ready = ec, vector` | "The **same** operation picks up where it stopped and finishes. Nobody re-ran anything." |
| `✓ Vector runs on the existing EC allocation eca_…` | "Vector was placed on the EC allocation made before the outage, not a new one ..." |
| `✓ EC allocation charged once, not again on the resume` | "... so the customer pays for EC once." |
| `timeline (GET /v1/operations/{id}/events): …` | "Every step keeps its history: when it started, what it waited for, when it resumed. That's what you'd see in a Temporal UI, as an API." |

**The takeaway:**
> "Setting up several engines is one durable workflow: done in order, visible step by step,
> resumed after any interruption, and never charged twice."

**If someone asks:**
- *"Is this Temporal?"* "It works the same way: durable steps, retries, resume from where it
  stopped, an event history. But it's built into the control plane, so there's no extra system to
  run in each region and fail over."
- *"What if a step fails outright, rather than waiting?"* "The operation stops as **failed** at that
  step, and the customer retries it with one call, `POST /v1/operations/{id}:retry`. It's the same
  operation, and the steps that finished aren't run again."
- *"How do you know if this gets stuck in production?"* "Two alerts: a step stuck for over 15
  minutes, and engines failing their setup. Each has a runbook."

---

The tour ends with:

```
Every check passed.
==> tour finished: deploy.sh tokens shows the console tokens again
```

> "Every check passed. Everything you just saw went through the public API, against real Postgres
> on AWS, and the tour checked each result as it went."

Just above that, it lists **console tokens** for Dana and Acme. You need them in the next act. The
operator line says `(not printed here)` on purpose: the operator token never goes on the shared
screen. To show the operator view, see step 3 of Act 3.

### Act 3: The same story in the console (5 minutes)

**If you opened the console tabs during the tour**, everything is ready: switch to tab 1 (Dana),
tab 2 (Acme) and tab 3 (the operator) for the three parts below, and skip their sign-in steps.
Otherwise, sign in as each part describes.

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

**3. The operator's view (optional, 2 minutes)**

The operator token is the platform's master key: it can do anything to every tenant. If you
didn't sign in during the tour, get it where the audience can't see it:

1. Open a **second** Instance Connect tab and keep it **off the shared screen**. Run:

   ```bash
   cd /home/ec2-user/multitenantcontorlplane/personalash
   bash deploy/aws/deploy.sh operator-token
   ```

2. Copy the last line it prints (the token), then **close that tab**.
3. In the console, click **Sign out**, paste the token (the box shows dots) and click **Sign in**.
   You land on the **Platform** tab.
4. Show:
   - **Availability this month**: each kind of request against its target, and the error budget
     left. If a figure is red, it is below target for the month so far. Say so plainly: *"These
     are real measurements, including our own incidents this month. That's what they're for."*
   - **Recovery drills**: the four drills the tour just ran. Click any drill's row to open or close
     it, and click a **Run …** button to run one live (its row shows `running…`, then opens with the
     result). See *What a drill is* below for what to say.
   - **Tenants**: the active tenants, newest first, so the Dana and Acme this tour created are at
     the top, with their plans, regions and whether they're verified. The counter shows how many
     are active and offboarded; **show offboarded** lists the removed ones too.

> "This is the view of the team that runs the platform: is it meeting its targets, are the
> disaster drills current, and who are the customers. Customers never see this, and the operator
> can't see inside customers' databases from here."

**What a drill is (know this before anyone asks).** Clicking **Run region_loss** does **not** take
a region down or fail over staging: us-east-1 stays the writer and nothing the audience sees is
affected. It runs a **rehearsal in a sandbox**: the platform builds a throwaway, miniature copy of
itself from **this exact release's code** (a primary and a standby control plane, each with its own
temporary store, kept in sync like the real ones), plays out the disaster, checks the result
against the promised targets, records it, and throws the sandbox away. It takes 2 to 3 seconds.

| Drill | The disaster it rehearses | What it proves |
|---|---|---|
| **region_loss** | The primary region is lost: a test customer has a change in flight; the standby is promoted | Nothing confirmed is lost, the in-flight change finishes exactly once, the old region is locked out |
| **zone_loss** | One data centre (availability zone) fails | Its databases move to another zone with the same addresses; other tenants unaffected |
| **dependency_loss** | A supporting service fails (identity, secrets, metering, the engine) | The platform behaves exactly as published for each, and no billing data is lost |
| **data_plane_independence** | The control plane itself goes down | Customers' databases keep serving, sleeping ones still wake up, and revoked access is still cut off within 60 s |

Reading **region_loss** when it's open:

| Row | What it means |
|---|---|
| **failover start (s)**: 0, target 300 | How long until failover starts. In the sandbox it starts at once; in real life the on-call engineer has up to 5 minutes to decide and start it. |
| **tier0 recovery (s)**: e.g. 0.180, target 60 | How long the standby took to take over the most critical data (Tier 0: accounts, projects, credentials, operations). |
| **confirmed writes lost**: 0, target 0 | Anything a customer was told "done" survived. **The key number.** |
| **in flight completed once**: true | The change that was mid-flight finished on the new writer exactly once: not lost, not done twice. |
| **old writer fenced**: true | The old primary is blocked from writing, so two regions can never both accept changes ("split brain"). |
| **epoch**: 2 | A counter that goes up at every promotion: the writer is now generation 2, and anything from generation 1 is refused. |

**Earlier runs** lists previous rehearsals, so the audience sees it passes every time.

> "This is a disaster rehearsal, not a slide. When I click *Run region_loss*, the platform builds an
> isolated copy of itself from the exact code that's running now, makes a whole region fail,
> promotes the standby and checks the result: zero confirmed writes lost, in-flight work finished
> exactly once, and the old region locked out so the two can never both write. It does this
> without touching production, so we can rehearse disasters every day, and a release that fails a
> drill isn't *launch ready*."

**If someone asks "was that a real failover of AWS?"**, answer plainly: *"No. This proves the
failover logic in this exact release. Failing over the real regions is a documented procedure (the
region-failover runbook) that we run as a planned exercise, not in a live demo."* The drill proves
the **software** behaves correctly; it doesn't exercise AWS itself (the network between regions,
the real databases).

**The tenant counter.** *"2 active · 343 offboarded"*: the active ones are this tour's Dana and
Acme. *"The offboarded ones are mostly our canary: a robot customer that signs up, uses a database
and leaves every five minutes, around the clock, to prove the whole path still works."*

5. Click **Sign out** in the operator tab before you take questions, so the operator session isn't
   left open.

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

**Signed in as the operator during a demo?** Rotate the operator token once you're done with demos
for a while: `deploy/aws/README.md`, section "Rotate the operator token".

**Done with demos for good?**
1. Stop the console service: `bash deploy/aws/deploy.sh console-service remove`.
2. Remove the port 8080 rule: EC2 → your instance → **Security** → the security group → **Edit
   inbound rules** → **Delete** next to the `control plane demo` rule → **Save rules**.

---

## Likely questions and short answers

| Question | Answer |
|---|---|
| "Is that a real database?" | Yes: Postgres 17 on AWS, running in Kubernetes with CloudNativePG, three instances across three zones. |
| "What if us-east-1 goes down?" | us-east-2 has the control plane's data, synchronously for anything confirmed, and a replica of the engine. The operator follows `docs/runbooks/region-failover.md`: `deploy.sh failover` moves the writer to us-east-2 with nothing confirmed lost, and `deploy.sh failback` brings it back. The `region_loss` drill tests the logic on every run; the real round trip is a planned exercise. |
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
