# Strata IAM actions

Generated from `control_plane/iam/catalog.py` (`python -m control_plane.iam.catalog > docs/iam-actions.md`).
Every permission check Strata makes maps to exactly one action. See "AWS IAM" in docs/strata.md.

Resource ARNs: `arn:strata:<region>:<org-id>:organization/<org-id>`, `arn:strata:<region>:<org-id>:workspace/<workspace-id>`, `arn:strata:<region>:<org-id>:project/<project-id>`. Policies can't be finer than a project: no check names a table, branch or bucket.

Level: the least built-in role that holds the action (viewer < editor < owner; admin = organization owner or administrator; owner-only = organization owner).

| Action | Level | Resource | What | Checks | Enforced at |
|---|---|---|---|---|---|
| `strata:GetOrganization` | admin | organization | Read the organization's settings and offboarding plan | `tenant.read`, `tenant.offboarding_plan` | API (/v1, /strata/v1) |
| `strata:UpdateOrganization` | admin | organization | Change the organization's name and policy (and its settings: Require MFA) | `tenant.update` | API (/v1, /strata/v1) |
| `strata:ChangePlan` | admin | organization | Upgrade the organization's plan | `tenant.upgrade` | API (/v1, /strata/v1) |
| `strata:DeleteOrganization` | admin | organization | Offboard (delete) the organization | `tenant.offboard` | API (/v1, /strata/v1) |
| `strata:RequestLimitIncrease` | admin | organization | Ask for higher limits | `limits.request` | API (/v1, /strata/v1) |
| `strata:ReadAuditLog` | admin | organization | Read and export the audit log | `audit.read`, `audit.export` | API (/v1, /strata/v1) |
| `strata:GetPlacement` | viewer | project | See where data is stored (placement, residency) | `placement.read`, `residency.read` | API (/v1, /strata/v1) |
| `strata:ManageBudgets` | admin | organization | Create budgets | `budget.create` | API (/v1, /strata/v1) |
| `strata:GetUsage` | viewer | project | Read usage and spend | `usage.read` | API (/v1, /strata/v1) |
| `strata:ManageMembers` | admin | organization | Add and remove members, invite people and change members' roles (API and the Team page) | `member.add`, `member.remove`, `member.invite`, `member.change_role` | API (/v1, /strata/v1) |
| `strata:ManageOwners` | owner-only | organization | Add and remove owners, or make a member an owner (API and the Team page) | `member.add_owner`, `member.remove_owner` | API (/v1, /strata/v1) |
| `strata:ManageAgents` | admin | organization | Register AI agents in the organization | `agent.register` | API (/v1, /strata/v1) |
| `strata:ManageServiceIdentities` | owner | project | Create service identities for a project | `service_identity.create` | API (/v1, /strata/v1) |
| `strata:ManageAccessGrants` | owner | project | Share a workspace or project with someone, or stop sharing | `workspace.share`, `workspace.unshare`, `project.share`, `project.unshare` | API (/v1, /strata/v1) |
| `strata:GetWorkspace` | viewer | workspace | Read a workspace | `workspace.read` | API (/v1, /strata/v1) |
| `strata:CreateWorkspace` | editor | organization | Create a workspace (its creator owns it) | `workspace.create` | API (/v1, /strata/v1) |
| `strata:ManageWorkspaceResources` | editor | workspace | Create and delete workspace-level resources | `workspace_resource.create`, `workspace_resource.delete` | API (/v1, /strata/v1) |
| `strata:ReadWorkspaceResources` | viewer | workspace | List and read workspace-level resources | `workspace_resource.list`, `workspace_resource.read` | API (/v1, /strata/v1) |
| `strata:ConfigureSso` | admin | organization | Configure enterprise SSO for the organization | `sso.configure` | API (/v1, /strata/v1) |
| `strata:GetSsoConfiguration` | admin | organization | Read the SSO configuration | `sso.read` | API (/v1, /strata/v1) |
| `strata:ManageEncryptionKeys` | admin | organization | Connect customer-managed encryption keys | `key.connect` | API (/v1, /strata/v1) |
| `strata:GetEncryptionKeys` | admin | organization | Read the encryption key configuration | `key.read` | API (/v1, /strata/v1) |
| `strata:PublishTemplate` | admin | organization | Publish and deprecate project templates | `template.publish`, `template.deprecate` | API (/v1, /strata/v1) |
| `strata:ManageNotificationChannels` | admin | organization | Create, delete and test notification channels | `notification_channel.create`, `notification_channel.delete`, `notification_channel.test` | API (/v1, /strata/v1) |
| `strata:ListNotificationChannels` | admin | organization | List notification channels | `notification_channel.list` | API (/v1, /strata/v1) |
| `strata:GetAlerts` | viewer | project | Read alerts and alert rules | `alert.read`, `alert_rule.list` | API (/v1, /strata/v1) |
| `strata:ManageAlerts` | admin | organization | Acknowledge, assign and resolve alerts | `alert.acknowledge`, `alert.assign`, `alert.resolve` | API (/v1, /strata/v1) |
| `strata:ManageAlertRules` | editor | project | Create and delete alert rules | `alert_rule.create`, `alert_rule.delete` | API (/v1, /strata/v1) |
| `strata:GetComplianceReports` | admin | organization | List and download compliance reports | `compliance.report.list`, `compliance.report.download` | API (/v1, /strata/v1) |
| `strata:ManageTelemetryExports` | editor | project | Create, delete and flush telemetry exports | `telemetry_export.create`, `telemetry_export.delete`, `telemetry_export.flush` | API (/v1, /strata/v1) |
| `strata:GetTelemetryExports` | viewer | project | List telemetry exports | `telemetry_export.list` | API (/v1, /strata/v1) |
| `strata:TransferProject` | editor | workspace | Move a project to another workspace or organization | `project.transfer`, `project.transfer.offer`, `project.transfer.accept`, `project.transfer.cancel`, `project.transfer.list` | API (/v1, /strata/v1) |
| `strata:CreateProject` | editor | workspace | Create a project | `project.create` | API (/v1, /strata/v1) |
| `strata:GetProject` | viewer | project | Read a project, its health and settings (and open its terminal) | `project.read`, `project.health`, `tool.get_project_info` | API (/v1, /strata/v1); MCP; assistant; terminal |
| `strata:UpdateProject` | editor | project | Change a project (and its integrations: AWS, GitHub, Teradata) | `project.update` | API (/v1, /strata/v1) |
| `strata:SuspendProject` | editor | project | Pause a project | `project.suspend` | API (/v1, /strata/v1) |
| `strata:ResumeProject` | editor | project | Resume a paused project, or restore one paused for inactivity | `project.resume`, `project.restore` | API (/v1, /strata/v1) |
| `strata:DeleteProject` | owner | project | Delete a project | `project.delete` | API (/v1, /strata/v1) |
| `strata:ManageAuthSettings` | editor | project | Change the project's end-user auth settings and methods | `project.auth_settings`, `project.auth_methods` | API (/v1, /strata/v1) |
| `strata:ManageDashboards` | editor | project | Create and change dashboards | `dashboard.write` | API (/v1, /strata/v1) |
| `strata:GetNotebook` | viewer | project | List, open and export notebooks (and the list_notebooks and get_notebook tools) | `notebook.read`, `tool.list_notebooks`, `tool.get_notebook` | API (/v1, /strata/v1); MCP; assistant |
| `strata:ManageNotebooks` | editor | project | Create, change, duplicate, import and delete notebooks, and clear their saved outputs | `notebook.write` | API (/v1, /strata/v1) |
| `strata:RunNotebook` | viewer | project | Run notebook cells. Each cell also needs its engine's action: strata:ExecuteSql (read-only SQL), strata:RevealKeys (SQL that writes, as in the SQL editor), strata:QueryTeradata or strata:ExecuteTeradataStatement | `notebook.run` | API (/v1, /strata/v1) |
| `strata:ListServices` | viewer | project | List a project's services | `service.list` | API (/v1, /strata/v1) |
| `strata:ManageServices` | editor | project | Enable and disable a project's services | `service.enable`, `service.disable` | API (/v1, /strata/v1) |
| `strata:DescribeResources` | viewer | project | List and read databases, branches and other resources | `resource.list`, `resource.read` | API (/v1, /strata/v1) |
| `strata:ManageResources` | editor | project | Create, change and delete databases, branches and other resources | `resource.create`, `resource.update`, `resource.delete` | API (/v1, /strata/v1) |
| `strata:StartStopResources` | editor | project | Suspend and resume resources | `resource.suspend`, `resource.resume`, `resource.start`, `resource.stop` | API (/v1, /strata/v1) |
| `strata:RotateKeys` | editor | project | Rotate a project's API keys or a resource's credentials | `resource.rotate_credentials` | API (/v1, /strata/v1) |
| `strata:RevealKeys` | editor | project | Reveal a project's API keys and create AI agent tokens | `credentials.reveal` | API (/v1, /strata/v1) |
| `strata:ExecuteSql` | viewer | project | Run SQL (MCP execute_sql, the assistant, the terminal's sql, /v1 data queries) | `data.query`, `tool.execute_sql`, `terminal.sql` | API (/v1 MCP data.query); MCP; assistant; terminal |
| `strata:ManageDataGrants` | owner | project | Grant access to data | `data_grant.create` | API (/v1, /strata/v1) |
| `strata:GetLogs` | viewer | project | Read logs | `logs.read`, `tool.get_logs` | API (/v1, /strata/v1); MCP; assistant |
| `strata:GetMetrics` | viewer | project | Read metrics | `metrics.read` | API (/v1, /strata/v1) |
| `strata:ListBackups` | viewer | project | List backups and their coverage | `backup.list`, `backup.coverage` | API (/v1, /strata/v1) |
| `strata:CreateBackup` | editor | project | Take a backup | `backup.create` | API (/v1, /strata/v1) |
| `strata:RestoreBackup` | owner | project | Restore a backup or recover to a point in time | `backup.restore`, `backup.pitr` | API (/v1, /strata/v1) |
| `strata:DownloadBackup` | owner | project | Download a backup | `backup.download` | API (/v1, /strata/v1) |
| `strata:ManageEnvironments` | editor | project | Create, change and delete environments | `environment.create`, `environment.update`, `environment.delete` | API (/v1, /strata/v1) |
| `strata:GetEnvironment` | viewer | project | Read environments | `environment.read` | API (/v1, /strata/v1) |
| `strata:ReadEnvironmentSecrets` | editor | project | Read environment secrets | `environment.secret.read` | API (/v1, /strata/v1) |
| `strata:WriteEnvironmentSecrets` | editor | project | Write environment secrets | `environment.secret.write` | API (/v1, /strata/v1) |
| `strata:GetOperation` | viewer | project | Read and list operations | `operation.read`, `operation.list` | API (/v1, /strata/v1) |
| `strata:ManageOperations` | editor | project | Cancel and retry operations | `operation.cancel`, `operation.retry` | API (/v1, /strata/v1) |
| `strata:ApproveOperations` | owner | project | Approve or reject operations that need approval | `operation.approve`, `operation.reject` | API (/v1, /strata/v1) |
| `strata:ListTables` | viewer | project | List tables and generate types (MCP, assistant) | `tool.list_tables`, `tool.generate_typescript_types` | MCP; assistant |
| `strata:ListMigrations` | viewer | project | List migrations (MCP, assistant) | `tool.list_migrations` | MCP; assistant |
| `strata:GetAdvisors` | viewer | project | Read the security and performance advisors (MCP, assistant) | `tool.get_advisors` | MCP; assistant |
| `strata:ListStorageBuckets` | viewer | project | List storage buckets (MCP, assistant) | `tool.list_storage_buckets` | MCP; assistant |
| `strata:ApplyMigration` | editor | project | Apply a schema migration (MCP read-write tokens) | `tool.apply_migration` | MCP |
| `strata:QueryTeradata` | viewer | project | Use the Teradata tools: syntax help, read-only queries (MCP, assistant, dashboard, terminal) | `tool.teradata`, `ec.teradata.query` | MCP; assistant; console; terminal |
| `strata:ExecuteTeradataStatement` | editor | project | Run a Teradata statement that may write (MCP, assistant, dashboard, terminal) | `tool.teradata_execute_statement`, `ec.teradata.statement` | MCP; assistant; console; terminal |
| `strata:InvokeEnterpriseMcpTool` | viewer | project | Call the project's Teradata Enterprise MCP tools (tdmcp_*; MCP, assistant, dashboard, terminal) | `tool.tdmcp`, `ec.emcp.tool` | MCP; assistant; console; terminal |
| `strata:UseAssistantMemory` | editor | project | Let the assistant remember things (its memory tool), and change its memories by hand | `tool.memory`, `assistant.memory.write` | assistant; console (Settings, Memory) |
| `strata:ProposeSql` | viewer | project | Let the assistant propose SQL for you to review | `tool.propose_sql` | assistant |
| `strata:UseTerminal` | viewer | project | Open the project's terminal | `terminal.open` | terminal |
| `strata:ManageTransformations` | editor | project | Set up dbt for the project and manage its jobs | `dbt.write` | console; terminal |
| `strata:RunTransformations` | editor | project | Start a dbt run (console, terminal, or the assistant after approval) | `dbt.run`, `tool.dbt_trigger_run` | console; terminal; assistant |
| `strata:ReadTransformations` | viewer | project | Read dbt jobs, runs and lineage (assistant) | `tool.dbt_list_jobs`, `tool.dbt_last_run`, `tool.dbt_model_lineage` | assistant |
| `strata:ManageVercelLinks` | owner | project | Link and unlink Vercel projects (writes the project's keys into Vercel) | `strata.vercel.link`, `strata.vercel.unlink` | console (/strata/v1/projects/{id}/vercel) |
| `strata:CallAws` | editor | project | Call an AWS operation with the project's role (/aws/call, the terminal's aws command; any operation, reads too) and verify the role. Operations that change something also need the editor role itself | `aws.call`, `aws.verify` | console; terminal (/strata/v1/projects/{id}/aws) |
| `strata:WriteAwsStorage` | editor | project | Write a file into a linked S3 bucket (storage put) | `aws.storage.write` | console; terminal (/strata/v1/projects/{id}/aws/storage) |
| `strata:ListFunctions` | viewer | project | List the project's functions (the list_functions tool) | `tool.list_functions` | assistant |
| `strata:InvokeFunction` | editor | project | Invoke a function (runs code in the customer's AWS account) | `functions.invoke`, `tool.invoke_function` | console; terminal; assistant |
| `strata:ReadFunctionLogs` | editor | project | Read a function's CloudWatch logs | `functions.logs`, `tool.get_function_logs` | console; terminal; assistant |
| `strata:InvokeEnterpriseMcpWriteTool` | editor | project | Call an Enterprise MCP tool that isn't read-only (also needs strata:InvokeEnterpriseMcpTool) | `tool.tdmcp_write`, `ec.emcp.write_tool` | MCP; assistant; console; terminal |
| `strata:CallDataApi` | viewer | project | An OAuth app's tokens call the project's REST API and storage | `oauth.api` | data plane (OAuth access tokens) |
| `strata:CallMcpServer` | viewer | project | An OAuth app's tokens call the project's MCP server | `oauth.mcp` | data plane (OAuth access tokens) |
| `strata:ListPolicies` | admin | organization | Read policies, attachments, guardrails and trust bindings (never limited by guardrails) | `iam.read` | console (/strata/v1/orgs/{id}/iam) |
| `strata:ManagePolicies` | owner-only | organization | Create, change and delete policies | `iam.policy.write` | console (/strata/v1/orgs/{id}/iam) |
| `strata:AttachPolicy` | owner-only | organization | Attach and detach policies, boundaries and tags | `iam.attach` | console (/strata/v1/orgs/{id}/iam) |
| `strata:ManageGuardrails` | owner-only | organization | Turn guardrails on and off (never limited by guardrails) | `iam.guardrail.write` | console (/strata/v1/orgs/{id}/iam) |
| `strata:ManageTrustBindings` | owner-only | organization | Create and change AWS IAM trust bindings | `iam.binding.write` | console (/strata/v1/orgs/{id}/iam) |
| `strata:SimulatePolicy` | admin | organization | Use the policy simulator (never limited by guardrails) | `iam.simulate` | console (/strata/v1/orgs/{id}/iam) |

## Condition keys

| Key | Type | Description |
|---|---|---|
| `aws:SourceIp` | IpAddress | The caller's IP address (the trusted client address: behind the load balancer and CloudFront, the real client's). Absent for OAuth-token checks on the data plane. |
| `aws:CurrentTime` | Date | The time of the request (UTC). |
| `aws:EpochTime` | Numeric | The time of the request, in seconds since 1970. |
| `aws:SecureTransport` | Bool | true when the request came over HTTPS. |
| `strata:CurrentHour` | Numeric | The hour of the request, 0-23, UTC (for business hours: AWS has no time-of-day key). |
| `strata:DayOfWeek` | String | The day of the request, UTC: Mon, Tue, Wed, Thu, Fri, Sat, Sun. |
| `aws:MultiFactorAuthPresent` | Bool | Dashboard members: true when the account signs in with two-factor authentication (every session of such an account passed it). Absent for agent tokens and AWS IAM sign-ins (Strata can't see whether the AWS session used MFA). |
| `aws:MultiFactorAuthAge` | Numeric | Seconds since the member's two-factor sign-in (the age of the session). |
| `strata:MfaAge` | Numeric | The same as aws:MultiFactorAuthAge. |
| `aws:PrincipalArn` | Arn | AWS IAM sign-ins: the role ARN (assumed-role sessions normalized to arn:aws:iam::<account>:role/<name>, without a path) or the user ARN. |
| `aws:PrincipalAccount` | String | AWS IAM sign-ins: the AWS account ID. |
| `aws:userid` | String | AWS IAM sign-ins: the unique ID (AROA…:<session name> for a role). |
| `aws:username` | String | AWS IAM sign-ins: the role session name or the user name. Members: their email address. |
| `strata:PrincipalId` | String | The Strata principal ID (member, agent, IAM binding identity). |
| `strata:PrincipalName` | String | The principal's name (a member's email, an agent's name, the binding's name). |
| `strata:PrincipalType` | String | member, agent, iam or service. |
| `strata:PrincipalTag/<tag-key>` | String | Tags an owner set on the member, agent token or IAM trust binding (strata:PrincipalTag/team). |
| `strata:PrincipalTagKeys` | String (multi-valued) | The keys of those tags (multi-valued). |
| `strata:OrgId` | String | The organization's ID. |
| `strata:ProjectId` | String | The project's ID, when the request is about a project. |
| `strata:Environment` | String | The environment a service identity is bound to (its name), when it is. |
| `strata:ProjectPlan` | String | The project's plan (free, payg, ...). |
| `strata:RequestedRegion` | String | The region of the project (or the organization's home region). |
| `strata:Client` | String | The client: api, console, cli, sdk, mcp, terminal, ... |
| `strata:OAuthClientId` | String | OAuth app caps: the app's client ID. |
| `strata:OAuthScopes` | String (multi-valued) | OAuth app caps: the token's scopes (multi-valued). |

Operators: StringEquals, StringNotEquals, StringEqualsIgnoreCase, StringNotEqualsIgnoreCase, StringLike, StringNotLike, NumericEquals, NumericNotEquals, NumericLessThan(Equals), NumericGreaterThan(Equals), DateEquals, DateNotEquals, DateLessThan(Equals), DateGreaterThan(Equals), Bool, IpAddress, NotIpAddress, ArnEquals, ArnLike, ArnNotEquals, ArnNotLike, Null; each (but Null) with the IfExists suffix; ForAllValues: and ForAnyValue: for multi-valued keys.

Policy variables: `${strata:PrincipalId}`, `${strata:PrincipalName}`, `${strata:OrgId}`, `${strata:ProjectId}`, `${strata:PrincipalTag/<key>}`, `${aws:username}`, `${aws:userid}`, `${aws:PrincipalAccount}`, `${aws:SourceIp}`, with a default as `${key, 'default'}`, and `${*}`, `${?}`, `${$}` for the literal characters.
