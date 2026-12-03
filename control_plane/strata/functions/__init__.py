"""Functions: Strata's serverless functions, as AWS Lambda in the project's own AWS account.

Built on the AWS integration (strata/aws): every AWS call is made with the project's assumed
StrataAccess role (15-minute credentials, the project's ExternalId and session tags). The
CloudFormation template's Functions option adds an execution role the functions run as and
permissions on this project's `strata-<short id>-*` functions only.

  core.py       names, checks, the zip, the template's Functions resources, log text
  templates.py  the Hello / REST / Webhook / Scheduled templates, Node.js 22 and Python 3.13
  workflow.py   strata.function.deploy and .delete: durable operations, run by the API
  service.py    who may do what; create, change, deploy, invoke, logs (shared by API, terminal, AI)
  routes.py     /strata/v1/projects/{id}/functions
  terminal.py   the terminal's `functions` command
  ai.py         the assistant's tools: list_functions and get_function_logs (read), invoke_function
                and deploy_function (only with the person's approval)

Threat model rows TM-FN-1 to TM-FN-9 (docs/threat-model.md); tests in tests/test_strata_functions.py.
"""
