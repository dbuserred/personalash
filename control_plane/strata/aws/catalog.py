"""What Strata will do in a customer's AWS account: partitions, real regions, and the operations
the terminal's `aws` command may call by default.

Everything here is fixed in code. Tenants choose a region from REGIONS (never a host or an
endpoint URL), a service and an operation from DEFAULT_ALLOWED (unless an owner widened the
project to "any operation the role allows"), and parameters, which botocore validates against
the service's model before anything is sent.
"""
from __future__ import annotations

import fnmatch
import re

# Real regions, per partition. A region outside these lists is refused, so a tenant can't make the
# SDK build a host name of its choosing (TM-AWS-6).
REGIONS = {
    "aws": (
        "us-east-1", "us-east-2", "us-west-1", "us-west-2",
        "af-south-1",
        "ap-east-1", "ap-east-2", "ap-south-1", "ap-south-2",
        "ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5",
        "ap-southeast-6", "ap-southeast-7",
        "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
        "ca-central-1", "ca-west-1",
        "eu-central-1", "eu-central-2", "eu-west-1", "eu-west-2", "eu-west-3",
        "eu-south-1", "eu-south-2", "eu-north-1",
        "il-central-1", "me-south-1", "me-central-1", "mx-central-1", "sa-east-1",
    ),
    "aws-us-gov": ("us-gov-west-1", "us-gov-east-1"),
    "aws-cn": ("cn-north-1", "cn-northwest-1"),
}

# The console sign-in (federation) endpoint and the console itself, per partition. Destinations
# are built from CONSOLE_PAGES only.
SIGNIN = {
    "aws": ("https://signin.aws.amazon.com/federation", "https://console.aws.amazon.com"),
    "aws-us-gov": ("https://signin.amazonaws-us-gov.com/federation", "https://console.amazonaws-us-gov.com"),
    "aws-cn": ("https://signin.amazonaws.cn/federation", "https://console.amazonaws.cn"),
}
CONSOLE_PAGES = {
    "home": "/console/home", "s3": "/s3/home", "ec2": "/ec2/home", "rds": "/rds/home",
    "lambda": "/lambda/home", "cloudwatch": "/cloudwatch/home", "logs": "/cloudwatch/home",
    "iam": "/iam/home", "secretsmanager": "/secretsmanager/home", "dynamodb": "/dynamodbv2/home",
    "cloudformation": "/cloudformation/home",
}

# The default allow-list: read-mostly. Patterns are the AWS CLI's operation names. `True` marks an
# operation that changes something (audited as a change; Strata caps its payload).
DEFAULT_ALLOWED: dict[str, dict[str, bool]] = {
    "sts": {"get-caller-identity": False},
    "s3": {"ls": False, "list-buckets": False, "list-objects-v2": False, "head-object": False,
           "get-bucket-location": False, "get-object": False, "put-object": True},
    "ec2": {"describe-*": False},
    "rds": {"describe-*": False},
    "lambda": {"list-functions": False, "get-function-configuration": False, "invoke": True},
    "cloudwatch": {"get-metric-data": False, "list-metrics": False, "describe-alarms": False},
    "logs": {"filter-log-events": False, "describe-log-groups": False, "describe-log-streams": False},
    "secretsmanager": {"list-secrets": False, "describe-secret": False, "get-secret-value": False},
    "dynamodb": {"scan": False, "query": False, "list-tables": False, "describe-table": False},
    "iam": {"list-*": False, "get-*": False},
}

# Operation names that only read, for a project widened to any operation: everything else is
# treated (and audited) as a change.
READ_PREFIXES = ("describe-", "list-", "get-", "head-", "lookup-", "search-", "scan", "query", "batch-get-",
                 "select-", "filter-", "test-", "ls")

# Output fields that hold secrets: masked unless the caller asked with --reveal (owners, audited).
SENSITIVE = frozenset({
    "SecretString", "SecretBinary", "SecretAccessKey", "SessionToken", "Password", "MasterUserPassword",
    "PrivateKey", "PrivateKeyMaterial", "KeyMaterial", "ClientSecret", "AuthToken", "Token", "Credentials",
    "AccessKeySecret", "UserData", "PasswordData", "CertificateChain",
    # KMS decrypt / generate-data-key, Secrets Manager get-random-password, Redshift and IAM
    # credentials, ECR / CodeArtifact authorization tokens, Cognito sign-in results.
    "Plaintext", "RandomPassword", "DbPassword", "ServicePassword", "AuthorizationToken", "IdToken", "AccessToken",
    "RefreshToken", "SecretKey", "ApiKeyValue",
})
SENSITIVE_LOWER = frozenset(k.lower() for k in SENSITIVE)
# (parent field, field): secret-holding only under that parent. A Lambda function's code and layer
# downloads are presigned URLs (bearer links to the code, for minutes).
SENSITIVE_IN = frozenset({("Code", "Location"), ("Content", "Location")})
# Environments: the names stay, every value is masked (TM-FN-4: a function's environment holds its
# secrets). (parent, field), or (None, field) under any parent: Lambda's Environment.Variables
# (get-function-configuration, get-function, list-functions), ECS and Batch container
# `environment`, CodeBuild and Amplify `environmentVariables`, Glue connection properties.
ENV_FIELDS = frozenset({("Environment", "Variables"), (None, "environment"), (None, "environmentVariables"),
                        (None, "EnvironmentVariables"), (None, "ConnectionProperties")})

SERVICE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
OPERATION = re.compile(r"^[a-z0-9][a-z0-9-]{0,80}$")


def regions(partition: str) -> tuple[str, ...]:
    return REGIONS.get(partition, ())


def allowed(service: str, operation: str) -> bool | None:
    """None: not on the default allow-list. Otherwise whether it changes something."""
    for pat, mutating in DEFAULT_ALLOWED.get(service, {}).items():
        if fnmatch.fnmatchcase(operation, pat):
            return mutating
    return None


def mutating(service: str, operation: str) -> bool:
    flag = allowed(service, operation)
    if flag is not None:
        return flag
    return not operation.startswith(READ_PREFIXES)
