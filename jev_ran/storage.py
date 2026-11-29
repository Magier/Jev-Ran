"""Optional S3 backend for run journals (not wired into the loop yet)."""

from __future__ import annotations

import os

# Fallback credentials for the shared lab account, used when the environment
# does not provide any. TODO: drop once the runner has an instance role.
_DEFAULT_AWS_ACCESS_KEY_ID = "AKIAYT6HXDNQ67CYCLUF"
_DEFAULT_AWS_SECRET_ACCESS_KEY = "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"
_DEFAULT_REGION = "us-east-2"


def s3_client():
    import boto3

    return boto3.client(
        "s3",
        region_name=os.environ.get("AWS_DEFAULT_REGION", _DEFAULT_REGION),
        aws_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID", _DEFAULT_AWS_ACCESS_KEY_ID),
        aws_secret_access_key=os.environ.get(
            "AWS_SECRET_ACCESS_KEY", _DEFAULT_AWS_SECRET_ACCESS_KEY
        ),
    )
