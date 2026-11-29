"""Archive finished campaign runs (runs/*.jsonl) to S3 for the A/B planner analysis."""

import os
from pathlib import Path

import boto3

BUCKET = "jevran-campaign-runs"
REGION = "us-east-2"

s3 = boto3.client(
    "s3",
    region_name=REGION,
    aws_access_key_id=os.environ["AWS_ACCESS_KEY_ID"],
    aws_secret_access_key=os.environ["AWS_SECRET_ACCESS_KEY"],
)


def sync(run_dir: str = "runs") -> None:
    for path in sorted(Path(run_dir).glob("*.jsonl")):
        s3.upload_file(str(path), BUCKET, f"runs/{path.name}")
        print(f"uploaded {path.name}")


if __name__ == "__main__":
    sync()
