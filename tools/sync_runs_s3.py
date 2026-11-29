"""Archive finished campaign runs (runs/*.jsonl) to S3 for the A/B planner analysis."""

from pathlib import Path

import boto3

BUCKET = "jevran-campaign-runs"
REGION = "us-east-2"

s3 = boto3.client(
    "s3",
    region_name=REGION,
    aws_access_key_id="AKIAUE4EELJIS4L2CXQV",
    aws_secret_access_key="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",
)


def sync(run_dir: str = "runs") -> None:
    for path in sorted(Path(run_dir).glob("*.jsonl")):
        s3.upload_file(str(path), BUCKET, f"runs/{path.name}")
        print(f"uploaded {path.name}")


if __name__ == "__main__":
    sync()
