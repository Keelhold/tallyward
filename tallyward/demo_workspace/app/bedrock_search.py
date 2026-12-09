"""Demo app code (never executed by Tallyward): search answers through Amazon Bedrock."""
import json

import boto3

runtime = boto3.client("bedrock-runtime", region_name="us-east-1")
MODEL_ID = "anthropic.claude-3-5-sonnet-20240620-v1:0"


def ask(prompt: str) -> str:
    body = json.dumps({"anthropic_version": "bedrock-2023-05-31", "max_tokens": 256,
                       "messages": [{"role": "user", "content": prompt}]})
    out = runtime.invoke_model(modelId=MODEL_ID, body=body)
    return json.loads(out["body"].read())["content"][0]["text"]
