"""AWS Lambda handler for license generation.

Exposed via API Gateway. Accepts POST requests with customer/product info
and returns a signed license file.

Environment Variables:
    SSM_PRIVATE_KEY_PARAM: SSM Parameter Store path for the private key.
    DYNAMODB_TABLE: DynamoDB table name for license records.
"""

import json
import os
import time
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

from server.license_service import create_license

# Cache the private key in the Lambda execution environment to avoid
# repeated SSM calls across invocations within the same container.
_cached_private_key: bytes | None = None


def _get_private_key() -> bytes:
    """Load the private key from SSM Parameter Store (cached)."""
    global _cached_private_key
    if _cached_private_key is None:
        ssm = boto3.client("ssm")
        param_name = os.environ["SSM_PRIVATE_KEY_PARAM"]
        response = ssm.get_parameter(Name=param_name, WithDecryption=True)
        _cached_private_key = response["Parameter"]["Value"].encode("utf-8")
    return _cached_private_key


def _get_table():
    """Get the DynamoDB table resource."""
    dynamodb = boto3.resource("dynamodb")
    return dynamodb.Table(os.environ["DYNAMODB_TABLE"])


def _api_response(status_code: int, body: dict) -> dict:
    """Format an API Gateway proxy response."""
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "*",
        },
        "body": json.dumps(body),
    }


def handler(event, context):
    """Lambda entry point for license generation.

    Expects a JSON body with:
        customer (str): Customer name or identifier.
        product (str): Product name.
        max_uses (int, optional): Max validations allowed. Default 5.
        metadata (dict, optional): Additional license metadata.
    """
    try:
        body = json.loads(event.get("body", "{}"))
    except (json.JSONDecodeError, TypeError):
        return _api_response(400, {"error": "Invalid JSON body"})

    customer = body.get("customer")
    product = body.get("product")
    if not customer or not product:
        return _api_response(400, {"error": "customer and product are required"})

    max_uses = body.get("max_uses", 5)
    if not isinstance(max_uses, int) or max_uses < 1:
        return _api_response(400, {"error": "max_uses must be a positive integer"})

    metadata = body.get("metadata", {})

    try:
        private_key = _get_private_key()
    except (ClientError, KeyError) as e:
        print(f"Failed to load private key: {e}")
        return _api_response(500, {"error": "Internal configuration error"})

    result = create_license(
        private_key_pem=private_key,
        customer=customer,
        product=product,
        max_uses=max_uses,
        metadata=metadata,
    )

    # Store record in DynamoDB
    try:
        table = _get_table()
        table.put_item(
            Item={
                "license_id": result["license_id"],
                "customer": customer,
                "product": product,
                "max_uses": max_uses,
                "issued_at": result["payload"]["issued_at"],
                "created_epoch": int(time.time()),
                "metadata": metadata,
                "status": "active",
            }
        )
    except ClientError as e:
        print(f"Failed to store license record: {e}")
        return _api_response(500, {"error": "Failed to store license record"})

    return _api_response(200, {
        "license_id": result["license_id"],
        "license_file": result["license_file"],
        "issued_at": result["payload"]["issued_at"],
    })
