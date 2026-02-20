"""Core license generation logic.

This module handles creating and signing license payloads. It is used by both
the Lambda handler and can be used standalone for local/testing purposes.
"""

import base64
import json
import uuid
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def create_license(
    private_key_pem: bytes,
    customer: str,
    product: str,
    max_uses: int,
    metadata: dict | None = None,
) -> dict:
    """Create a signed license.

    Args:
        private_key_pem: PEM-encoded Ed25519 private key.
        customer: Customer name or identifier.
        product: Product name or identifier.
        max_uses: Maximum number of times this license can be validated.
        metadata: Optional additional data to embed in the license.

    Returns:
        Dict with keys:
            - license_file: The license file content (JSON string) to give to the customer.
            - license_id: The unique license ID.
            - payload: The decoded payload dict.
    """
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Private key must be Ed25519")

    license_id = str(uuid.uuid4())
    issued_at = datetime.now(timezone.utc).isoformat()

    payload = {
        "license_id": license_id,
        "customer": customer,
        "product": product,
        "issued_at": issued_at,
        "max_uses": max_uses,
        "metadata": metadata or {},
    }

    # Canonical JSON for deterministic signing
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    payload_bytes = payload_json.encode("utf-8")

    signature = private_key.sign(payload_bytes)

    license_file_content = json.dumps(
        {
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signature": base64.b64encode(signature).decode("ascii"),
        },
        indent=2,
    )

    return {
        "license_file": license_file_content,
        "license_id": license_id,
        "payload": payload,
    }
