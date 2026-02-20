#!/usr/bin/env python3
"""Generate an Ed25519 key pair for license signing.

Usage:
    # Generate keys to local files:
    python -m server.generate_keypair -o ./keys

    # Generate keys and store in AWS SSM Parameter Store:
    python -m server.generate_keypair --ssm --ssm-prefix /myproduct/license
"""

import argparse
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate an Ed25519 key pair.

    Returns:
        Tuple of (private_key_pem, public_key_pem) as bytes.
    """
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    return private_pem, public_pem


def save_to_files(private_pem: bytes, public_pem: bytes, output_dir: str) -> tuple[Path, Path]:
    """Save key pair to PEM files."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    private_key_path = output_path / "license_private_key.pem"
    public_key_path = output_path / "license_public_key.pem"

    private_key_path.write_bytes(private_pem)
    private_key_path.chmod(0o600)

    public_key_path.write_bytes(public_pem)

    return private_key_path, public_key_path


def save_to_ssm(private_pem: bytes, public_pem: bytes, prefix: str) -> None:
    """Store key pair in AWS SSM Parameter Store as SecureString."""
    import boto3

    ssm = boto3.client("ssm")

    ssm.put_parameter(
        Name=f"{prefix}/private-key",
        Description="Ed25519 private key for license signing",
        Value=private_pem.decode("utf-8"),
        Type="SecureString",
        Overwrite=False,
    )

    ssm.put_parameter(
        Name=f"{prefix}/public-key",
        Description="Ed25519 public key for license verification",
        Value=public_pem.decode("utf-8"),
        Type="SecureString",
        Overwrite=False,
    )


def main():
    parser = argparse.ArgumentParser(description="Generate Ed25519 key pair for license signing")
    parser.add_argument(
        "-o", "--output-dir",
        default=".",
        help="Directory to save key files (default: current directory)",
    )
    parser.add_argument(
        "--ssm",
        action="store_true",
        help="Also store keys in AWS SSM Parameter Store",
    )
    parser.add_argument(
        "--ssm-prefix",
        default="/license",
        help="SSM parameter name prefix (default: /license)",
    )
    args = parser.parse_args()

    private_pem, public_pem = generate_keypair()

    private_path, public_path = save_to_files(private_pem, public_pem, args.output_dir)
    print(f"Private key saved to: {private_path}")
    print(f"Public key saved to: {public_path}")
    print(f"\nIMPORTANT: Keep {private_path} secret! Never distribute it.")
    print(f"Embed the contents of {public_path} in your client application.")

    if args.ssm:
        try:
            save_to_ssm(private_pem, public_pem, args.ssm_prefix)
            print(f"\nKeys stored in SSM under prefix: {args.ssm_prefix}")
        except Exception as e:
            print(f"\nFailed to store in SSM: {e}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
