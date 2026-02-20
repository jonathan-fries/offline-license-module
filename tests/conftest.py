"""Shared test fixtures for license module tests."""

import json
import pytest
from pathlib import Path

from server.generate_keypair import generate_keypair
from server.license_service import create_license
from client.validator import LicenseValidator


@pytest.fixture
def key_pair():
    """Generate a fresh Ed25519 key pair for testing."""
    private_pem, public_pem = generate_keypair()
    return private_pem, public_pem


@pytest.fixture
def private_key(key_pair):
    return key_pair[0]


@pytest.fixture
def public_key(key_pair):
    return key_pair[1]


@pytest.fixture
def license_file(tmp_path, private_key):
    """Create a valid license file with 5 uses."""
    result = create_license(
        private_key_pem=private_key,
        customer="Test Customer",
        product="TestProduct",
        max_uses=5,
    )
    license_path = tmp_path / "license.json"
    license_path.write_text(result["license_file"])
    return license_path


@pytest.fixture
def validator(public_key, tmp_path):
    """Create a LicenseValidator instance."""
    return LicenseValidator(
        public_key_pem=public_key,
        state_dir=tmp_path / "state",
        app_secret=b"test-secret",
    )
