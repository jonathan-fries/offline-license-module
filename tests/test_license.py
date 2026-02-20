"""Comprehensive tests for the offline license module.

Tests cover:
    - Key generation
    - License creation and signing
    - Signature verification (valid and tampered)
    - Usage counter decrement
    - Usage exhaustion
    - Activation window enforcement
    - State file HMAC tamper detection
    - State file deletion scenarios
    - check_only (non-consuming check)
    - Atomic state write failure handling
"""

import base64
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from server.generate_keypair import generate_keypair
from server.license_service import create_license
from client.validator import LicenseValidator, ValidationResult


class TestKeyGeneration:
    """Tests for Ed25519 key pair generation."""

    def test_generates_valid_pem_keys(self):
        private_pem, public_pem = generate_keypair()
        assert b"BEGIN PRIVATE KEY" in private_pem
        assert b"END PRIVATE KEY" in private_pem
        assert b"BEGIN PUBLIC KEY" in public_pem
        assert b"END PUBLIC KEY" in public_pem

    def test_keys_are_unique_each_call(self):
        pair1 = generate_keypair()
        pair2 = generate_keypair()
        assert pair1[0] != pair2[0]
        assert pair1[1] != pair2[1]


class TestLicenseCreation:
    """Tests for license generation and signing."""

    def test_creates_valid_license(self, private_key):
        result = create_license(
            private_key_pem=private_key,
            customer="Acme Corp",
            product="Widget",
            max_uses=10,
        )
        assert "license_file" in result
        assert "license_id" in result
        assert "payload" in result

        license_data = json.loads(result["license_file"])
        assert "payload" in license_data
        assert "signature" in license_data

    def test_payload_contains_expected_fields(self, private_key):
        result = create_license(
            private_key_pem=private_key,
            customer="Acme Corp",
            product="Widget",
            max_uses=3,
            metadata={"tier": "premium"},
        )
        payload = result["payload"]
        assert payload["customer"] == "Acme Corp"
        assert payload["product"] == "Widget"
        assert payload["max_uses"] == 3
        assert payload["metadata"] == {"tier": "premium"}
        assert "license_id" in payload
        assert "issued_at" in payload

    def test_each_license_gets_unique_id(self, private_key):
        r1 = create_license(private_key, "A", "P", 1)
        r2 = create_license(private_key, "A", "P", 1)
        assert r1["license_id"] != r2["license_id"]


class TestSignatureVerification:
    """Tests for Ed25519 signature verification."""

    def test_valid_license_passes_verification(self, validator, license_file):
        result = validator.validate(license_file)
        assert result.valid is True
        assert result.error is None

    def test_tampered_payload_fails(self, validator, license_file):
        """Modifying the payload should invalidate the signature."""
        data = json.loads(license_file.read_text())
        # Decode payload, tamper, re-encode
        payload = json.loads(base64.b64decode(data["payload"]))
        payload["max_uses"] = 99999
        data["payload"] = base64.b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        ).decode()
        license_file.write_text(json.dumps(data))

        result = validator.validate(license_file)
        assert result.valid is False
        assert "signature" in result.error.lower()

    def test_tampered_signature_fails(self, validator, license_file):
        """Modifying the signature should fail verification."""
        data = json.loads(license_file.read_text())
        sig_bytes = base64.b64decode(data["signature"])
        # Flip a byte
        tampered = bytes([sig_bytes[0] ^ 0xFF]) + sig_bytes[1:]
        data["signature"] = base64.b64encode(tampered).decode()
        license_file.write_text(json.dumps(data))

        result = validator.validate(license_file)
        assert result.valid is False
        assert "signature" in result.error.lower()

    def test_wrong_public_key_fails(self, license_file):
        """License signed with one key should fail with a different public key."""
        _, other_public = generate_keypair()
        wrong_validator = LicenseValidator(
            public_key_pem=other_public,
            app_secret=b"test-secret",
        )
        result = wrong_validator.validate(license_file)
        assert result.valid is False
        assert "signature" in result.error.lower()


class TestUsageCounter:
    """Tests for the usage decrement mechanism."""

    def test_counter_decrements_on_each_use(self, validator, license_file):
        for i in range(5):
            result = validator.validate(license_file)
            assert result.valid is True
            assert result.license_info.remaining_uses == 4 - i

    def test_exhausted_license_fails(self, validator, license_file):
        # Use all 5
        for _ in range(5):
            result = validator.validate(license_file)
            assert result.valid is True

        # 6th should fail
        result = validator.validate(license_file)
        assert result.valid is False
        assert "exhausted" in result.error.lower()

    def test_single_use_license(self, tmp_path, private_key, public_key):
        """A license with max_uses=1 should work once then fail."""
        result = create_license(private_key, "C", "P", max_uses=1)
        lpath = tmp_path / "single.json"
        lpath.write_text(result["license_file"])

        v = LicenseValidator(public_key, state_dir=tmp_path / "s", app_secret=b"test")

        r1 = v.validate(lpath)
        assert r1.valid is True
        assert r1.license_info.remaining_uses == 0

        r2 = v.validate(lpath)
        assert r2.valid is False
        assert "exhausted" in r2.error.lower()


class TestActivationWindow:
    """Tests for the 24-hour activation window."""

    def test_fresh_license_activates_successfully(self, validator, license_file):
        """A license used immediately should pass."""
        result = validator.validate(license_file)
        assert result.valid is True

    def test_expired_activation_window_fails(self, tmp_path, private_key, public_key):
        """A license first used after the activation window should fail."""
        result = create_license(private_key, "C", "P", max_uses=5)

        # Patch the issued_at to 48 hours ago
        license_data = json.loads(result["license_file"])
        payload = json.loads(base64.b64decode(license_data["payload"]))
        old_issued = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()

        # We need to re-sign with the modified payload
        from cryptography.hazmat.primitives import serialization as ser
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        pk = ser.load_pem_private_key(private_key, password=None)
        payload["issued_at"] = old_issued
        payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        sig = pk.sign(payload_bytes)

        license_data["payload"] = base64.b64encode(payload_bytes).decode()
        license_data["signature"] = base64.b64encode(sig).decode()

        lpath = tmp_path / "old_license.json"
        lpath.write_text(json.dumps(license_data))

        v = LicenseValidator(public_key, state_dir=tmp_path / "s", app_secret=b"test")
        r = v.validate(lpath)
        assert r.valid is False
        assert "activation window" in r.error.lower()

    def test_custom_activation_window(self, tmp_path, private_key, public_key):
        """Custom activation window of 1 hour should be enforced."""
        result = create_license(private_key, "C", "P", max_uses=5)

        # Patch issued_at to 2 hours ago
        license_data = json.loads(result["license_file"])
        payload = json.loads(base64.b64decode(license_data["payload"]))
        old_issued = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()

        from cryptography.hazmat.primitives import serialization as ser

        pk = ser.load_pem_private_key(private_key, password=None)
        payload["issued_at"] = old_issued
        payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        sig = pk.sign(payload_bytes)

        license_data["payload"] = base64.b64encode(payload_bytes).decode()
        license_data["signature"] = base64.b64encode(sig).decode()

        lpath = tmp_path / "lic.json"
        lpath.write_text(json.dumps(license_data))

        # 1-hour window — should fail for a 2-hour-old license
        v = LicenseValidator(
            public_key,
            state_dir=tmp_path / "s",
            activation_window_hours=1,
            app_secret=b"test",
        )
        r = v.validate(lpath)
        assert r.valid is False
        assert "activation window" in r.error.lower()


class TestStateTampering:
    """Tests for state file HMAC protection and tamper detection."""

    def test_tampered_state_counter_is_rejected(self, validator, license_file):
        """Modifying the counter in the state file should be detected."""
        # First valid use
        result = validator.validate(license_file)
        assert result.valid is True

        # Find and tamper with the state file
        state_dir = validator._state_dir
        state_files = list(state_dir.glob(".license_state_*"))
        assert len(state_files) == 1

        state_data = json.loads(state_files[0].read_text())
        state_data["remaining_uses"] = 999  # tamper
        state_files[0].write_text(json.dumps(state_data))

        # Next validation should detect tamper (HMAC mismatch).
        # Since the license was just issued, it's within the activation window,
        # so a new state is created with max_uses from the license.
        result = validator.validate(license_file)
        assert result.valid is True
        # Counter should be max_uses - 1 (fresh state), not 998
        assert result.license_info.remaining_uses == 4

    def test_deleted_state_within_window_resets(self, validator, license_file):
        """Deleting state within activation window resets the counter."""
        # Use twice
        validator.validate(license_file)
        validator.validate(license_file)

        # Delete state
        state_dir = validator._state_dir
        for f in state_dir.glob(".license_state_*"):
            f.unlink()

        # Should get a fresh counter (within activation window)
        result = validator.validate(license_file)
        assert result.valid is True
        assert result.license_info.remaining_uses == 4  # max_uses - 1

    def test_different_app_secrets_cant_read_state(self, public_key, license_file, tmp_path):
        """State written with one app_secret can't be read with another."""
        state_dir = tmp_path / "shared_state"

        v1 = LicenseValidator(public_key, state_dir=state_dir, app_secret=b"secret-A")
        v2 = LicenseValidator(public_key, state_dir=state_dir, app_secret=b"secret-B")

        # Validate with v1
        r1 = v1.validate(license_file)
        assert r1.valid is True
        assert r1.license_info.remaining_uses == 4

        # v2 can't read v1's state (HMAC key differs), creates fresh state
        r2 = v2.validate(license_file)
        assert r2.valid is True
        assert r2.license_info.remaining_uses == 4  # fresh counter

    def test_overwrite_license_with_original_after_window(
        self, tmp_path, private_key, public_key
    ):
        """Overwriting the license file after activation window should fail.

        This tests the scenario where someone:
        1. Saves a copy of the original license
        2. Uses the license until exhausted
        3. Overwrites with the original copy after 24h

        The state file won't match (different signature derivation if license
        is new, or if same license, state still shows exhausted).
        Actually for the SAME license file, the state still has the exhausted
        counter. The attacker would also need to delete the state file, which
        triggers the activation window check.
        """
        # Create a license issued 2 hours ago (still within 24h window)
        from cryptography.hazmat.primitives import serialization as ser

        pk = ser.load_pem_private_key(private_key, password=None)

        issued_at = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        payload = {
            "license_id": "test-id-123",
            "customer": "C",
            "product": "P",
            "issued_at": issued_at,
            "max_uses": 2,
            "metadata": {},
        }
        payload_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        sig = pk.sign(payload_bytes)

        license_content = json.dumps({
            "payload": base64.b64encode(payload_bytes).decode(),
            "signature": base64.b64encode(sig).decode(),
        })

        lpath = tmp_path / "lic.json"
        lpath.write_text(license_content)

        v = LicenseValidator(
            public_key,
            state_dir=tmp_path / "s",
            activation_window_hours=3,  # 3h window, license is 2h old
            app_secret=b"test",
        )

        # Use both activations
        assert v.validate(lpath).valid is True
        assert v.validate(lpath).valid is True
        assert v.validate(lpath).valid is False  # exhausted

        # Overwrite with original (same content) — state still says exhausted
        lpath.write_text(license_content)
        assert v.validate(lpath).valid is False  # still exhausted

        # Delete state AND overwrite license — within window, resets counter
        for f in (tmp_path / "s").glob(".license_state_*"):
            f.unlink()
        lpath.write_text(license_content)
        result = v.validate(lpath)
        assert result.valid is True  # within window, counter resets

        # But once the window expires, this trick no longer works.
        # We test this by using a very short window.
        v_short = LicenseValidator(
            public_key,
            state_dir=tmp_path / "s2",
            activation_window_hours=1,  # 1h window, license is 2h old
            app_secret=b"test",
        )
        assert v_short.validate(lpath).valid is False  # window expired


class TestCheckOnly:
    """Tests for non-consuming license status check."""

    def test_check_only_does_not_consume(self, validator, license_file):
        """check_only should not decrement the counter."""
        r = validator.check_only(license_file)
        assert r.valid is True
        assert r.license_info.remaining_uses == 5  # no state yet, reports max

        # Now validate once (consumes a use)
        validator.validate(license_file)

        r2 = validator.check_only(license_file)
        assert r2.valid is True
        assert r2.license_info.remaining_uses == 4

        # Validate again and check
        validator.validate(license_file)
        r3 = validator.check_only(license_file)
        assert r3.valid is True
        assert r3.license_info.remaining_uses == 3

    def test_check_only_shows_exhausted(self, validator, license_file):
        """check_only should show invalid when uses exhausted."""
        for _ in range(5):
            validator.validate(license_file)

        r = validator.check_only(license_file)
        assert r.valid is False
        assert r.license_info.remaining_uses == 0


class TestEdgeCases:
    """Tests for error conditions and edge cases."""

    def test_missing_license_file(self, validator, tmp_path):
        result = validator.validate(tmp_path / "nonexistent.json")
        assert result.valid is False
        assert "not found" in result.error.lower()

    def test_corrupt_license_json(self, validator, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("this is not json{{{")
        result = validator.validate(bad)
        assert result.valid is False

    def test_empty_license_file(self, validator, tmp_path):
        empty = tmp_path / "empty.json"
        empty.write_text("{}")
        result = validator.validate(empty)
        assert result.valid is False

    def test_state_write_failure_denies_validation(self, validator, license_file):
        """If we can't write the state file, validation should fail."""
        with patch.object(validator, "_save_state", return_value=False):
            result = validator.validate(license_file)
            assert result.valid is False
            assert "state" in result.error.lower()

    def test_license_with_metadata(self, tmp_path, private_key, public_key):
        """Metadata should round-trip through the license."""
        meta = {"tier": "enterprise", "seats": 50, "features": ["sso", "audit"]}
        result = create_license(private_key, "C", "P", 5, metadata=meta)

        lpath = tmp_path / "lic.json"
        lpath.write_text(result["license_file"])

        v = LicenseValidator(public_key, state_dir=tmp_path / "s", app_secret=b"test")
        r = v.validate(lpath)
        assert r.valid is True
        assert r.license_info.metadata == meta
