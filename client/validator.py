"""Offline license validator with usage tracking and anti-tamper protection.

This is the client-side library that ships with your product. It validates
license files using the embedded public key and manages a local state file
to enforce usage limits.

Security layers:
    1. Ed25519 signature verification - ensures the license payload is authentic
       and hasn't been tampered with.
    2. Usage counter - each call to validate() decrements the counter. When it
       reaches zero the license is exhausted.
    3. Activation window - the license must be first used within a configurable
       window (default 24 hours) of its issuance timestamp. This prevents
       someone from copying a license file after the window expires and resetting
       the counter by deleting the state file.
    4. HMAC-protected state file - the state file (which tracks the counter and
       first-use time) is protected by an HMAC derived from the license signature
       and an application secret. Tampering with the state file invalidates it,
       which triggers the activation window check.
    5. Atomic state writes - state is written via temp file + rename to prevent
       corruption from crashes.

Threat model:
    - License copied to another machine within 24h: attacker gets max_uses total
      across the copy (state file starts fresh, but counter is limited).
    - State file deleted within 24h: counter resets but limited to within
      the activation window.
    - State file deleted after 24h: license permanently fails (activation
      window expired, no valid state to fall back to).
    - State file tampered: HMAC check fails, treated as missing state,
      activation window check applies.
    - License file tampered: signature verification fails immediately.
"""

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional


from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


# Default application secret mixed into state file HMAC key derivation.
# IMPORTANT: Override this per-product via the app_secret constructor parameter.
_DEFAULT_APP_SECRET = b"override-this-with-your-product-specific-secret"

_DEFAULT_ACTIVATION_WINDOW_HOURS = 24


@dataclass
class LicenseInfo:
    """Information extracted from a validated license."""

    license_id: str
    customer: str
    product: str
    issued_at: datetime
    max_uses: int
    remaining_uses: int
    first_used_at: Optional[str]
    metadata: dict


@dataclass
class ValidationResult:
    """Result of a license validation attempt."""

    valid: bool
    license_info: Optional[LicenseInfo] = None
    error: Optional[str] = None


class LicenseValidator:
    """Validates offline license files with usage tracking.

    Typical usage:

        PUBLIC_KEY = '''-----BEGIN PUBLIC KEY-----
        ...
        -----END PUBLIC KEY-----'''

        validator = LicenseValidator(
            public_key_pem=PUBLIC_KEY,
            app_secret=b"my-product-secret-abc123",
        )

        result = validator.validate("/path/to/license.json")
        if result.valid:
            print(f"License OK, {result.license_info.remaining_uses} uses left")
        else:
            print(f"License invalid: {result.error}")
    """

    def __init__(
        self,
        public_key_pem: str | bytes,
        state_dir: str | Path | None = None,
        activation_window_hours: int = _DEFAULT_ACTIVATION_WINDOW_HOURS,
        app_secret: bytes = _DEFAULT_APP_SECRET,
    ):
        """Initialize the validator.

        Args:
            public_key_pem: PEM-encoded Ed25519 public key.
            state_dir: Where to store state files. Defaults to the same
                directory as the license file.
            activation_window_hours: How many hours after issuance the license
                can be first activated. Default 24.
            app_secret: Product-specific secret used in state file HMAC.
                Change this from the default for each product.
        """
        if isinstance(public_key_pem, str):
            public_key_pem = public_key_pem.encode("utf-8")

        loaded_key = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(loaded_key, Ed25519PublicKey):
            raise ValueError("Public key must be Ed25519")

        self._public_key: Ed25519PublicKey = loaded_key
        self._state_dir = Path(state_dir) if state_dir else None
        self._activation_window = timedelta(hours=activation_window_hours)
        self._app_secret = app_secret

    def validate(self, license_path: str | Path) -> ValidationResult:
        """Validate a license and consume one use.

        Each successful call decrements the usage counter by one. If validation
        fails for any reason, no use is consumed.

        Args:
            license_path: Path to the license JSON file.

        Returns:
            ValidationResult indicating success or failure.
        """
        license_path = Path(license_path)

        # --- Step 1: Read and parse the license file ---
        try:
            license_data = json.loads(license_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return ValidationResult(valid=False, error="License file not found")
        except (json.JSONDecodeError, OSError) as e:
            return ValidationResult(valid=False, error=f"Cannot read license file: {e}")

        # --- Step 2: Decode and verify signature ---
        try:
            payload_bytes = base64.b64decode(license_data["payload"])
            signature = base64.b64decode(license_data["signature"])
        except (KeyError, Exception) as e:
            return ValidationResult(valid=False, error=f"Invalid license format: {e}")

        try:
            self._public_key.verify(signature, payload_bytes)
        except InvalidSignature:
            return ValidationResult(valid=False, error="Invalid license signature")

        # --- Step 3: Parse payload ---
        try:
            payload = json.loads(payload_bytes)
        except json.JSONDecodeError:
            return ValidationResult(valid=False, error="Corrupted license payload")

        license_id = payload["license_id"]
        issued_at = datetime.fromisoformat(payload["issued_at"])
        max_uses = payload["max_uses"]

        # --- Step 4: Load or initialize state ---
        hmac_key = self._derive_hmac_key(signature)
        state_path = self._get_state_path(license_path, license_id)
        state = self._load_state(state_path, hmac_key)

        now = datetime.now(timezone.utc)

        if state is None:
            # No valid state: either first use or state was tampered/deleted.
            # Enforce the activation window.
            if now - issued_at > self._activation_window:
                return ValidationResult(
                    valid=False,
                    error=(
                        f"Activation window expired. License must be first used within "
                        f"{int(self._activation_window.total_seconds() // 3600)} hours "
                        f"of issuance (issued at {issued_at.isoformat()})."
                    ),
                )

            state = {
                "license_id": license_id,
                "remaining_uses": max_uses,
                "first_used_at": now.isoformat(),
            }

        # --- Step 5: Check remaining uses ---
        if state["remaining_uses"] <= 0:
            return ValidationResult(valid=False, error="License uses exhausted")

        # --- Step 6: Consume one use ---
        state["remaining_uses"] -= 1
        state["last_used_at"] = now.isoformat()

        # --- Step 7: Persist state ---
        if not self._save_state(state_path, state, hmac_key):
            return ValidationResult(
                valid=False,
                error="Cannot write license state file. Validation denied.",
            )

        # --- Step 8: Build result ---
        info = LicenseInfo(
            license_id=license_id,
            customer=payload.get("customer", ""),
            product=payload.get("product", ""),
            issued_at=issued_at,
            max_uses=max_uses,
            remaining_uses=state["remaining_uses"],
            first_used_at=state.get("first_used_at"),
            metadata=payload.get("metadata", {}),
        )
        return ValidationResult(valid=True, license_info=info)

    def check_only(self, license_path: str | Path) -> ValidationResult:
        """Check license validity WITHOUT consuming a use.

        Useful for displaying license status in a UI.

        Args:
            license_path: Path to the license JSON file.

        Returns:
            ValidationResult. The remaining_uses reflects current state
            without decrementing.
        """
        license_path = Path(license_path)

        try:
            license_data = json.loads(license_path.read_text(encoding="utf-8"))
            payload_bytes = base64.b64decode(license_data["payload"])
            signature = base64.b64decode(license_data["signature"])
        except Exception as e:
            return ValidationResult(valid=False, error=f"Cannot read license: {e}")

        try:
            self._public_key.verify(signature, payload_bytes)
        except InvalidSignature:
            return ValidationResult(valid=False, error="Invalid license signature")

        payload = json.loads(payload_bytes)
        hmac_key = self._derive_hmac_key(signature)
        state_path = self._get_state_path(license_path, payload["license_id"])
        state = self._load_state(state_path, hmac_key)

        remaining = payload["max_uses"] if state is None else state["remaining_uses"]
        first_used = state.get("first_used_at") if state else None

        info = LicenseInfo(
            license_id=payload["license_id"],
            customer=payload.get("customer", ""),
            product=payload.get("product", ""),
            issued_at=datetime.fromisoformat(payload["issued_at"]),
            max_uses=payload["max_uses"],
            remaining_uses=remaining,
            first_used_at=first_used,
            metadata=payload.get("metadata", {}),
        )
        return ValidationResult(valid=remaining > 0, license_info=info)

    # --- Internal helpers ---

    def _derive_hmac_key(self, signature: bytes) -> bytes:
        """Derive the HMAC key from the license signature and the app secret.

        Each license gets a unique HMAC key because its signature is unique.
        The app secret adds an additional layer that an attacker would need
        to extract from the client binary to forge state files.
        """
        return hashlib.sha256(signature + self._app_secret).digest()

    def _get_state_path(self, license_path: Path, license_id: str) -> Path:
        """Determine where the state file should live."""
        base_dir = self._state_dir if self._state_dir else license_path.parent
        base_dir = Path(base_dir)
        base_dir.mkdir(parents=True, exist_ok=True)

        # Hash the license_id so state filenames aren't easily guessable
        id_hash = hashlib.sha256(license_id.encode()).hexdigest()[:16]
        return base_dir / f".license_state_{id_hash}"

    def _load_state(self, state_path: Path, hmac_key: bytes) -> Optional[dict]:
        """Load and verify a state file.

        Returns the state dict if valid, or None if the file is missing,
        corrupted, or has been tampered with.
        """
        try:
            raw = state_path.read_text(encoding="utf-8")
            state_data = json.loads(raw)
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return None

        stored_checksum = state_data.pop("checksum", None)
        if stored_checksum is None:
            return None

        expected = self._compute_state_checksum(state_data, hmac_key)
        if not hmac.compare_digest(stored_checksum, expected):
            return None

        return state_data

    def _save_state(self, state_path: Path, state: dict, hmac_key: bytes) -> bool:
        """Write state atomically with HMAC checksum.

        Uses write-to-temp + rename for crash safety.
        Returns True on success.
        """
        try:
            state_with_checksum = dict(state)
            state_with_checksum["checksum"] = self._compute_state_checksum(state, hmac_key)

            content = json.dumps(state_with_checksum, separators=(",", ":"), sort_keys=True)

            tmp_path = state_path.with_suffix(".tmp")
            tmp_path.write_text(content, encoding="utf-8")
            tmp_path.replace(state_path)
            return True
        except OSError:
            return False

    def _compute_state_checksum(self, state: dict, hmac_key: bytes) -> str:
        """Compute HMAC-SHA256 of the state dict."""
        canonical = json.dumps(state, separators=(",", ":"), sort_keys=True)
        return hmac.new(
            hmac_key, canonical.encode("utf-8"), hashlib.sha256
        ).hexdigest()
