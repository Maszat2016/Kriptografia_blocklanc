from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import utils as ec_utils
from cryptography.exceptions import InvalidSignature
from typing import Tuple, Optional
import binascii
import hashlib
import time
import os

# Type definitions - private key and public key
PrivateKey = ec.EllipticCurvePrivateKey
PublicKey = ec.EllipticCurvePublicKey


# Generate Ecdsa key pair - using PrivateKey and PublicKey types
def generate_ecdsa_key_pair() -> Tuple[PrivateKey, PublicKey]:
    """Generates a private and a public key using ECDSA."""

    # Generate private key
    private_key = ec.generate_private_key(
        ec.SECP256K1()
    )
    # Generate public key - from private key
    public_key = private_key.public_key()

    return private_key, public_key


# Sign message using the private key
def sign_message(private_key: PrivateKey, message: bytes) -> bytes:
    """Signs the given message using the private key (SHA256 hash)."""

    # Signature
    signature = private_key.sign(
        message,
        ec.ECDSA(hashes.SHA256())
    )

    return signature


# Verify signature - has the signed data been modified?
def verify_signature(public_key: PublicKey, message: bytes, signature: bytes) -> bool:
    """Verifies if the signature is valid for the given public key and message."""

    try:
        public_key.verify(
            signature,
            message,
            ec.ECDSA(hashes.SHA256())
        )
        return True

    except InvalidSignature:
        return False

# Hash with SHA256
def sha256_hash(data: bytes) -> str:
    """
    Calculates the SHA-256 hash of the data and returns it as a hexadecimal string.
    """
    # Hash object
    hasher = hashlib.sha256()
    hasher.update(data)
    # Return data in hexadecimal format
    return hasher.hexdigest()

def public_key_to_address(public_key: PublicKey) -> str:
    """Converts the public key in uncompressed format to a hexadecimal string."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    ).hex()


# ==============================================================================
## Testing

if __name__ == "__main__":
    MESSAGE = b"This is a message for a financial transaction transfer."

    print("1. Generating Key Pair")
    private_key, public_key = generate_ecdsa_key_pair()
    print(f"Generation successful. (Curve: {private_key.curve.name})", end='\n\n')

    # Signing
    signature = sign_message(private_key, MESSAGE)
    print(f"Message: '{MESSAGE.decode()}'")
    print(f"Signature (partial): {binascii.hexlify(signature).decode()[:60]}...", end='\n\n')

    # Verification: Valid Signature
    print("A) Verifying original, valid signature")

    is_valid = verify_signature(public_key, MESSAGE, signature)

    if is_valid:
        print("Verification successful: The signature is valid.", end='\n\n')
    else:
        print("Verification failed: The signature is invalid.", end='\n\n')

    # Verification: Mutated Message
    print("B) Verifying mutated message")
    MUTATED_MESSAGE = b"This is a forged transaction."

    is_valid_mutated = verify_signature(public_key, MUTATED_MESSAGE, signature)

    if not is_valid_mutated:
        print("Verification failed: The message has changed, integrity error detected.")
    else:
        print("Error: Verification succeeded with a manipulated message.")