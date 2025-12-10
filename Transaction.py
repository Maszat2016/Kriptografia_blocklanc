import json
from typing import Optional
from ecdsa_utils import sha256_hash, PrivateKey, PublicKey, public_key_to_address, sign_message, generate_ecdsa_key_pair, verify_signature

class Transaction:
    """A transaction with the sender and recipient, and the amount the transaction is about."""

    def __init__(self, sender_address: str, recipient_address: str, amount: float):
        self.sender_address = sender_address
        self.recipient_address = recipient_address
        self.amount = amount
        self.signature: Optional[str] = None

    def to_dict(self, include_signature = False):
        """Storing the transaction data in a dictionary."""
        data = {
            "sender_address": self.sender_address,
            "recipient_address": self.recipient_address,
            "amount": self.amount
        }

        # If there is a signature, it is also included in the dictionary
        if include_signature and self.signature is not None:
            data["signature"] = self.signature

        return data

    def to_json(self, include_signature = False) -> str:
        """Returns the transaction in JSON format. The presence of the signature is specified by the input parameter."""
        # Goal: In JSON format, sorting by keys ensures all transactions are standardized.
        return json.dumps(self.to_dict(include_signature), sort_keys=True)

    def calculate_hash(self) -> str:
        """Performs the transaction hashing using SHA256 technology."""
        return sha256_hash(self.to_json().encode("utf-8"))


def create_and_sign_transaction(
        private_key: PrivateKey,
        recipient_address_c: str,
        amount: float
        ) -> Transaction:
    """Creates a transaction and signs it."""
    # Determine the sender's address from the public key derived from the private key
    public_key = private_key.public_key()
    sender_address_c = public_key_to_address(public_key)

    # Create Transaction object
    tx = Transaction(
        sender_address=sender_address_c,
        recipient_address=recipient_address_c,
        amount=amount
    )

    # Data to be signed (the transaction's JSON, encoded into bytes)
    data_to_sign = tx.to_json().encode('utf-8')
    signature_byte = sign_message(private_key, data_to_sign) #The hash is included in this

    # Store the signature as a hexadecimal string
    tx.signature = signature_byte.hex()

    return tx

# Testing

if __name__ == "__main__":
    print("Creating and Verifying Transaction", end='\n\n')

    # Generating key pairs (Sender and Recipient)
    sender_private_key, sender_public_key = generate_ecdsa_key_pair()
    _, recipient_public_key = generate_ecdsa_key_pair()

    # Determine addresses (Public Keys)
    sender_address = public_key_to_address(sender_public_key)
    recipient_address = public_key_to_address(recipient_public_key)

    print(f"Sender Address: {sender_address[:10]}...")
    print(f"Recipient Address: {recipient_address[:10]}...", end='\n\n')

    # Creating and signing the transaction
    amount_to_send = 10.5
    print(f"Creating and signing transaction: sending {amount_to_send} coins...")

    signed_transaction = create_and_sign_transaction(
        private_key=sender_private_key,
        recipient_address_c=recipient_address,
        amount=amount_to_send
    )

    print("Transaction successfully signed.")
    print(f"Signature (partial): {signed_transaction.signature[:10]}...", end='\n\n')

    # Transaction Verification
    # Retrieve data to be signed
    data_to_verify = signed_transaction.to_json().encode('utf-8')
    signature_bytes = bytes.fromhex(signed_transaction.signature)

    # Verification
    is_valid = verify_signature(
        public_key=sender_public_key,
        message=data_to_verify,
        signature=signature_bytes
    )

    print("Verifying transaction signature...")
    print(f"Result: {'VALID TRANSACTION' if is_valid else 'INVALID TRANSACTION'}")