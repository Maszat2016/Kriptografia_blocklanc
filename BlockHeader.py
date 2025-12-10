from dataclasses import dataclass, field
import hashlib
import time

@dataclass(frozen=True)
class BlockHeader:
    """
    A header of a block, containing the data necessary for block identification and verification.
    The 'frozen=True' setting ensures that the block cannot be modified after creation.
    """

    # Data attributes (fields) and their types
    prev_hash: str = field(metadata={'help': 'The hash of the previous block.'})
    merkle_root: str = field(metadata={'help': 'The Merkle root hash of the transactions.'})
    nonce: int = field(metadata={'help': 'The number used in the Proof-of-Work mechanism.'})
    timestamp: int = field(default_factory=lambda: int(time.time()), metadata={'help': 'Timestamp (Unix time).'})
    version: int = field(default=1, metadata={'help': 'The software version.'})
    current_hash: str = field(init=False, repr=False)

    def __post_init__(self):
        """Calculates and sets the block's hash after initialization."""
        # Due to 'frozen=True', object.__setattr__ must be used
        object.__setattr__(self, 'current_hash', self.calculate_hash())

    def calculate_hash(self) -> str:
        """
        Calculates the hash value of the block header using the Double SHA-256 algorithm.
        It converts the block header fields to a string, concatenates them, and then hashes twice.
        """

        # Concatenating the fields in order
        header_string = (
                str(self.version) +
                self.prev_hash +
                self.merkle_root +
                str(self.timestamp) +
                str(self.nonce)
        )

        header_bytes = header_string.encode('utf-8')

        # SHA-256 hashing (double)
        hash_1 = hashlib.sha256(header_bytes).digest()
        final_hash = hashlib.sha256(hash_1).hexdigest()

        return final_hash