import math
from typing import List, Optional, Tuple
from Transaction import Transaction
from ecdsa_utils import sha256_hash

class MerkleTree:
    """
    A simple Merkle Tree implementation for storing transactions.
    """

    def __init__(self, transactions: List['Transaction'], sha256_hash_func):
        self.leaves: List[str] = []
        self.tree: List[List[str]] = []  # Stores the layers of the tree (Layer 0 = leaves)
        self.root: Optional[str] = None
        self.sha256_hash = sha256_hash_func

        if transactions:
            self._build_tree(transactions)

    def _get_leaf_hashes(self, transactions: List['Transaction']) -> List[str]:
        """Calculates the hashes of the transactions (the leaves)."""
        return [tx.calculate_hash() for tx in transactions]

    def _build_tree(self, transactions: List['Transaction']):
        """Builds the Merkle Tree from the transactions."""

        # Layer 0: The leaves (transaction hashes)
        current_level = self._get_leaf_hashes(transactions)
        self.leaves = current_level
        self.tree.append(current_level)

        # Building the tree layer by layer
        while len(current_level) > 1:
            next_level = []

            # Pairing and Hashing
            for i in range(0, len(current_level), 2):
                hash_a = current_level[i]

                # Handles odd number of elements: duplicates the last element
                if i + 1 < len(current_level):
                    hash_b = current_level[i + 1]
                else:
                    dummy_transaction = Transaction("dummy address", "dummy address", 0.0)
                    hash_b = dummy_transaction.calculate_hash()

                # Concatenate and hash the two hashes - order matters
                combined_hash_string = hash_a + hash_b
                new_hash = self.sha256_hash(combined_hash_string.encode('utf-8'))
                next_level.append(new_hash)

            # Add the calculated layer to the tree
            self.tree.append(next_level)
            current_level = next_level

        # Setting the root (Merkle Root)
        if self.tree:
            self.root = self.tree[-1][0]

    def get_root(self) -> Optional[str]:
        """Returns the Merkle Root hash."""
        return self.root

    def get_proof(self, transaction_hash: str) -> Optional[List[Tuple[str, str]]]:
        """
        Generates a Merkle Proof for a given transaction.
        Each element: (sibling_hash, position ('left' or 'right'))
        """

        if transaction_hash not in self.leaves:
            return None

        proof = []
        current_index = self.leaves.index(transaction_hash)

        # Iterate through the layers until the root is reached
        for level in self.tree[:-1]:
            # Determine the sibling's index
            is_right_node = (current_index % 2 != 0)
            sibling_index = current_index - 1 if is_right_node else current_index + 1

            # Handling odd layers (duplicated last element)
            if sibling_index >= len(level):
                sibling_hash = level[-1]  # The duplicated sibling is the last element
                proof.append((sibling_hash, 'right' if is_right_node else 'left'))
            else:
                sibling_hash = level[sibling_index]
                proof.append((sibling_hash, 'right' if is_right_node else 'left'))

            # Update the index for the next layer (move up the tree)
            current_index //= 2

        return proof

    def verify_proof(self, transaction_hash: str, proof: List[Tuple[str, str]]) -> bool:
        """Verifies the Merkle Proof against the root hash."""

        current_hash = transaction_hash

        for sibling_hash, position in proof:

            # Concatenate the two hashes based on position
            if position == 'right':
                combined_hash_string = current_hash + sibling_hash
            else:
                combined_hash_string = sibling_hash + current_hash

            # Hash to move to the next level
            current_hash = self.sha256_hash(combined_hash_string.encode('utf-8'))

        # Check if the resulting hash matches the tree's root
        return current_hash == self.root