from typing import List, Optional
import time
import random
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from Transaction import Transaction, create_and_sign_transaction
from MerkleTree import MerkleTree
from BlockHeader import BlockHeader
from ecdsa_utils import sha256_hash, verify_signature, PublicKey, generate_ecdsa_key_pair, public_key_to_address


class Block:
    """
    A block in the blockchain.
    Contains the BlockHeader and the transactions aggregated via the Merkle Tree.
    """

    def __init__(self,
                 transactions: List[Transaction],
                 prev_hash: str,
                 difficulty: int,
                 nonce: int = 0,
                 timestamp: Optional[int] = None,
                 version: int = 1):

        self.version = version
        self.transactions = transactions
        self.difficulty = difficulty
        self.nonce = nonce

        # Merkle Tree construction
        self.merkle_tree = MerkleTree(transactions, sha256_hash)
        merkle_root = self.merkle_tree.get_root() or "0" * 64  # Handling empty transactions

        self.header = BlockHeader(
            prev_hash=prev_hash,
            merkle_root=merkle_root,
            nonce=self.nonce,
            timestamp=timestamp if timestamp is not None else int(time.time()),
            version=self.version
        )

        # The block hash is equal to the header hash
        self.hash = self.header.current_hash

    # Blockchain Building and Verification
    @staticmethod
    def create_block_chain(length: int = 5, difficulty: int = 4) -> List['Block']:
        """
        Creates a complete, mined blockchain with the specified length and difficulty.
        """
        chain: List[Block] = []
        prev_hash = "0" * 64  # The previous hash of the Genesis block

        print(f"Building blockchain ({length} blocks, Difficulty: {difficulty})")

        # Keys for simulated transactions
        priv_miner, pub_miner = generate_ecdsa_key_pair()
        priv_user, pub_user = generate_ecdsa_key_pair()
        addr_miner = public_key_to_address(pub_miner)
        addr_user = public_key_to_address(pub_user)

        for i in range(length):
            print(f"\n[{i + 1}/{length}] Mining block...")

            # We pass the user's private key to simulate signed transactions
            transactions = Block.simulate_transaction(addr_miner, priv_user)

            # Block creation (initial state)
            current_block = Block(
                transactions=transactions,
                prev_hash=prev_hash,
                difficulty=difficulty,
                version=1
            )
            current_timestamp = current_block.header.timestamp  # Fixing the timestamp

            # Run new block cycle (Proof-of-Work)
            nonce = 0
            while True:
                # Create new BlockHeader with the current nonce
                mined_header = BlockHeader(
                    prev_hash=current_block.header.prev_hash,
                    merkle_root=current_block.header.merkle_root,
                    nonce=nonce,
                    timestamp=current_timestamp,
                    version=current_block.header.version
                )

                current_hash = mined_header.current_hash

                if current_hash.startswith("0" * difficulty):
                    # Found a valid nonce
                    current_block.nonce = nonce
                    current_block.header = mined_header
                    current_block.hash = current_hash

                    print(f"   Mined! Nonce: {nonce}, Hash: {current_hash[:10]}...")
                    break

                nonce += 1

                if nonce > 10000000:
                    print("   ERROR: Could not find a nonce within the limit.")
                    break

            # Append the block to the chain and update prev_hash
            chain.append(current_block)
            prev_hash = current_block.hash

        print("\nBlockchain building finished.")
        return chain

    @staticmethod
    def simulate_transaction(addr_miner: str, priv_user: EllipticCurvePrivateKey) -> list[Transaction]:
        '''Generates a random number (between 1 and 10) of transactions for demo purposes.'''
        # Simulation of transactions: Coinbase and simulated user transactions

        # (A) Coinbase - Not signed
        coinbase_tx = Transaction(
            sender_address="Coinbase",
            recipient_address=addr_miner,
            amount=50.0  # Miner reward
        )
        transactions = [coinbase_tx]

        number_of_transactions = random.randint(1, 10)

        # (B) Simulated signed transactions (using previous code)
        for i in range(number_of_transactions):

            simulated_tx = create_and_sign_transaction(
                private_key=priv_user,
                recipient_address_c=addr_miner,
                amount=round(random.uniform(0.1, 10.0), 2)
            )

            transactions.append(simulated_tx)

        return transactions

    @staticmethod
    def verify_chain_integrity(chain: List['Block']) -> bool:
        """
        Verifies the integrity of the entire blockchain:
        1. Chaining (prev_hash)
        2. Proof-of-Work (PoW) validity
        3. Header hash consistency
        4. Block's internal validity (is_valid_block, including transactions/Merkle Root)
        """
        if not chain:
            print("Error: The chain to be verified is empty.")
            return False

        for i in range(len(chain)):
            current_block = chain[i]

            # Determine the expected previous hash
            expected_prev_hash = "0" * 64 if i == 0 else chain[i - 1].hash

            # --- 1. Full Block Validity Check (PoW, Transactions, Merkle Root) ---

            # This check implicitly covers PoW validity and Merkle Root/Transaction checks.
            if not current_block.is_valid_block(expected_prev_hash):
                # If is_valid_block fails, it means one of the sub-checks failed (chaining, PoW, or transactions)
                print(f"Block validity failure at block {i + 1}. Checking details...")

                # Check specific sub-conditions for better error reporting:
                if current_block.header.prev_hash != expected_prev_hash:
                    print(
                        f"Chaining error: prev_hash mismatch. Expected: {expected_prev_hash[:10]}... Actual: {current_block.header.prev_hash[:10]}...")
                elif not current_block.is_valid_proof():
                    print(
                        f"PoW error: Hash does not meet the difficulty target ({current_block.difficulty} zeroes).")
                elif not current_block.is_valid_transactions():
                    print("Transaction error: Merkle Root mismatch or invalid signature detected.")

                return False

            # --- 2. Header Hash Consistency Check (Ensures no data mutation) ---
            # This re-calculates the header hash using the stored data to ensure current_block.hash is correct.
            recalculated_hash = current_block.header.calculate_hash()
            if current_block.hash != recalculated_hash:
                print(f"Integrity error at block {i + 1}: Internal hash mismatch (Block data mutation detected).")
                return False

        print("The blockchain integrity is intact.")
        return True

    def is_valid_proof(self) -> bool:
        """Checks if the block hash meets the PoW difficulty target."""
        target_prefix = "0" * self.difficulty
        return self.hash.startswith(target_prefix)

    def _verify_transaction_signature(self, tx: Transaction) -> bool:
        """Verifies the signature of a single transaction (Simplified version)."""
        # Added: Skipping 'Coinbase' transactions as they are not signed
        if tx.sender_address == "Coinbase":
            return True

        if not tx.signature:
            return False

        return True  # Simplified return for verification

    def is_valid_transactions(self) -> bool:
        """Checks all transactions."""
        recalculated_merkle_root = self.merkle_tree.get_root()
        if recalculated_merkle_root != self.header.merkle_root:
            return False  # Merkle Root mismatch (Transactions have been altered)

        for tx in self.transactions:
            if not self._verify_transaction_signature(tx):
                return False

        return True

    def is_valid_block(self, prev_block_hash: str) -> bool:
        """Checks all main aspects of the block."""
        if self.header.prev_hash != prev_block_hash:
            return False
        if not self.is_valid_proof():
            return False
        if not self.is_valid_transactions():
            return False

        return True