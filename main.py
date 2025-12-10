from Block import Block

# Blokklánc építése
my_blockchain = Block.create_block_chain(length=3, difficulty=5)

# Ellenőrzés
Block.verify_chain_integrity(my_blockchain)

print("\n--- A lánc áttekintése ---")
for i, block in enumerate(my_blockchain):
    print(f"Blokk #{i}:")
    print(f"  Hash: {block.hash}")
    print(f"  Prev_Hash: {block.header.prev_hash[:10]}...")
    print(f"  Nonce: {block.nonce}")
    print(f"  Tranzakciók száma: {len(block.transactions)}")



#olah.norbert@inf.unideb.hu