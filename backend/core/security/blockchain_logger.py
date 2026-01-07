"""
Immutable Blockchain Logger
Uses SHA-256 hashing and chaining to create a tamper-proof audit trail.
"""
import hashlib
import json
import time
from typing import List, Dict, Optional
from datetime import datetime
import os

class Block:
    def __init__(self, index: int, timestamp: float, data: Dict, previous_hash: str):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()
        self.nonce = 0 # For potential Proof of Work (simplified here)

    def calculate_hash(self) -> str:
        block_string = json.dumps(self.data, sort_keys=True) + str(self.index) + str(self.timestamp) + self.previous_hash + str(self.nonce)
        return hashlib.sha256(block_string.encode()).hexdigest()

class BlockchainLogger:
    """
    Local blockchain ledger for immutable security logs.
    """
    def __init__(self, chain_file: str = "data/audit_chain.json"):
        self.chain: List[Block] = []
        self.chain_file = chain_file
        self.load_chain()

    def create_genesis_block(self):
        """Creates the first block in the chain"""
        genesis_block = Block(0, time.time(), {"message": "Genesis Block - System Init"}, "0")
        self.chain.append(genesis_block)
        self.save_chain()

    def get_latest_block(self) -> Block:
        return self.chain[-1]

    def log_event(self, event_type: str, details: Dict, user_id: str = "system"):
        """
        Log a security event into the blockchain
        """
        last_block = self.get_latest_block()
        
        data = {
            "event_type": event_type,
            "user_id": user_id,
            "details": details,
            "timestamp_iso": datetime.utcnow().isoformat()
        }
        
        new_block = Block(
            index=last_block.index + 1,
            timestamp=time.time(),
            data=data,
            previous_hash=last_block.hash
        )
        
        self.chain.append(new_block)
        self.save_chain()
        return new_block.hash

    def is_chain_valid(self) -> bool:
        """
        Verifies the integrity of the blockchain
        """
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i-1]

            if current.hash != current.calculate_hash():
                print(f"Block {i} hash mismatch!")
                return False

            if current.previous_hash != previous.hash:
                print(f"Block {i} previous hash mismatch!")
                return False
                
        return True

    def save_chain(self):
        """Persist chain to disk"""
        chain_data = []
        for block in self.chain:
            chain_data.append({
                "index": block.index,
                "timestamp": block.timestamp,
                "data": block.data,
                "previous_hash": block.previous_hash,
                "hash": block.hash,
                "nonce": block.nonce
            })
            
        # Ensure directory exists
        os.makedirs(os.path.dirname(self.chain_file), exist_ok=True)
            
        with open(self.chain_file, 'w') as f:
            json.dump(chain_data, f, indent=2)

    def load_chain(self):
        """Load chain from disk"""
        if not os.path.exists(self.chain_file):
            self.create_genesis_block()
            return

        try:
            with open(self.chain_file, 'r') as f:
                chain_data = json.load(f)
                
            self.chain = []
            for item in chain_data:
                block = Block(
                    item["index"],
                    item["timestamp"],
                    item["data"],
                    item["previous_hash"]
                )
                block.hash = item["hash"]
                block.nonce = item.get("nonce", 0)
                self.chain.append(block)
        except Exception as e:
            print(f"Error loading chain: {e}")
            self.chain = []
            self.create_genesis_block()

# Global instance
immutable_logger = BlockchainLogger()
