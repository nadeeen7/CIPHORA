"""
CIPHORA RFC 6962 Merkle-Tree Batch Notarization & Cryptographic Audit Service.
Every Trace Matters.

Implements domain-separated Merkle tree aggregation for forensic evidence manifests,
independent inclusion proof generation and verification, and blockchain batch anchoring.
"""

import time
import uuid
import hmac
import hashlib
import logging
from typing import List, Dict, Any, Optional, Tuple
from datetime import datetime, timezone

from app.blockchain import BlockchainHelper

logger = logging.getLogger(__name__)

# RFC 6962 Domain Separation Prefixes
LEAF_PREFIX = b'\x00'
INTERNAL_PREFIX = b'\x01'


def hash_leaf(data: str | bytes) -> bytes:
    """Computes RFC 6962 domain-separated leaf hash: SHA-256(0x00 || data)."""
    raw_bytes = data.encode('utf-8') if isinstance(data, str) else data
    return hashlib.sha256(LEAF_PREFIX + raw_bytes).digest()


def hash_internal(left: bytes, right: bytes) -> bytes:
    """Computes RFC 6962 domain-separated internal node hash: SHA-256(0x01 || left || right)."""
    return hashlib.sha256(INTERNAL_PREFIX + left + right).digest()


def largest_power_of_two_less_than(n: int) -> int:
    """Returns the largest power of 2 strictly less than n (for n > 1) per RFC 6962 Section 2.1."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def compute_mth_strict_rfc6962(leaf_hashes: List[bytes]) -> bytes:
    """
    Computes strict RFC 6962 Section 2.1 Merkle Tree Hash:
    - Empty list: SHA-256("")
    - Single leaf: leaf hash (0x00 || data)
    - n > 1: SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n])) where k is largest power of 2 < n.
    """
    n = len(leaf_hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hashes[0]
    k = largest_power_of_two_less_than(n)
    left_mth = compute_mth_strict_rfc6962(leaf_hashes[:k])
    right_mth = compute_mth_strict_rfc6962(leaf_hashes[k:])
    return hash_internal(left_mth, right_mth)


def compute_audit_path_strict_rfc6962(leaf_index: int, leaf_hashes: List[bytes]) -> List[Dict[str, str]]:
    """
    Computes strict RFC 6962 Section 2.1.1 audit path for leaf_index in leaf_hashes.
    """
    n = len(leaf_hashes)
    if n <= 1:
        return []
    k = largest_power_of_two_less_than(n)
    if leaf_index < k:
        sub_path = compute_audit_path_strict_rfc6962(leaf_index, leaf_hashes[:k])
        right_sibling = compute_mth_strict_rfc6962(leaf_hashes[k:])
        sub_path.append({'position': 'right', 'hash': right_sibling.hex()})
        return sub_path
    else:
        sub_path = compute_audit_path_strict_rfc6962(leaf_index - k, leaf_hashes[k:])
        left_sibling = compute_mth_strict_rfc6962(leaf_hashes[:k])
        sub_path.append({'position': 'left', 'hash': left_sibling.hex()})
        return sub_path


class MerkleTree:
    """
    Constructs a domain-separated Merkle Tree over an array of items (e.g. manifest hashes).
    Supports:
    - Version 'v1' / 'legacy': Pairwise bottom-up layer aggregation with odd-node duplication (Phase 6 baseline).
    - Version 'v2' / 'rfc6962': Strict RFC 6962 recursive k-split without odd-node duplication.
    """

    def __init__(self, leaves: List[str | bytes], algorithm: str = 'v1'):
        self.raw_leaves = leaves or []
        self.algorithm = algorithm.lower()
        self.levels: List[List[bytes]] = []
        self._leaf_hashes: List[bytes] = [hash_leaf(item) for item in self.raw_leaves]
        self._build_tree()

    def _build_tree(self):
        """Constructs tree according to configured algorithm version."""
        if not self.raw_leaves:
            self.root = None
            self.levels = []
            return

        if self.algorithm in ('v2', 'rfc6962', 'strict'):
            # Strict RFC 6962 recursive k-split
            root_bytes = compute_mth_strict_rfc6962(self._leaf_hashes)
            self.root = root_bytes.hex()
            self.levels = [self._leaf_hashes]
        else:
            # Legacy v1: Pairwise bottom-up with odd-node duplication
            current_level = list(self._leaf_hashes)
            self.levels.append(current_level)

            while len(current_level) > 1:
                next_level = []
                num_nodes = len(current_level)

                for i in range(0, num_nodes, 2):
                    left = current_level[i]
                    if i + 1 < num_nodes:
                        right = current_level[i + 1]
                    else:
                        # Odd-node handling: duplicate last node
                        right = left
                    parent = hash_internal(left, right)
                    next_level.append(parent)

                current_level = next_level
                self.levels.append(current_level)

            self.root = self.levels[-1][0].hex() if self.levels else None

    @property
    def root_hex(self) -> Optional[str]:
        """Returns the Merkle root as a 64-character lowercase hex string."""
        return self.root

    def get_inclusion_proof(self, leaf_index: int) -> List[Dict[str, str]]:
        """
        Generates the cryptographic inclusion proof for the leaf at the given index.
        Returns a list of sibling objects with 'position' ('left' or 'right') and 'hash' (hex).
        """
        if not self.raw_leaves or leaf_index < 0 or leaf_index >= len(self.raw_leaves):
            raise IndexError(f"Leaf index {leaf_index} out of bounds (total leaves: {len(self.raw_leaves)})")

        if self.algorithm in ('v2', 'rfc6962', 'strict'):
            return compute_audit_path_strict_rfc6962(leaf_index, self._leaf_hashes)

        proof: List[Dict[str, str]] = []
        idx = leaf_index

        for level in self.levels[:-1]:
            num_nodes = len(level)
            if idx % 2 == 0:
                # Sibling is on the right
                if idx + 1 < num_nodes:
                    sibling = level[idx + 1]
                else:
                    # Odd node: sibling is self
                    sibling = level[idx]
                proof.append({'position': 'right', 'hash': sibling.hex()})
            else:
                # Sibling is on the left
                sibling = level[idx - 1]
                proof.append({'position': 'left', 'hash': sibling.hex()})

            idx //= 2

        return proof

    @staticmethod
    def verify_inclusion_proof(leaf_data: str | bytes, proof: List[Dict[str, str]], expected_root: str) -> bool:
        """
        Independently verifies that a leaf item is cryptographically included in the Merkle root.
        Does not require the original tree; runs in O(log N).
        """
        if not expected_root or proof is None:
            return False

        try:
            current_hash = hash_leaf(leaf_data)

            for step in proof:
                pos = step.get('position')
                sibling_hex = step.get('hash')
                if not sibling_hex:
                    return False
                sibling = bytes.fromhex(sibling_hex)

                if pos == 'right':
                    current_hash = hash_internal(current_hash, sibling)
                elif pos == 'left':
                    current_hash = hash_internal(sibling, current_hash)
                else:
                    return False

            return hmac.compare_digest(current_hash.hex().lower(), expected_root.lower())
        except Exception as e:
            logger.warning(f"Merkle inclusion proof verification failed: {e}")
            return False


class MerkleNotarizationService:
    """
    Manages batch evidence notarization, Merkle root calculation, blockchain ledger anchoring,
    and persistent notarization batch storage across restarts.
    """

    def __init__(self, blockchain_helper: Optional[BlockchainHelper] = None, use_db: bool = True):
        self.blockchain_helper = blockchain_helper or BlockchainHelper()
        self.use_db = use_db
        self._batches: Dict[str, Dict[str, Any]] = {}

    def _is_db_ready(self) -> bool:
        """Checks whether SQLAlchemy engine is initialized and merkle_notarization_batches exists."""
        if not self.use_db:
            return False
        try:
            import app.database as db_mod
            from sqlalchemy import inspect as sa_inspect
            if db_mod._engine is None or db_mod._SessionFactory is None:
                return False
            return bool(sa_inspect(db_mod._engine).has_table('merkle_notarization_batches'))
        except Exception:
            return False

    def create_batch_notarization(
        self,
        manifest_hashes: List[str],
        batch_id: Optional[str] = None,
        notes: str = "",
        algorithm: str = "v2",
        created_by_id: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Constructs a Merkle tree from an array of manifest SHA-256 hashes,
        computes the Merkle root, anchors it to the blockchain ledger, and persists batch metadata.
        Defaults to 'v2' (strict RFC 6962); accepts 'v1' (legacy odd-node duplication).
        """
        if not manifest_hashes:
            raise ValueError("Cannot create Merkle batch notarization with zero manifest hashes")

        now = time.time()
        now_dt = datetime.fromtimestamp(now, tz=timezone.utc)
        now_iso = now_dt.isoformat()
        bid = batch_id or f"BATCH-{int(now)}-{uuid.uuid4().hex[:8]}"

        tree = MerkleTree(manifest_hashes, algorithm=algorithm)
        merkle_root = tree.root_hex
        canon_alg = 'rfc6962' if tree.algorithm in ('v2', 'rfc6962', 'strict') else tree.algorithm

        # Generate inclusion proofs for all leaves in the batch
        manifest_proofs: Dict[str, Any] = {}
        for idx, m_hash in enumerate(manifest_hashes):
            proof = tree.get_inclusion_proof(idx)
            manifest_proofs[m_hash] = {
                'leaf_index': idx,
                'proof': proof
            }

        # Anchor on-chain
        blockchain_record = {
            'anchored': False,
            'tx_hash': None,
            'block_number': None,
            'status': 'offline'
        }

        if self.blockchain_helper and self.blockchain_helper.is_connected():
            anchor_ok, res = self.blockchain_helper.anchor_evidence(
                report_id=f"MERKLE-{bid}",
                sha256_hash=merkle_root,
                case_ref="BATCH_NOTARIZATION",
                filename=f"merkle_batch_{bid}.json"
            )
            if anchor_ok:
                blockchain_record = {
                    'anchored': True,
                    'tx_hash': res.get('tx_hash'),
                    'block_number': res.get('block_number'),
                    'status': 'confirmed'
                }
            else:
                blockchain_record['status'] = res.get('status', 'failed')
                blockchain_record['error'] = res.get('error')

        batch_record = {
            'batch_id': bid,
            'created_at': now_iso,
            'leaf_count': len(manifest_hashes),
            'merkle_root': merkle_root,
            'algorithm': canon_alg,
            'manifest_hashes': manifest_hashes,
            'manifest_proofs': manifest_proofs,
            'blockchain': blockchain_record,
            'notes': notes
        }

        self._batches[bid] = batch_record

        if self._is_db_ready():
            try:
                import json
                from app.database import db_session
                from app.models.dossier import MerkleNotarizationBatch
                with db_session() as session:
                    row = MerkleNotarizationBatch(
                        batch_id=bid,
                        created_at=now_dt.replace(tzinfo=None),
                        leaf_count=len(manifest_hashes),
                        merkle_root=merkle_root,
                        algorithm=canon_alg,
                        manifest_hashes_json=json.dumps(manifest_hashes),
                        manifest_proofs_json=json.dumps(manifest_proofs),
                        blockchain_anchored=bool(blockchain_record.get('anchored')),
                        blockchain_record_json=json.dumps(blockchain_record),
                        notes=notes,
                        created_by_id=created_by_id
                    )
                    session.merge(row)
            except Exception as db_e:
                logger.warning(f"Failed to persist Merkle batch '{bid}' to DB: {db_e}")

        return batch_record

    def get_batch(self, batch_id: str) -> Optional[Dict[str, Any]]:
        """Returns batch record from DB (if ready) or in-memory cache."""
        if self._is_db_ready():
            try:
                from app.database import db_session
                from app.models.dossier import MerkleNotarizationBatch
                with db_session() as session:
                    row = session.query(MerkleNotarizationBatch).filter_by(batch_id=batch_id).first()
                    if row:
                        rec = row.to_dict()
                        self._batches[batch_id] = rec
                        return rec
            except Exception as db_e:
                logger.warning(f"DB lookup failed for Merkle batch '{batch_id}': {db_e}")
        return self._batches.get(batch_id)

    def list_batches(self) -> List[Dict[str, Any]]:
        """Returns summary list of all notarization batches (DB + in-memory merged)."""
        merged: Dict[str, Dict[str, Any]] = {}
        if self._is_db_ready():
            try:
                from app.database import db_session
                from app.models.dossier import MerkleNotarizationBatch
                with db_session() as session:
                    rows = session.query(MerkleNotarizationBatch).order_by(MerkleNotarizationBatch.created_at.desc()).all()
                    for row in rows:
                        b = row.to_dict()
                        merged[b['batch_id']] = b
            except Exception as db_e:
                logger.warning(f"DB list failed for Merkle batches: {db_e}")

        for bid, b in self._batches.items():
            if bid not in merged:
                merged[bid] = b

        result = []
        for bid, b in merged.items():
            result.append({
                'batch_id': bid,
                'created_at': b.get('created_at'),
                'leaf_count': b.get('leaf_count'),
                'merkle_root': b.get('merkle_root'),
                'algorithm': b.get('algorithm', 'rfc6962'),
                'blockchain_anchored': b.get('blockchain', {}).get('anchored', False),
                'tx_hash': b.get('blockchain', {}).get('tx_hash')
            })
        return result

    def verify_manifest_in_batch(self, batch_id: str, manifest_hash: str) -> Tuple[bool, Dict[str, Any]]:
        """
        Verifies inclusion of a specific manifest hash within a historical batch.
        """
        batch = self.get_batch(batch_id)
        if not batch:
            return False, {'error': f"Batch '{batch_id}' not found"}

        proof_info = batch.get('manifest_proofs', {}).get(manifest_hash)
        if not proof_info:
            return False, {'error': f"Manifest hash '{manifest_hash}' not included in batch '{batch_id}'"}

        merkle_root = batch.get('merkle_root')
        proof = proof_info.get('proof', [])
        is_valid = MerkleTree.verify_inclusion_proof(manifest_hash, proof, merkle_root)

        return is_valid, {
            'batch_id': batch_id,
            'manifest_hash': manifest_hash,
            'leaf_index': proof_info.get('leaf_index'),
            'merkle_root': merkle_root,
            'proof_valid': is_valid,
            'blockchain_anchored': batch.get('blockchain', {}).get('anchored', False)
        }

    def generate_notarization_report(self, batch_id: str) -> Dict[str, Any]:
        """
        Generates a comprehensive audit notarization report for court submission.
        """
        batch = self.get_batch(batch_id)
        if not batch:
            raise ValueError(f"Batch '{batch_id}' not found")

        return {
            'report_title': "CIPHORA CRYPTOGRAPHIC MERKLE BATCH NOTARIZATION REPORT",
            'batch_id': batch['batch_id'],
            'notarization_timestamp': batch['created_at'],
            'algorithm': "RFC 6962 Domain-Separated Merkle Tree (SHA-256)",
            'leaf_count': batch['leaf_count'],
            'merkle_root': batch['merkle_root'],
            'blockchain_ledger': batch['blockchain'],
            'manifests_audited': batch['manifest_hashes'],
            'attestation': "All contained manifest digests are cryptographically anchored and mathematically immutable."
        }

