import json
import os
import subprocess
import uuid

import pytest

from app.blockchain import ADAPTER_AVAILABLE, BlockchainHelper

_HARNESS_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), 'helpers', 'ephemeral_ganache_harness.js')
)


def _start_ephemeral_evm(network_id=5777, chain_id=1337):
    env = {
        **os.environ,
        'TEST_EVM_NETWORK_ID': str(network_id),
        'TEST_EVM_CHAIN_ID': str(chain_id),
    }
    proc = subprocess.Popen(
        ['node', _HARNESS_PATH],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    info = None
    while True:
        line = proc.stdout.readline()
        if not line:
            stderr_out = proc.stderr.read() if proc.stderr else ''
            proc.kill()
            raise RuntimeError(f'Ephemeral Ganache test harness exited early: {stderr_out}')
        if line.startswith('READY_JSON:'):
            info = json.loads(line[len('READY_JSON:'):].strip())
            break
    return proc, info


def _stop_ephemeral_evm(proc):
    try:
        if proc.stdin:
            proc.stdin.close()
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


@pytest.fixture(scope='module')
def isolated_evm_env():
    proc, info = _start_ephemeral_evm(network_id=5777, chain_id=1337)
    try:
        yield info
    finally:
        _stop_ephemeral_evm(proc)


@pytest.mark.skipif(not ADAPTER_AVAILABLE, reason='Requires Node.js + Ethers.js adapter runtime')
class TestSmartContractHardening:
    """
    Functional & security tests against the Forensic.sol smart contract executed
    through the Node.js Ethers.js adapter on an isolated ephemeral test EVM.
    Never modifies live Ganache (127.0.0.1:7545) or Quickstart chain data.
    """

    @pytest.fixture(autouse=True)
    def setup_helper(self, isolated_evm_env):
        self.bc = BlockchainHelper(
            ganache_url=isolated_evm_env['rpcUrl'],
            contract_address=isolated_evm_env['contractAddress'],
            expected_network_id=5777,
            adapter_mode='subprocess',
        )
        self.owner = self.bc.owner
        self.accounts = isolated_evm_env['accounts']

    def test_owner_and_registrar_initialization(self):
        """Deployer is set as contract owner and initial authorized registrar."""
        assert self.owner == self.accounts[0]
        assert self.bc.is_registrar(self.owner) is True

    def test_authorized_registrar_can_anchor_evidence(self):
        """Authorized account can anchor evidence with valid 64-char SHA-256 hash."""
        report_id = f'test_sc_001_{uuid.uuid4().hex[:8]}'
        sha256_hash = '11' * 32
        success, res = self.bc.anchor_evidence(
            report_id=report_id,
            sha256_hash=sha256_hash,
            case_ref='FIR-2026-SC01',
            filename='evidence_sc01.bin',
        )
        assert success is True
        assert res['status'] == 'confirmed'
        assert res['block_number'] > 0
        assert res['tx_hash'].startswith('0x')

        verified = self.bc.verify_evidence_on_chain(report_id, sha256_hash)
        assert verified['anchored'] is True
        assert verified['matched'] is True
        assert verified['registered_hash'] == sha256_hash

    def test_unauthorized_account_cannot_anchor(self):
        """Account not in authorizedRegistrars mapping cannot call anchorEvidence."""
        unauthorized_acc = self.accounts[3]
        assert self.bc.is_registrar(unauthorized_acc) is False

        report_id = f'test_sc_unauth_{uuid.uuid4().hex[:8]}'
        sha256_hash = '22' * 32

        success, res = self.bc.anchor_evidence(
            report_id=report_id,
            sha256_hash=sha256_hash,
            from_account=unauthorized_acc,
        )
        assert success is False
        assert 'not authorized' in res.get('error', '').lower()

    def test_owner_can_authorize_and_revoke_registrars(self):
        """Owner can add a registrar, account can anchor, owner revokes, subsequent calls revert."""
        new_registrar = self.accounts[4]
        report_id = f'test_sc_reg_lifecycle_{uuid.uuid4().hex[:8]}'
        sha256_hash = '33' * 32

        ok, _ = self.bc.set_registrar(new_registrar, True)
        assert ok is True
        assert self.bc.is_registrar(new_registrar) is True

        success, res = self.bc.anchor_evidence(
            report_id=report_id,
            sha256_hash=sha256_hash,
            from_account=new_registrar,
        )
        assert success is True
        assert res['status'] == 'confirmed'

        ok2, _ = self.bc.set_registrar(new_registrar, False)
        assert ok2 is True
        assert self.bc.is_registrar(new_registrar) is False

        success2, res2 = self.bc.anchor_evidence(
            report_id=f'test_sc_after_revoke_{uuid.uuid4().hex[:8]}',
            sha256_hash='44' * 32,
            from_account=new_registrar,
        )
        assert success2 is False
        assert 'not authorized' in res2.get('error', '').lower()

    def test_invalid_sha256_rejected(self):
        """Rejects invalid hash length or non-hex characters."""
        short_hash = 'a' * 32
        success, res = self.bc.anchor_evidence(f'test_sc_short_{uuid.uuid4().hex[:8]}', short_hash)
        assert success is False
        assert 'invalid sha-256 hash' in res.get('error', '').lower()

        bad_chars = 'z' * 64
        success2, res2 = self.bc.anchor_evidence(f'test_sc_badhex_{uuid.uuid4().hex[:8]}', bad_chars)
        assert success2 is False
        assert 'invalid sha-256 hash' in res2.get('error', '').lower()

    def test_empty_evidence_id_rejected(self):
        """Rejects empty evidence identifier."""
        success, res = self.bc.anchor_evidence('', '55' * 32)
        assert success is False
        assert 'cannot be empty' in res.get('error', '').lower()

    def test_duplicate_identical_hash_is_idempotent(self):
        """Anchoring the same evidence ID with identical hash succeeds idempotently."""
        report_id = f'test_sc_idempotent_{uuid.uuid4().hex[:8]}'
        sha256_hash = '66' * 32

        s1, res1 = self.bc.anchor_evidence(report_id, sha256_hash)
        assert s1 is True
        assert res1['idempotent'] is False

        s2, res2 = self.bc.anchor_evidence(report_id, sha256_hash)
        assert s2 is True
        assert res2['idempotent'] is True
        assert res2['status'] == 'confirmed'

    def test_conflicting_hash_for_same_id_is_rejected(self):
        """Anchoring a conflicting hash for an already-registered evidence ID fails."""
        report_id = f'test_sc_conflict_{uuid.uuid4().hex[:8]}'
        original_hash = '77' * 32
        conflicting_hash = '88' * 32

        s1, _ = self.bc.anchor_evidence(report_id, original_hash)
        assert s1 is True

        s2, res2 = self.bc.anchor_evidence(report_id, conflicting_hash)
        assert s2 is False
        assert res2.get('conflict') is True or 'conflicting' in res2.get('error', '').lower()

    def test_direct_on_chain_verification(self):
        """verifyEvidenceHash accurately identifies matched, mismatched, and unanchored hashes."""
        report_id = f'test_sc_verify_flow_{uuid.uuid4().hex[:8]}'
        sha256_hash = '99' * 32
        tampered_hash = '00' * 32

        v1 = self.bc.verify_evidence_on_chain(report_id, sha256_hash)
        assert v1['anchored'] is False
        assert v1['status'] == 'not_anchored'

        self.bc.anchor_evidence(report_id, sha256_hash)

        v2 = self.bc.verify_evidence_on_chain(report_id, sha256_hash)
        assert v2['anchored'] is True
        assert v2['matched'] is True
        assert v2['registered_hash'] == sha256_hash

        v3 = self.bc.verify_evidence_on_chain(report_id, tampered_hash)
        assert v3['anchored'] is True
        assert v3['matched'] is False

    def test_direct_record_lookup(self):
        """getEvidenceRecord retrieves anchored struct cleanly."""
        report_id = f'test_sc_lookup_{uuid.uuid4().hex[:8]}'
        sha256_hash = 'ab' * 32
        self.bc.anchor_evidence(report_id, sha256_hash, case_ref='FIR-LOOKUP-01', filename='lookup.dat')

        rec = self.bc.get_evidence_record(report_id)
        assert rec is not None
        assert rec['fileid'] == report_id
        assert rec['sha256_hash'] == sha256_hash
        assert rec['case_ref'] == 'FIR-LOOKUP-01'
        assert rec['filename'] == 'lookup.dat'
        assert rec['exists'] is True

    def test_legacy_add_report_compatibility(self):
        """Legacy addReport works via Ethers.js adapter, increments list, and indexes SHA-256."""
        before = self.bc.get_all_reports()
        fileid = f'legacy_rep_{uuid.uuid4().hex[:6]}'
        sha256_hash = 'cd' * 32

        success, tx = self.bc.add_report(
            fileid=fileid,
            lid='lab_1',
            date='2026-10-30',
            description=sha256_hash,
            refid='crime_1',
            status='pending',
            filename='legacy.bin',
        )
        assert success is True
        assert tx.startswith('0x')

        after = self.bc.get_all_reports()
        assert len(after) == len(before) + 1
        assert any(r['fileid'] == fileid for r in after)

        verified = self.bc.verify_evidence_on_chain(fileid, sha256_hash)
        assert verified['anchored'] is True
        assert verified['matched'] is True
        assert verified['registered_hash'] == sha256_hash
