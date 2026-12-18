import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

import pytest

from app.blockchain import ADAPTER_AVAILABLE, ETHERS_AVAILABLE, BlockchainHelper

_HARNESS_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), 'helpers', 'ephemeral_ganache_harness.js')
)
_SERVER_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), '..', 'blockchain-adapter', 'server.js')
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def _start_ephemeral_evm(network_id=5777, chain_id=1337, deploy=True):
    env = {
        **os.environ,
        'TEST_EVM_NETWORK_ID': str(network_id),
        'TEST_EVM_CHAIN_ID': str(chain_id),
        'TEST_EVM_DEPLOY': '1' if deploy else '0',
    }
    proc = subprocess.Popen(
        ['node', _HARNESS_PATH],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    while True:
        line = proc.stdout.readline()
        if not line:
            err = proc.stderr.read() if proc.stderr else ''
            proc.kill()
            raise RuntimeError(f'Ephemeral EVM harness failed to start: {err}')
        if line.startswith('READY_JSON:'):
            return proc, json.loads(line[len('READY_JSON:'):].strip())


def _stop_proc(proc):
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


def test_no_web3_dependency_in_runtime_modules():
    """Verify web3 is no longer imported or used by app.blockchain."""
    assert ADAPTER_AVAILABLE is True
    assert ETHERS_AVAILABLE is True
    assert 'web3' not in sys.modules

    with open(os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app', 'blockchain.py')), 'r', encoding='utf-8') as f:
        src = f.read()
    assert 'from web3 import' not in src
    assert 'import web3' not in src


@pytest.fixture(scope='module')
def live_evm_and_adapter():
    evm_proc, evm_info = _start_ephemeral_evm(network_id=5777, chain_id=1337, deploy=True)
    adapter_port = _find_free_port()
    adapter_token = f'tok_{uuid.uuid4().hex}'

    adapter_env = {
        **os.environ,
        'CIPHORA_BC_ADAPTER_PORT': str(adapter_port),
        'CIPHORA_BC_ADAPTER_TOKEN': adapter_token,
        'CIPHORA_BC_ADAPTER_WRITE_LIMIT': '4',
        'GANACHE_URL': evm_info['rpcUrl'],
        'CONTRACT_ADDRESS': evm_info['contractAddress'],
    }
    adapter_proc = subprocess.Popen(
        ['node', _SERVER_PATH],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=adapter_env,
    )

    banner = adapter_proc.stdout.readline()
    if not banner:
        _stop_proc(adapter_proc)
        _stop_proc(evm_proc)
        raise RuntimeError('Adapter HTTP server failed to start')

    try:
        yield {
            'evm': evm_info,
            'adapter_url': f'http://127.0.0.1:{adapter_port}',
            'adapter_token': adapter_token,
        }
    finally:
        _stop_proc(adapter_proc)
        _stop_proc(evm_proc)


class TestEthersAdapterConnectivityAndContracts:
    def test_http_adapter_health_and_contract_info(self, live_evm_and_adapter):
        cfg = live_evm_and_adapter
        bc = BlockchainHelper(
            ganache_url=cfg['evm']['rpcUrl'],
            contract_address=cfg['evm']['contractAddress'],
            expected_network_id=5777,
            adapter_url=cfg['adapter_url'],
            adapter_mode='http',
            adapter_token=cfg['adapter_token'],
        )
        health = bc.get_health_details()
        assert health['connected'] is True
        assert health['status'] == 'online'
        assert health['state_code'] == 'HEALTHY'
        assert health['adapter_engine'] == 'ethers.js'
        assert health['transport_mode'] == 'http'
        assert health['rpc_reachable'] is True
        assert health['contract_deployed'] is True
        assert health['contract_reachable'] is True
        assert health['network_id'] == 5777
        assert health['owner'] == cfg['evm']['accounts'][0]

        info = bc.get_contract_info()
        assert info['connected'] is True
        assert info['contract_address'] == cfg['evm']['contractAddress']

    def test_http_adapter_anchor_receipt_and_verify(self, live_evm_and_adapter):
        cfg = live_evm_and_adapter
        bc = BlockchainHelper(
            ganache_url=cfg['evm']['rpcUrl'],
            contract_address=cfg['evm']['contractAddress'],
            expected_network_id=5777,
            adapter_url=cfg['adapter_url'],
            adapter_mode='http',
            adapter_token=cfg['adapter_token'],
        )
        fileid = f'eth_http_{uuid.uuid4().hex[:8]}'
        sha = 'e3' * 32
        ok, res = bc.anchor_evidence(fileid, sha, case_ref='FIR-2026-ETH1', filename='usb.img')
        assert ok is True
        assert res['status'] == 'confirmed'
        assert res['tx_hash'].startswith('0x')
        assert any(ev['event'] == 'EvidenceAnchored' for ev in res.get('events', []))

        receipt = bc.get_transaction_receipt(res['tx_hash'])
        assert receipt is not None
        assert receipt['status'] == 'confirmed'
        assert receipt['transaction_hash'] == res['tx_hash']
        assert any(ev['event'] == 'EvidenceAnchored' for ev in receipt['events'])

        verify = bc.verify_evidence_on_chain(fileid, sha)
        assert verify['connected'] is True
        assert verify['anchored'] is True
        assert verify['matched'] is True

    def test_http_adapter_security_auth_and_rate_limit(self, live_evm_and_adapter):
        cfg = live_evm_and_adapter
        # Missing/wrong token must return 401
        req_unauth = urllib.request.Request(f"{cfg['adapter_url']}/health", method='GET')
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req_unauth, timeout=3)
        assert exc_info.value.code == 401

        # Unsupported route returns 404
        req_404 = urllib.request.Request(
            f"{cfg['adapter_url']}/rpc",
            data=b'{}',
            headers={'X-Ciphora-Adapter-Token': cfg['adapter_token'], 'Content-Type': 'application/json'},
            method='POST',
        )
        with pytest.raises(urllib.error.HTTPError) as exc_404:
            urllib.request.urlopen(req_404, timeout=3)
        assert exc_404.value.code == 404

        # Non-loopback adapter URL blocked client-side (SSRF guard)
        bad_bc = BlockchainHelper(adapter_url='http://192.168.1.99:5055', adapter_mode='http')
        health = bad_bc.get_health_details()
        assert health['connected'] is False
        assert health['state_code'] == 'ADAPTER_UNSAFE_URL'

        # Non-loopback RPC URL blocked server-side inside adapter (RPC SSRF guard)
        req_rpc_ssrf = urllib.request.Request(
            f"{cfg['adapter_url']}/execute",
            data=json.dumps({
                'op': 'health',
                'payload': {'rpcUrl': 'http://169.254.169.254/latest/meta-data/'},
            }).encode('utf-8'),
            headers={'X-Ciphora-Adapter-Token': cfg['adapter_token'], 'Content-Type': 'application/json'},
            method='POST',
        )
        with pytest.raises(urllib.error.HTTPError) as exc_ssrf:
            urllib.request.urlopen(req_rpc_ssrf, timeout=3)
        assert exc_ssrf.value.code == 400

        # Trigger write rate limit (configured MAX=4 in fixture)
        hit_429 = False
        for idx in range(7):
            req_w = urllib.request.Request(
                f"{cfg['adapter_url']}/execute",
                data=json.dumps({
                    'op': 'anchor_evidence',
                    'payload': {'fileid': f'rl_{idx}', 'sha256Hash': 'bad'},
                }).encode('utf-8'),
                headers={'X-Ciphora-Adapter-Token': cfg['adapter_token'], 'Content-Type': 'application/json'},
                method='POST',
            )
            try:
                urllib.request.urlopen(req_w, timeout=3)
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    hit_429 = True
                    break
        assert hit_429 is True


class TestEthersAdapterFailureDiagnostics:
    def test_ganache_stopped_unreachable(self):
        dead_port = _find_free_port()
        bc = BlockchainHelper(
            ganache_url=f'http://127.0.0.1:{dead_port}',
            contract_address='0xe78A0F7E598Cc8b0Bb87894B0F60dD2a88d6a8Ab',
            adapter_mode='subprocess',
        )
        health = bc.get_health_details()
        assert health['connected'] is False
        assert health['status'] == 'offline'
        assert health['state_code'] == 'GANACHE_RPC_UNREACHABLE'
        assert bc.is_connected() is False

    def test_adapter_unavailable_missing_node(self):
        bc = BlockchainHelper(
            node_executable='C:\\nonexistent\\node_missing.exe',
            cli_script='C:\\nonexistent\\cli.js',
            adapter_mode='subprocess',
        )
        health = bc.get_health_details()
        assert health['connected'] is False
        assert health['state_code'] == 'ADAPTER_UNAVAILABLE'

    def test_wrong_network_id_detected(self):
        evm_proc, evm_info = _start_ephemeral_evm(network_id=9999, chain_id=9999, deploy=True)
        try:
            bc = BlockchainHelper(
                ganache_url=evm_info['rpcUrl'],
                contract_address=evm_info['contractAddress'],
                expected_network_id=5777,
                adapter_mode='subprocess',
            )
            health = bc.get_health_details()
            assert health['connected'] is False
            assert health['rpc_reachable'] is True
            assert health['state_code'] == 'NETWORK_ID_MISMATCH'
        finally:
            _stop_proc(evm_proc)

    def test_contract_not_deployed_detected(self):
        evm_proc, evm_info = _start_ephemeral_evm(network_id=5777, chain_id=1337, deploy=False)
        try:
            # EOA address has no deployed contract bytecode
            bc = BlockchainHelper(
                ganache_url=evm_info['rpcUrl'],
                contract_address=evm_info['accounts'][1],
                expected_network_id=5777,
                adapter_mode='subprocess',
            )
            health = bc.get_health_details()
            assert health['connected'] is False
            assert health['rpc_reachable'] is True
            assert health['state_code'] == 'CONTRACT_NOT_DEPLOYED'
        finally:
            _stop_proc(evm_proc)

    def test_missing_and_invalid_abi_detected(self, tmp_path):
        evm_proc, evm_info = _start_ephemeral_evm(network_id=5777, chain_id=1337, deploy=True)
        try:
            missing_artifact = str(tmp_path / 'does_not_exist.json')
            bc_missing = BlockchainHelper(
                ganache_url=evm_info['rpcUrl'],
                contract_address=evm_info['contractAddress'],
                expected_network_id=5777,
                artifact_path=missing_artifact,
                adapter_mode='subprocess',
            )
            h_missing = bc_missing.get_health_details()
            assert h_missing['connected'] is False
            assert h_missing['state_code'] == 'CONTRACT_ABI_MISSING'

            bad_artifact = tmp_path / 'BadForensic.json'
            bad_artifact.write_text(json.dumps({'abi': [{'type': 'function', 'name': 'owner', 'inputs': [], 'outputs': [{'type': 'address'}], 'stateMutability': 'view'}]}), encoding='utf-8')
            bc_bad_abi = BlockchainHelper(
                ganache_url=evm_info['rpcUrl'],
                contract_address=evm_info['contractAddress'],
                expected_network_id=5777,
                artifact_path=str(bad_artifact),
                adapter_mode='subprocess',
            )
            h_bad_abi = bc_bad_abi.get_health_details()
            assert h_bad_abi['connected'] is False
            assert h_bad_abi['state_code'] == 'CONTRACT_ABI_MISMATCH'

            # Empty artifact with no deployed networks + empty address -> CONTRACT_ADDRESS_MISSING
            no_net_artifact = tmp_path / 'NoNetForensic.json'
            with open(os.path.join(os.path.dirname(__file__), '..', 'build', 'contracts', 'Forensic.json'), 'r', encoding='utf-8') as f:
                orig = json.load(f)
            orig['networks'] = {}
            no_net_artifact.write_text(json.dumps(orig), encoding='utf-8')

            bc_no_addr = BlockchainHelper(
                ganache_url=evm_info['rpcUrl'],
                contract_address='',
                expected_network_id=5777,
                artifact_path=str(no_net_artifact),
                adapter_mode='subprocess',
            )
            h_no_addr = bc_no_addr.get_health_details()
            assert h_no_addr['connected'] is False
            assert h_no_addr['state_code'] == 'CONTRACT_ADDRESS_MISSING'

            # Invalid address format
            bc_bad_addr = BlockchainHelper(
                ganache_url=evm_info['rpcUrl'],
                contract_address='0xINVALID',
                expected_network_id=5777,
                adapter_mode='subprocess',
            )
            h_bad_addr = bc_bad_addr.get_health_details()
            assert h_bad_addr['connected'] is False
            assert h_bad_addr['state_code'] == 'CONTRACT_ADDRESS_INVALID'
        finally:
            _stop_proc(evm_proc)


def _start_adapter_for_evm(evm_info, contract_address=None):
    adapter_port = _find_free_port()
    adapter_token = f'tok_{uuid.uuid4().hex}'
    target_addr = contract_address if contract_address is not None else (evm_info.get('contractAddress') or '')
    adapter_env = {
        **os.environ,
        'CIPHORA_BC_ADAPTER_PORT': str(adapter_port),
        'CIPHORA_BC_ADAPTER_TOKEN': adapter_token,
        'CIPHORA_BC_ADAPTER_WRITE_LIMIT': '20',
        'GANACHE_URL': evm_info['rpcUrl'],
        'CONTRACT_ADDRESS': target_addr,
    }
    adapter_proc = subprocess.Popen(
        ['node', _SERVER_PATH],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=adapter_env,
    )
    banner = adapter_proc.stdout.readline()
    if not banner:
        err = adapter_proc.stderr.read() if adapter_proc.stderr else ''
        _stop_proc(adapter_proc)
        raise RuntimeError(f'Ephemeral HTTP adapter server failed to start: {err}')
    return adapter_proc, f'http://127.0.0.1:{adapter_port}', adapter_token


class TestBlockchainDashboardAndLifecycleConsistency:
    """
    Isolated real-process tests verifying:
    - All 5 role dashboards (/api/evidence/system/health), Admin telemetry, and Public Portal Plane 5
    - Test B: Real Ganache stop -> immediate stale-cache invalidation (OFFLINE) -> recovery (ONLINE)
    - Test C: CONTRACT_NOT_DEPLOYED state when Ganache RPC is reachable but bytecode is missing
    """

    def _seed_roles_report_and_dossier(self, app, seed_users):
        import hashlib
        import bcrypt
        from app.database import db_session
        from app.models import Login, Report, ForensicDossier

        with db_session() as session:
            pw_hash = bcrypt.hashpw(b'TestRole123!', bcrypt.gensalt()).decode('utf-8')
            hospital_login = Login(
                user_name='test_hospital_bc',
                password=pw_hash,
                type='hospital',
                status='approved',
            )
            doctor_login = Login(
                user_name='test_doctor_bc',
                password=pw_hash,
                type='doctor',
                status='approved',
            )
            session.add_all([hospital_login, doctor_login])
            session.flush()

            content = b'SYNTHETIC ISOLATED TEST B/C EVIDENCE PAYLOAD'
            sha = hashlib.sha256(content).hexdigest()
            md5 = hashlib.md5(content).hexdigest()
            fname = 'isolated_bc_test.txt'
            fpath = os.path.join(app.config['UPLOAD_FOLDER'], fname)
            with open(fpath, 'wb') as f:
                f.write(content)

            report = Report(
                crime_id=seed_users['crime_id'],
                lab_id=seed_users['lab_id'],
                file_name=fname,
                status='pending',
                sha256_hash=sha,
                md5_hash=md5,
                current_custodian_id=seed_users['police_login_id'],
            )
            session.add(report)
            session.flush()

            manifest = json.dumps({'dossier_number': 'DOS-TEST-BC-001', 'report_id': report.report_id})
            manifest_sha = hashlib.sha256(manifest.encode('utf-8')).hexdigest()
            dossier = ForensicDossier(
                dossier_number='DOS-TEST-BC-001',
                report_id=report.report_id,
                crime_id=seed_users['crime_id'],
                dossier_scope='SINGLE_EXHIBIT',
                exhibit_count=1,
                merkle_root=sha,
                merkle_algorithm='rfc6962',
                generated_by_id=seed_users['approved_admin_id'],
                issuing_officer_name='superadmin',
                manifest_version='1.0',
                manifest_payload=manifest,
                manifest_sha256=manifest_sha,
                pdf_sha256=sha,
                signing_algorithm='Ed25519',
                signing_key_id='test-key',
                status='ACTIVE',
            )
            session.add(dossier)
            session.commit()

            return {
                'report_id': report.report_id,
                'sha256': sha,
                'dossier_number': dossier.dossier_number,
                'hospital_login_id': hospital_login.login_id,
                'doctor_login_id': doctor_login.login_id,
            }

    def test_all_dashboards_and_online_offline_recovery_lifecycle(self, client, app, seed_users, monkeypatch):
        from app.config import Config
        from app.database import db_session
        from app.models import Report
        from tests.conftest import make_jwt
        import app.blockchain as bc_mod

        seeded = self._seed_roles_report_and_dossier(app, seed_users)
        evm1, info1 = _start_ephemeral_evm(network_id=5777, chain_id=1337, deploy=True)
        adapter1, adapter_url1, adapter_token1 = _start_adapter_for_evm(info1)
        evm2 = None
        adapter2 = None
        try:
            monkeypatch.setattr(Config, 'GANACHE_URL', info1['rpcUrl'])
            monkeypatch.setattr(Config, 'CONTRACT_ADDRESS', info1['contractAddress'])
            monkeypatch.setattr(Config, 'BC_ADAPTER_URL', adapter_url1)
            monkeypatch.setattr(Config, 'BC_ADAPTER_TOKEN', adapter_token1)
            monkeypatch.setattr(Config, 'BC_ADAPTER_MODE', 'http')
            monkeypatch.setattr(Config, 'EXPECTED_NETWORK_ID', 5777)
            bc_mod._HEALTH_CACHE.clear()

            # Unauthenticated /system/health must be rejected
            assert client.get('/api/evidence/system/health').status_code == 401

            role_tokens = {
                'admin': make_jwt(seed_users['approved_admin_id'], 'admin', 'superadmin'),
                'police': make_jwt(seed_users['police_login_id'], 'police', 'officer_smith'),
                'hospital': make_jwt(seeded['hospital_login_id'], 'hospital', 'test_hospital_bc'),
                'doctor': make_jwt(seeded['doctor_login_id'], 'doctor', 'test_doctor_bc'),
                'lab': make_jwt(seed_users['lab_login_id'], 'lab', 'forensic_lab_1'),
            }

            # All 5 roles observe ONLINE / HEALTHY
            for role, tok in role_tokens.items():
                r = client.get('/api/evidence/system/health?refresh=1', headers={'Authorization': f'Bearer {tok}'})
                assert r.status_code == 200, f'{role} failed: {r.data}'
                body = r.get_json()
                assert body['blockchain_status'] == 'online'
                assert body['blockchain_connected'] is True
                assert body['blockchain_state_code'] == 'HEALTHY'
                assert body['blockchain']['contract_address'] == info1['contractAddress']

            # Admin Dashboard + Admin Blockchain Status ONLINE
            adm_hdr = {'Authorization': f"Bearer {role_tokens['admin']}"}
            dash_on = client.get('/api/admin/dashboard?refresh=1', headers=adm_hdr).get_json()['metrics']
            assert dash_on['blockchain_status'] == 'online'
            assert dash_on['blockchain_state_code'] == 'HEALTHY'

            bc_on = client.get('/api/admin/blockchain/status', headers=adm_hdr).get_json()
            assert bc_on['status'] == 'online'
            assert bc_on['connected'] is True

            # Anchor the synthetic isolated report and verify Public Portal Plane 5 MATCH
            anc_res = client.post(
                f"/api/evidence/{seeded['report_id']}/anchor",
                headers={'Authorization': f"Bearer {role_tokens['police']}"},
            )
            assert anc_res.status_code in (200, 201), anc_res.data

            ver_on = client.get(f"/api/evidence/{seeded['report_id']}/verify", headers=adm_hdr).get_json()
            assert ver_on['tripartite_verification']['overall_verdict'] == 'VERIFIED_AUTHENTIC'

            pub_on = client.get(f"/api/public/dossiers/{seeded['dossier_number']}/verify").get_json()
            p5_on = pub_on['verification_summary']['plane_5_blockchain']
            assert p5_on['node_connected'] is True
            assert p5_on['state_code'] == 'HEALTHY'
            assert p5_on['status'] == 'MATCH'

            # TEST B: Stop Ganache #1 ONLY -> immediate cache invalidation -> OFFLINE across all endpoints
            _stop_proc(evm1)
            evm1 = None

            # Intentionally omit ?refresh=1 to verify 10s cache invalidates immediately on closed TCP port
            for role, tok in role_tokens.items():
                r_off = client.get('/api/evidence/system/health', headers={'Authorization': f'Bearer {tok}'})
                assert r_off.status_code == 200
                b_off = r_off.get_json()
                assert b_off['blockchain_status'] == 'offline', f'{role} stayed online after Ganache stop'
                assert b_off['blockchain_connected'] is False
                assert b_off['blockchain_state_code'] == 'GANACHE_RPC_UNREACHABLE'

            dash_off = client.get('/api/admin/dashboard', headers=adm_hdr).get_json()['metrics']
            assert dash_off['blockchain_status'] == 'offline'
            assert dash_off['blockchain_state_code'] == 'GANACHE_RPC_UNREACHABLE'

            bc_off = client.get('/api/admin/blockchain/status', headers=adm_hdr).get_json()
            assert bc_off['status'] == 'offline'
            assert bc_off['connected'] is False
            assert bc_off['state_code'] == 'GANACHE_RPC_UNREACHABLE'

            pub_off = client.get(f"/api/public/dossiers/{seeded['dossier_number']}/verify").get_json()
            p5_off = pub_off['verification_summary']['plane_5_blockchain']
            assert p5_off['node_connected'] is False
            assert p5_off['state_code'] == 'GANACHE_RPC_UNREACHABLE'
            assert p5_off['status'] == 'BLOCKCHAIN_OFFLINE'

            # Offline verification must NOT flag tampering; DB baseline & blockchain_status remain preserved
            ver_off = client.get(f"/api/evidence/{seeded['report_id']}/verify", headers=adm_hdr).get_json()
            assert ver_off['status'] == 'offline_verified'
            assert ver_off['verified'] is True
            with db_session() as session:
                rep = session.query(Report).filter_by(report_id=seeded['report_id']).first()
                assert rep.sha256_hash == seeded['sha256']
                assert rep.blockchain_status == 'confirmed'

            # RECOVERY: Start Ganache #2 and ensure stale cached offline state recovers immediately on open port
            _stop_proc(adapter1)
            adapter1 = None
            evm2, info2 = _start_ephemeral_evm(network_id=5777, chain_id=1337, deploy=True)
            adapter2, adapter_url2, adapter_token2 = _start_adapter_for_evm(info2)

            monkeypatch.setattr(Config, 'GANACHE_URL', info2['rpcUrl'])
            monkeypatch.setattr(Config, 'CONTRACT_ADDRESS', info2['contractAddress'])
            monkeypatch.setattr(Config, 'BC_ADAPTER_URL', adapter_url2)
            monkeypatch.setattr(Config, 'BC_ADAPTER_TOKEN', adapter_token2)

            # Seed fresh negative cache entry simulating pre-recovery offline cache within 10s TTL
            helper_probe = BlockchainHelper()
            cache_key = (
                helper_probe.ganache_url,
                helper_probe.contract_address,
                str(helper_probe.expected_network_id),
                helper_probe.adapter_url,
                helper_probe.adapter_mode,
                helper_probe.artifact_path,
            )
            bc_mod._HEALTH_CACHE[cache_key] = (
                time.monotonic(),
                {
                    'connected': False,
                    'status': 'offline',
                    'state_code': 'GANACHE_RPC_UNREACHABLE',
                    'rpc_reachable': False,
                },
            )

            rec = client.get('/api/evidence/system/health', headers=adm_hdr).get_json()
            assert rec['blockchain_status'] == 'online'
            assert rec['blockchain_connected'] is True
            assert rec['blockchain_state_code'] == 'HEALTHY'
        finally:
            if adapter1:
                _stop_proc(adapter1)
            if evm1:
                _stop_proc(evm1)
            if adapter2:
                _stop_proc(adapter2)
            if evm2:
                _stop_proc(evm2)
            bc_mod._HEALTH_CACHE.clear()

    def test_contract_not_deployed_surfaced_across_all_endpoints(self, client, app, seed_users, monkeypatch):
        """TEST C: Ganache RPC online but no contract bytecode -> CONTRACT_NOT_DEPLOYED everywhere."""
        from app.config import Config
        from tests.conftest import make_jwt
        import app.blockchain as bc_mod

        seeded = self._seed_roles_report_and_dossier(app, seed_users)
        evm_proc, evm_info = _start_ephemeral_evm(network_id=5777, chain_id=1337, deploy=False)
        eoa_address = evm_info['accounts'][1]
        adapter_proc, adapter_url, adapter_token = _start_adapter_for_evm(evm_info, contract_address=eoa_address)
        try:
            monkeypatch.setattr(Config, 'GANACHE_URL', evm_info['rpcUrl'])
            monkeypatch.setattr(Config, 'CONTRACT_ADDRESS', eoa_address)
            monkeypatch.setattr(Config, 'BC_ADAPTER_URL', adapter_url)
            monkeypatch.setattr(Config, 'BC_ADAPTER_TOKEN', adapter_token)
            monkeypatch.setattr(Config, 'BC_ADAPTER_MODE', 'http')
            monkeypatch.setattr(Config, 'EXPECTED_NETWORK_ID', 5777)
            bc_mod._HEALTH_CACHE.clear()

            adm_hdr = {'Authorization': f"Bearer {make_jwt(seed_users['approved_admin_id'], 'admin', 'superadmin')}"}

            sys_res = client.get('/api/evidence/system/health?refresh=1', headers=adm_hdr).get_json()
            assert sys_res['blockchain_status'] == 'offline'
            assert sys_res['blockchain_connected'] is False
            assert sys_res['blockchain_state_code'] == 'CONTRACT_NOT_DEPLOYED'
            assert sys_res['blockchain']['rpc_reachable'] is True
            assert sys_res['blockchain']['contract_deployed'] is False

            dash_res = client.get('/api/admin/dashboard?refresh=1', headers=adm_hdr).get_json()['metrics']
            assert dash_res['blockchain_status'] == 'offline'
            assert dash_res['blockchain_state_code'] == 'CONTRACT_NOT_DEPLOYED'

            bc_res = client.get('/api/admin/blockchain/status', headers=adm_hdr).get_json()
            assert bc_res['status'] == 'offline'
            assert bc_res['connected'] is False
            assert bc_res['state_code'] == 'CONTRACT_NOT_DEPLOYED'

            pub_res = client.get(f"/api/public/dossiers/{seeded['dossier_number']}/verify").get_json()
            p5 = pub_res['verification_summary']['plane_5_blockchain']
            assert p5['node_connected'] is False
            assert p5['state_code'] == 'CONTRACT_NOT_DEPLOYED'
            assert p5['status'] == 'BLOCKCHAIN_OFFLINE'
        finally:
            _stop_proc(adapter_proc)
            _stop_proc(evm_proc)
            bc_mod._HEALTH_CACHE.clear()

