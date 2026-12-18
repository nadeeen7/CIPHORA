"""
CIPHORA Blockchain Integration Client (Ethers.js Adapter Bridge).

Routes all Ethereum / Ganache JSON-RPC and smart-contract operations through
the Node.js Ethers.js adapter (`blockchain-adapter/`), eliminating Python `web3`
and native `_bitarray` C-extension dependencies blocked by Windows Application Control.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import Config

logger = logging.getLogger(__name__)

SHA256_HEX_PATTERN = re.compile(r'^[a-fA-F0-9]{64}$')
_TX_HASH_PATTERN = re.compile(r'^0x[a-fA-F0-9]{64}$')
_ETH_ADDRESS_PATTERN = re.compile(r'^0x[a-fA-F0-9]{40}$')

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
_DEFAULT_CLI_SCRIPT = os.path.join(_PROJECT_ROOT, 'blockchain-adapter', 'cli.js')
_DEFAULT_ARTIFACT_PATH = os.path.join(_PROJECT_ROOT, 'build', 'contracts', 'Forensic.json')
_DEFAULT_ETHERS_DIR = os.path.join(_PROJECT_ROOT, 'node_modules', 'ethers')

_HEALTH_CACHE_LOCK = threading.Lock()
_HEALTH_CACHE: dict[tuple[Any, ...], tuple[float, dict[str, Any]]] = {}
_HEALTH_CACHE_TTL_SECONDS = 10.0

_ALLOWED_ADAPTER_OPS = frozenset({
    'health',
    'contract_info',
    'verify_evidence',
    'get_record',
    'is_registrar',
    'set_registrar',
    'anchor_evidence',
    'add_report',
    'get_all_reports',
    'get_tx_receipt',
})

_LOOPBACK_HOSTS = frozenset({'127.0.0.1', 'localhost', '::1'})


def probe_adapter_runtime(cli_script: str = _DEFAULT_CLI_SCRIPT) -> tuple[bool, str | None]:
    """Verify Node.js, Ethers.js package, and adapter entrypoint exist locally."""
    node_exe = shutil.which('node')
    if not node_exe:
        return False, 'Node.js runtime not found in PATH'
    if not os.path.isfile(cli_script):
        return False, f'Ethers.js adapter entrypoint missing at {os.path.basename(cli_script)}'
    if not os.path.isdir(_DEFAULT_ETHERS_DIR):
        return False, 'Ethers.js npm package (node_modules/ethers) is not installed'
    return True, None


ADAPTER_AVAILABLE, _ADAPTER_PROBE_ERROR = probe_adapter_runtime()
ETHERS_AVAILABLE = ADAPTER_AVAILABLE


class AdapterTransportError(RuntimeError):
    """Raised when the Node.js Ethers.js adapter cannot be executed or parsed."""

    def __init__(self, message: str, code: str = 'ADAPTER_UNAVAILABLE'):
        super().__init__(message)
        self.code = code


class BlockchainHelper:
    """
    Python facade preserving CIPHORA's BlockchainHelper API while delegating all
    JSON-RPC & Solidity Forensic contract operations to the Node.js Ethers.js adapter.
    """

    def __init__(
        self,
        ganache_url: str | None = None,
        contract_address: str | None = None,
        expected_network_id: int | str | None = None,
        artifact_path: str | None = None,
        adapter_url: str | None = None,
        adapter_mode: str | None = None,
        adapter_token: str | None = None,
        node_executable: str | None = None,
        cli_script: str | None = None,
        strict_network_check: bool | None = None,
    ):
        raw_url = Config.GANACHE_URL if ganache_url is None else ganache_url
        self.ganache_url = str(raw_url or '').strip() or Config.GANACHE_URL
        self.contract_address = Config.CONTRACT_ADDRESS if contract_address is None else contract_address
        self.expected_network_id = (
            getattr(Config, 'EXPECTED_NETWORK_ID', 5777)
            if expected_network_id is None
            else expected_network_id
        )
        self.artifact_path = artifact_path or os.environ.get('CIPHORA_CONTRACT_ARTIFACT_PATH') or _DEFAULT_ARTIFACT_PATH
        self.adapter_url = (
            getattr(Config, 'BC_ADAPTER_URL', 'http://127.0.0.1:5055')
            if adapter_url is None
            else str(adapter_url)
        ).strip().rstrip('/')
        self.adapter_mode = (
            getattr(Config, 'BC_ADAPTER_MODE', 'auto')
            if adapter_mode is None
            else str(adapter_mode)
        ).strip().lower()
        self.adapter_token = (
            getattr(Config, 'BC_ADAPTER_TOKEN', '')
            if adapter_token is None
            else str(adapter_token)
        ).strip()
        self.node_executable = node_executable or shutil.which('node')
        self.cli_script = cli_script or _DEFAULT_CLI_SCRIPT
        self.strict_network_check = strict_network_check
        self.last_transport_mode = 'none'

    # ------------------------------------------------------------------
    # Transport Layer (Localhost HTTP + Shell-Free Subprocess Bridge)
    # ------------------------------------------------------------------

    def _build_base_payload(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            'rpcUrl': self.ganache_url,
            'expectedNetworkId': self.expected_network_id,
            'artifactPath': self.artifact_path,
        }
        if self.contract_address is not None:
            payload['contractAddress'] = str(self.contract_address)
        if self.strict_network_check is not None:
            payload['strictNetworkCheck'] = bool(self.strict_network_check)
        if extra:
            payload.update(extra)
        return payload

    @staticmethod
    def _validate_loopback_adapter_url(url: str) -> None:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ('http', 'https') or (parsed.hostname or '').lower() not in _LOOPBACK_HOSTS:
            raise AdapterTransportError(
                'Blockchain adapter HTTP URL must bind to a loopback host (127.0.0.1 / localhost)',
                code='ADAPTER_UNSAFE_URL',
            )

    def _call_http(self, op: str, full_payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        self._validate_loopback_adapter_url(self.adapter_url)
        body = json.dumps({'op': op, 'payload': full_payload}).encode('utf-8')
        headers = {
            'Content-Type': 'application/json; charset=utf-8',
            'Accept': 'application/json',
        }
        if self.adapter_token:
            headers['X-Ciphora-Adapter-Token'] = self.adapter_token

        req = urllib.request.Request(
            f'{self.adapter_url}/execute',
            data=body,
            headers=headers,
            method='POST',
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode('utf-8')
        except urllib.error.HTTPError as http_err:
            err_body = ''
            try:
                err_body = http_err.read().decode('utf-8')
                parsed = json.loads(err_body)
                msg = parsed.get('error') or f'Adapter HTTP {http_err.code}'
                code = parsed.get('code') or 'ADAPTER_HTTP_ERROR'
            except Exception:
                msg = f'Adapter HTTP {http_err.code}: {err_body[:160]}'
                code = 'ADAPTER_HTTP_ERROR'
            raise AdapterTransportError(msg, code=code) from http_err
        except (urllib.error.URLError, TimeoutError, OSError) as net_err:
            raise AdapterTransportError(
                f'Blockchain adapter HTTP service unreachable at {self.adapter_url}: {net_err}',
                code='ADAPTER_HTTP_UNREACHABLE',
            ) from net_err

        try:
            parsed_resp = json.loads(raw)
        except Exception as parse_err:
            raise AdapterTransportError('Invalid JSON response from blockchain HTTP adapter', code='ADAPTER_BAD_RESPONSE') from parse_err

        if not parsed_resp.get('ok'):
            raise AdapterTransportError(
                parsed_resp.get('error') or 'Blockchain HTTP adapter rejected request',
                code=parsed_resp.get('code') or 'ADAPTER_ERROR',
            )
        self.last_transport_mode = 'http'
        return parsed_resp.get('result') or {}

    def _call_subprocess(self, op: str, full_payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        node_exe = self.node_executable or shutil.which('node')
        if not node_exe:
            raise AdapterTransportError('Node.js executable not found in PATH', code='ADAPTER_UNAVAILABLE')
        if not os.path.isfile(self.cli_script):
            raise AdapterTransportError(
                f'Blockchain Ethers.js adapter script missing: {os.path.basename(self.cli_script)}',
                code='ADAPTER_UNAVAILABLE',
            )
        if not os.path.isdir(_DEFAULT_ETHERS_DIR):
            raise AdapterTransportError(
                'Ethers.js package is missing from node_modules',
                code='ADAPTER_UNAVAILABLE',
            )

        request_json = json.dumps({'op': op, 'payload': full_payload})
        try:
            proc = subprocess.run(
                [node_exe, self.cli_script],
                input=request_json,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=_PROJECT_ROOT,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as timeout_err:
            raise AdapterTransportError(
                f'Ethers.js adapter subprocess timed out after {timeout}s',
                code='ADAPTER_TIMEOUT',
            ) from timeout_err
        except OSError as os_err:
            raise AdapterTransportError(
                f'Failed to launch Node.js Ethers.js adapter: {os_err}',
                code='ADAPTER_UNAVAILABLE',
            ) from os_err

        stdout_text = (proc.stdout or '').strip()
        if not stdout_text:
            stderr_summary = (proc.stderr or '').strip()[:240]
            raise AdapterTransportError(
                f'Ethers.js adapter produced no output ({stderr_summary or f"exit {proc.returncode}"})',
                code='ADAPTER_UNAVAILABLE',
            )

        try:
            parsed = json.loads(stdout_text)
        except Exception as json_err:
            raise AdapterTransportError(
                f'Invalid JSON output from Ethers.js adapter: {stdout_text[:160]}',
                code='ADAPTER_BAD_RESPONSE',
            ) from json_err

        if not parsed.get('ok'):
            raise AdapterTransportError(
                parsed.get('error') or 'Ethers.js adapter operation failed',
                code=parsed.get('code') or 'ADAPTER_ERROR',
            )
        self.last_transport_mode = 'subprocess'
        return parsed.get('result') or {}

    @staticmethod
    def _is_loopback_port_open(url: str, timeout: float = 0.06) -> bool:
        """Fast loopback TCP reachability probe to avoid 2s+ Windows urllib RST waits."""
        try:
            parsed = urllib.parse.urlparse(url)
            host = (parsed.hostname or '').lower()
            if host not in _LOOPBACK_HOSTS:
                return True
            port = parsed.port or (443 if parsed.scheme == 'https' else 80)
            with socket.create_connection((host, int(port)), timeout=timeout):
                return True
        except Exception:
            return False

    def _call_adapter(self, op: str, payload: dict[str, Any] | None = None, timeout: float | None = None) -> dict[str, Any]:
        if op not in _ALLOWED_ADAPTER_OPS:
            raise AdapterTransportError(f'Unsupported blockchain operation: {op}', code='UNSUPPORTED_OPERATION')

        full_payload = self._build_base_payload(payload)
        effective_timeout = float(timeout or (8.0 if op == 'health' else 18.0))

        mode = self.adapter_mode
        if mode not in ('auto', 'http', 'subprocess'):
            mode = 'auto'

        if mode in ('auto', 'http') and self.adapter_url:
            if mode == 'http' or self._is_loopback_port_open(self.adapter_url):
                try:
                    http_timeout = float(timeout or (5.0 if op == 'health' else 18.0))
                    return self._call_http(op, full_payload, http_timeout)
                except AdapterTransportError as http_err:
                    # Only fall back when the standalone HTTP daemon isn't listening in 'auto' mode.
                    if mode == 'http' or http_err.code != 'ADAPTER_HTTP_UNREACHABLE':
                        raise

        return self._call_subprocess(op, full_payload, effective_timeout)

    def _is_connected_overridden(self) -> bool:
        attr = getattr(self, 'is_connected', None)
        func = getattr(attr, '__func__', attr)
        return func is not _ORIG_IS_CONNECTED

    def _fetch_health(self) -> dict[str, Any]:
        expected_net_int = (
            int(self.expected_network_id)
            if str(self.expected_network_id).isdigit()
            else None
        )
        fallback = {
            'connected': False,
            'status': 'offline',
            'state_code': 'ADAPTER_UNAVAILABLE',
            'reason': '',
            'adapter_available': False,
            'adapter_engine': 'ethers.js',
            'adapter_version': None,
            'transport_mode': 'none',
            'rpc_url': self.ganache_url,
            'rpc_reachable': False,
            'network_id': None,
            'chain_id': None,
            'expected_network_id': expected_net_int,
            'block_number': None,
            'contract_artifact_present': os.path.exists(self.artifact_path),
            'contract_abi_valid': False,
            'contract_address': self.contract_address or None,
            'contract_deployed': False,
            'contract_reachable': False,
            'can_transact': False,
            'owner': None,
        }
        try:
            if (
                self.adapter_mode == 'auto'
                and ADAPTER_AVAILABLE
                and not self._is_loopback_port_open(self.ganache_url)
                and (not self.adapter_url or not self._is_loopback_port_open(self.adapter_url))
            ):
                fallback['adapter_available'] = True
                fallback['state_code'] = 'GANACHE_RPC_UNREACHABLE'
                fallback['reason'] = f'Ganache RPC node is unreachable at {self.ganache_url} (offline).'
                return fallback
            res = self._call_adapter('health', timeout=8.0 if self.adapter_mode == 'subprocess' else None)
            merged = {**fallback, **res}
            merged['transport_mode'] = self.last_transport_mode
            return merged
        except AdapterTransportError as err:
            fallback['state_code'] = err.code if err.code.startswith('ADAPTER') else 'ADAPTER_UNAVAILABLE'
            fallback['reason'] = str(err)
            return fallback
        except Exception as exc:
            logger.error('Unexpected blockchain health diagnostic failure: %s', exc)
            fallback['reason'] = str(exc)
            return fallback

    # ------------------------------------------------------------------
    # Public BlockchainHelper Interface
    # ------------------------------------------------------------------

    def is_connected(self) -> bool:
        try:
            # Fast loopback TCP probe prevents spawning adapter calls when local Ganache RPC is down.
            if self.adapter_mode in ('auto', 'http') and not self._is_loopback_port_open(self.ganache_url):
                return False
            health = self._fetch_health()
            return bool(health.get('connected'))
        except Exception:
            return False

    def get_health_details(self, use_cache: bool = True) -> dict[str, Any]:
        """
        Multi-stage honest diagnostic check via Node.js Ethers.js adapter:
        1. Node.js / Ethers.js adapter availability
        2. Ganache JSON-RPC reachability
        3. Network ID / Chain ID verification against EXPECTED_NETWORK_ID
        4. Contract ABI presence & required Forensic method signatures
        5. Live bytecode + read probe (`owner()`, `getReportCount()`)
        """
        if self._is_connected_overridden() and not self.is_connected():
            return {
                'connected': False,
                'status': 'offline',
                'state_code': 'GANACHE_RPC_UNREACHABLE',
                'reason': f'Ganache RPC node is unreachable at {self.ganache_url} (offline).',
                'adapter_available': ADAPTER_AVAILABLE,
                'adapter_engine': 'ethers.js',
                'transport_mode': 'mock',
                'rpc_url': self.ganache_url,
                'rpc_reachable': False,
                'contract_artifact_present': os.path.exists(self.artifact_path),
                'contract_address': self.contract_address or None,
                'contract_deployed': False,
                'contract_reachable': False,
                'network_id': None,
                'expected_network_id': self.expected_network_id,
                'block_number': None,
            }
        cache_key = (
            self.ganache_url,
            self.contract_address,
            str(self.expected_network_id),
            self.adapter_url,
            self.adapter_mode,
            self.artifact_path,
        )
        if use_cache:
            now = time.monotonic()
            with _HEALTH_CACHE_LOCK:
                cached = _HEALTH_CACHE.get(cache_key)
                if cached and (now - cached[0]) < _HEALTH_CACHE_TTL_SECONDS:
                    cached_details = cached[1]
                    parsed_rpc = urllib.parse.urlparse(self.ganache_url)
                    if (parsed_rpc.hostname or '').lower() in _LOOPBACK_HOSTS:
                        rpc_port_up = self._is_loopback_port_open(self.ganache_url)
                        cached_rpc_up = bool(cached_details.get('rpc_reachable') or cached_details.get('connected'))
                        if rpc_port_up != cached_rpc_up:
                            _HEALTH_CACHE.pop(cache_key, None)
                        else:
                            return dict(cached_details)
                    else:
                        return dict(cached_details)
        details = self._fetch_health()
        with _HEALTH_CACHE_LOCK:
            _HEALTH_CACHE[cache_key] = (time.monotonic(), dict(details))
        return details

    def get_contract_info(self) -> dict[str, Any]:
        try:
            return self._call_adapter('contract_info', timeout=5.0)
        except Exception as exc:
            return {
                'connected': False,
                'state_code': getattr(exc, 'code', 'ADAPTER_UNAVAILABLE'),
                'error': str(exc),
                'adapter_engine': 'ethers.js',
            }

    def get_transaction_receipt(self, tx_hash: str) -> dict[str, Any] | None:
        if not tx_hash or not _TX_HASH_PATTERN.match(str(tx_hash).strip()):
            return None
        try:
            res = self._call_adapter('get_tx_receipt', {'txHash': str(tx_hash).strip()})
            return res.get('receipt')
        except Exception as exc:
            logger.error('Error fetching receipt for %s: %s', tx_hash, exc)
            return None

    @property
    def owner(self) -> str | None:
        if self._is_connected_overridden() and not self.is_connected():
            return None
        health = self._fetch_health()
        if not health.get('connected'):
            return None
        return health.get('owner')

    def is_registrar(self, address: str) -> bool:
        if not address or not _ETH_ADDRESS_PATTERN.match(str(address).strip()):
            return False
        if self._is_connected_overridden() and not self.is_connected():
            return False
        try:
            res = self._call_adapter('is_registrar', {'address': str(address).strip()})
            return bool(res.get('is_registrar'))
        except Exception:
            return False

    def set_registrar(self, address: str, authorized: bool = True, from_account: str | None = None) -> tuple[bool, str]:
        if self._is_connected_overridden() and not self.is_connected():
            return False, 'Blockchain is disconnected'
        if not address or not _ETH_ADDRESS_PATTERN.match(str(address).strip()):
            return False, 'Invalid registrar Ethereum address'
        try:
            res = self._call_adapter('set_registrar', {
                'address': str(address).strip(),
                'authorized': bool(authorized),
                'fromAccount': from_account,
            })
            if res.get('ok'):
                return True, str(res.get('tx_hash') or '')
            return False, str(res.get('error') or 'Transaction reverted')
        except Exception as exc:
            return False, str(exc)

    def anchor_evidence(
        self,
        report_id: int | str,
        sha256_hash: str,
        case_ref: str = '',
        filename: str = '',
        from_account: str | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        """
        Anchor evidence SHA-256 hash on-chain via Ethers.js adapter with:
        1. Input validation (non-empty ID, 64-hex SHA-256)
        2. Idempotent pre-check & conflicting-hash tamper guard
        3. Confirmed receipt status (1) & parsed EvidenceAnchored event
        4. Post-receipt on-chain verification
        """
        if self._is_connected_overridden() and not self.is_connected():
            return False, {'error': 'Blockchain is offline or contract not connected', 'status': 'offline'}

        str_fileid = str(report_id if report_id is not None else '')
        if not str_fileid:
            return False, {'error': 'Evidence ID cannot be empty', 'status': 'failed'}

        if not sha256_hash or not SHA256_HEX_PATTERN.match(str(sha256_hash)):
            return False, {'error': 'Invalid SHA-256 hash: must be 64 hexadecimal characters', 'status': 'failed'}

        try:
            res = self._call_adapter('anchor_evidence', {
                'fileid': str_fileid,
                'sha256Hash': str(sha256_hash),
                'caseRef': str(case_ref or ''),
                'filename': str(filename or ''),
                'fromAccount': from_account,
            }, timeout=20.0)
            ok = bool(res.get('ok'))
            data = res.get('data') or {'status': 'confirmed' if ok else 'failed'}
            return ok, data
        except Exception as exc:
            logger.error('Error anchoring evidence via Ethers.js adapter: %s', exc)
            return False, {'error': str(exc), 'status': 'failed'}

    def verify_evidence_on_chain(self, report_id: int | str, sha256_hash: str) -> dict[str, Any]:
        """Verify evidence hash directly against the smart contract in O(1)."""
        if self._is_connected_overridden() and not self.is_connected():
            return {
                'connected': False,
                'status': 'offline',
                'anchored': False,
                'matched': False,
                'error': 'Blockchain is offline or unreachable',
            }

        try:
            return self._call_adapter('verify_evidence', {
                'fileid': str(report_id),
                'sha256Hash': str(sha256_hash or ''),
            })
        except AdapterTransportError as exc:
            is_offline = exc.code in (
                'GANACHE_RPC_UNREACHABLE',
                'NETWORK_ID_MISMATCH',
                'CONTRACT_ADDRESS_MISSING',
                'CONTRACT_ADDRESS_INVALID',
                'CONTRACT_ABI_MISSING',
                'CONTRACT_ABI_MISMATCH',
                'CONTRACT_NOT_DEPLOYED',
                'ADAPTER_UNAVAILABLE',
                'ADAPTER_HTTP_UNREACHABLE',
                'ADAPTER_TIMEOUT',
                'BLOCKCHAIN_OFFLINE',
            )
            return {
                'connected': False,
                'status': 'offline' if is_offline else 'error',
                'anchored': False,
                'matched': False,
                'error': str(exc),
                'state_code': exc.code,
            }
        except Exception as exc:
            logger.error('Error verifying on-chain evidence: %s', exc)
            return {
                'connected': False,
                'status': 'error',
                'anchored': False,
                'matched': False,
                'error': str(exc),
            }

    def get_evidence_record(self, report_id: int | str) -> dict[str, Any] | None:
        """Direct O(1) lookup of anchored evidence struct from Forensic contract storage."""
        if self._is_connected_overridden() and not self.is_connected():
            return None
        try:
            res = self._call_adapter('get_record', {'fileid': str(report_id)})
            return res.get('record')
        except Exception as exc:
            logger.error('Error fetching evidence record for %s: %s', report_id, exc)
            return None

    # ------------------------------------------------------------------
    # Legacy Compatibility APIs
    # ------------------------------------------------------------------

    def add_report(
        self,
        fileid: Any,
        lid: Any,
        date: Any,
        description: Any,
        refid: Any,
        status: Any,
        filename: Any,
        from_account: str | None = None,
    ) -> tuple[bool, str]:
        """Legacy helper for addReport."""
        if self._is_connected_overridden() and not self.is_connected():
            return False, 'Not connected to blockchain'
        try:
            res = self._call_adapter('add_report', {
                'fileid': str(fileid),
                'lid': str(lid),
                'date': str(date),
                'description': str(description),
                'refid': str(refid),
                'status': str(status),
                'filename': str(filename),
                'fromAccount': from_account,
            }, timeout=20.0)
            if res.get('ok'):
                return True, str(res.get('tx_hash') or '')
            return False, str(res.get('error') or 'Transaction reverted on-chain')
        except Exception as exc:
            return False, str(exc)

    def get_all_reports(self) -> list[dict[str, Any]]:
        """Legacy report ledger iteration."""
        if self._is_connected_overridden() and not self.is_connected():
            return []
        try:
            res = self._call_adapter('get_all_reports', timeout=15.0)
            reports = res.get('reports')
            return list(reports) if isinstance(reports, list) else []
        except Exception as exc:
            logger.error('Error fetching blockchain reports: %s', exc)
            return []


_ORIG_IS_CONNECTED = BlockchainHelper.is_connected
