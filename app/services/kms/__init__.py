"""
CIPHORA Key Management Service (KMS) & HSM Integration Package.
Every Trace Matters.
"""

import os
import yaml
import logging
from typing import Optional

from app.services.kms.base import (
    KmsProvider,
    SignatureResult,
    PublicKeyRecord,
    KeyMetadata,
    DossierCryptoError,
    UnknownKeyIdError,
    MissingPublicKeyError,
    MalformedKeyError,
    FingerprintMismatchError,
    SignatureVerificationError,
    KmsProviderError,
    KmsConnectionError,
    KmsUnavailableError,
    KmsAuthenticationError,
    KmsAuthorizationError,
    KmsKeyNotFoundError,
    KmsRateLimitError,
    KmsConfigurationError
)
from app.services.kms.local_provider import LocalEd25519Provider
from app.services.kms.vault_provider import VaultTransitProvider
from app.services.kms.router import AgencyKeyRouter

logger = logging.getLogger(__name__)

_DEFAULT_PROVIDER_INSTANCE: Optional[KmsProvider] = None
_DEFAULT_ROUTER_INSTANCE: Optional[AgencyKeyRouter] = None


def get_kms_provider(
    provider_name: Optional[str] = None,
    force_new: bool = False,
    allow_local_in_production: bool = False,
    **kwargs
) -> KmsProvider:
    """
    Factory function returning the configured sovereign KMS/HSM provider instance.
    Enforces production safety boundaries (local software keys prohibited in production).
    """
    global _DEFAULT_PROVIDER_INSTANCE

    if _DEFAULT_PROVIDER_INSTANCE and not force_new and not provider_name:
        return _DEFAULT_PROVIDER_INSTANCE

    is_production = (
        os.environ.get('FLASK_ENV') == 'production' or
        os.environ.get('CIPHORA_PRODUCTION') == '1' or
        os.environ.get('CIPHORA_STRICT_KEYS') == '1'
    )

    # 1. Determine selected provider
    selected = provider_name or os.environ.get('CIPHORA_KMS_PROVIDER')

    if not selected:
        # Check config file
        cfg_path = os.environ.get('CIPHORA_KMS_CONFIG_PATH', os.path.join(os.getcwd(), 'config', 'kms_providers.yaml'))
        if os.path.exists(cfg_path):
            try:
                with open(cfg_path, 'r', encoding='utf-8') as f:
                    cfg_data = yaml.safe_load(f) or {}
                selected = cfg_data.get('kms', {}).get('provider')
            except Exception:
                pass

    if not selected:
        selected = 'vault' if is_production else 'local'

    selected_lower = str(selected).lower().strip()

    # 2. Instantiate provider
    if selected_lower == 'local':
        if is_production and not allow_local_in_production:
            raise KmsConfigurationError(
                "CRITICAL SECURITY POLICY: Local software signing provider is prohibited in production mode. "
                "Configure HashiCorp Vault Transit or a sovereign HSM."
            )
        provider = LocalEd25519Provider(allow_in_production=allow_local_in_production, **kwargs)

    elif selected_lower in ('vault', 'hashicorp_vault', 'transit'):
        provider = VaultTransitProvider(**kwargs)

    else:
        raise KmsConfigurationError(f"Unsupported KMS provider '{selected}'. Supported backends: 'vault', 'local'")

    if not force_new:
        _DEFAULT_PROVIDER_INSTANCE = provider

    logger.debug(f"Initialized KMS provider '{provider.provider_type}'")
    return provider


def get_agency_router() -> AgencyKeyRouter:
    """Returns singleton instance of AgencyKeyRouter."""
    global _DEFAULT_ROUTER_INSTANCE
    if _DEFAULT_ROUTER_INSTANCE is None:
        _DEFAULT_ROUTER_INSTANCE = AgencyKeyRouter()
    return _DEFAULT_ROUTER_INSTANCE


def reset_kms_for_testing():
    """Resets cached provider and router singletons (testing fixture use only)."""
    global _DEFAULT_PROVIDER_INSTANCE, _DEFAULT_ROUTER_INSTANCE
    _DEFAULT_PROVIDER_INSTANCE = None
    _DEFAULT_ROUTER_INSTANCE = None

