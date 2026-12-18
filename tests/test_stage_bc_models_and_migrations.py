"""
Stage B & Stage C Verification Suite:
- Persistent Ed25519 + CQRF HMAC key resolution & fail-closed checks
- Multi-exhibit Manifest v1.1 + strict RFC 6962 inclusion proofs & tamper detection
- ForensicDossier (CASE_BUNDLE, nullable report_id), ForensicDossierExhibit, MerkleNotarizationBatch persistence
- Alembic 0001 -> 0008 + pre-existing 0006/0007 reconciliation on isolated SQLite
"""

import os
import json
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from alembic import command
from alembic.config import Config as AlembicConfig
import sqlalchemy as sa

from app.services.kms.local_provider import LocalEd25519Provider, _LOCAL_KEY_CACHE, _LOCAL_KEY_SOURCES
from app.services.kms.base import KmsKeyNotFoundError
from app.services.dossier_signer import DossierSigner, PublicKeyRegistry
from app.services.public_reference import generate_public_reference, validate_public_reference
from app.services.manifest_generator import (
    build_multi_exhibit_manifest,
    serialize_canonical_manifest,
    verify_manifest_exhibit_merkle_proofs,
)
from app.services.merkle_tree import MerkleNotarizationService
from app.config import Config
from app.database import init_engine, db_session, Base
from app.models import ForensicDossier, ForensicDossierExhibit, MerkleNotarizationBatch, Login, PoliceStation, Lab, Crime, Report
from app.tz import utc_now_naive


def _clear_local_caches():
    _LOCAL_KEY_CACHE.clear()
    _LOCAL_KEY_SOURCES.clear()
    PublicKeyRegistry.clear_for_testing()


def test_persistent_key_file_sign_reload_and_retired_pub(tmp_path, monkeypatch):
    _clear_local_caches()
    try:
        keys_dir = tmp_path / "keys"
        pub_dir = keys_dir / "public"
        pub_dir.mkdir(parents=True)

        priv = ed25519.Ed25519PrivateKey.generate()
        raw_priv = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        raw_pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

        key_id = "ciphora-test-persistent-v1"
        (keys_dir / f"{key_id}.key").write_bytes(raw_priv)
        (pub_dir / f"{key_id}.pub").write_bytes(raw_pub)

        # Retired historical verification-only key (public key only)
        old_priv = ed25519.Ed25519PrivateKey.generate()
        old_pub = old_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        old_id = "ciphora-test-retired-2025"
        (pub_dir / f"{old_id}.pub").write_bytes(old_pub)
        (pub_dir / f"{old_id}.pub.status").write_text("RETIRED", encoding="utf-8")
        old_sig = old_priv.sign(b'{"historical":true}').hex()

        monkeypatch.setenv("CIPHORA_KEYS_DIR", str(keys_dir))

        provider = LocalEd25519Provider(keys_dir=str(keys_dir), allow_ephemeral=False)
        res = provider.sign(b'{"payload":"stage_b"}', key_id=key_id)
        assert res.is_signed is True
        assert res.provider_metadata.get("key_source") == "local_file"

        # Simulate server restart by clearing caches; verify offline via .pub file
        _clear_local_caches()
        ok, _, code = DossierSigner.verify_dossier_signature(
            canonical_bytes=b'{"payload":"stage_b"}',
            signature_hex=res.signature_hex,
            key_id=key_id,
            expected_fingerprint=res.public_key_fingerprint,
        )
        assert ok is True
        assert code == "VERIFIED"

        # Missing private key raises when allow_ephemeral=False
        with pytest.raises(KmsKeyNotFoundError):
            provider.sign(b"test", key_id="ciphora-ed25519-nonexistent")

        # Historical retired public key still verifies
        old_rec = PublicKeyRegistry.get_public_key(old_id)
        assert old_rec["status"] == "RETIRED"
        old_ok, _, _ = DossierSigner.verify_dossier_signature(
            canonical_bytes=b'{"historical":true}',
            signature_hex=old_sig,
            key_id=old_id,
            expected_fingerprint=old_rec["fingerprint"],
        )
        assert old_ok is True
    finally:
        _clear_local_caches()


def test_strict_qr_secret_enforcement(monkeypatch):
    monkeypatch.setenv("CIPHORA_STRICT_KEYS", "1")
    monkeypatch.setenv("SECRET_KEY", "default_secret_key")
    monkeypatch.delenv("CIPHORA_QR_SECRET_KEY", raising=False)
    monkeypatch.delenv("QR_SECRET_KEY", raising=False)

    with pytest.raises(RuntimeError):
        generate_public_reference("DOS-2026-0001", "a" * 64)

    monkeypatch.setenv("CIPHORA_QR_SECRET_KEY", "a" * 64)
    ref = generate_public_reference("DOS-2026-0001", "b" * 64)
    valid, payload, _ = validate_public_reference(ref)
    assert valid is True
    assert payload["dossier_number"] == "DOS-2026-0001"


def test_multi_exhibit_manifest_v11_and_tamper_detection():
    exhibits = [
        {
            "report_id": 101,
            "file_name": "usb_image.dd",
            "sha256_hash": "1" * 64,
            "md5_hash": "a" * 32,
            "custody_events": [{"custody_id": 10, "action_type": "EVIDENCE_COLLECTED", "actor_name": "Officer A"}],
            "anomalies": [],
            "blockchain_info": {"status": "confirmed", "tx_hash": "0xabc", "block_number": 12},
        },
        {
            "report_id": 102,
            "file_name": "ram_dump.raw",
            "sha256_hash": "2" * 64,
            "md5_hash": "b" * 32,
            "custody_events": [{"custody_id": 11, "action_type": "TRANSFERRED", "actor_name": "Lab Tech"}],
            "anomalies": [],
            "blockchain_info": {"status": "offline"},
        },
        {
            "report_id": 103,
            "file_name": "phone_log.json",
            "sha256_hash": "3" * 64,
            "custody_events": [],
            "anomalies": [],
            "blockchain_info": {"status": "offline"},
        },
    ]
    manifest = build_multi_exhibit_manifest(
        exhibits_data=exhibits,
        case_metadata={"crime_id": 5, "fir_no": "FIR-2026-0135", "crime_type": "Cyber Fraud", "station_id": 1, "station_name": "Central"},
        issuing_user="Admin",
        issuance_timestamp_utc="2026-12-08T12:00:00Z",
        dossier_number="DOS-2026-BUNDLE-01",
    )
    assert manifest["manifest_version"] == "1.1"
    assert manifest["dossier_scope"] == "CASE_BUNDLE"
    assert manifest["exhibit_count"] == 3
    assert manifest["merkle_notarization"]["algorithm"] == "rfc6962"

    proof_res = verify_manifest_exhibit_merkle_proofs(manifest)
    assert proof_res["valid"] is True
    assert proof_res["checked"] == 3

    # Canonical serialization deterministic check
    s1, _, h1 = serialize_canonical_manifest(manifest)
    s2, _, h2 = serialize_canonical_manifest(manifest)
    assert s1 == s2 and h1 == h2

    # Tamper exhibit baseline hash -> fails RFC 6962 proof verification
    tampered = json.loads(s1)
    tampered["exhibits"][1]["baseline_sha256"] = "9" * 64
    tamper_res = verify_manifest_exhibit_merkle_proofs(tampered)
    assert tamper_res["valid"] is False
    assert tamper_res["failures"]


def test_alembic_sqlite_0001_to_0008_and_preexisting_0006_0007_reconciliation(tmp_path):
    db_file = tmp_path / "mig_test.sqlite3"
    db_url = f"sqlite:///{db_file.as_posix()}"

    cfg = AlembicConfig(os.path.join(os.getcwd(), "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    old_env = os.environ.get("DATABASE_URL")
    old_cfg_url = Config.DATABASE_URL
    old_cfg_sqla = Config.SQLALCHEMY_DATABASE_URI
    os.environ["DATABASE_URL"] = db_url
    Config.DATABASE_URL = db_url
    Config.SQLALCHEMY_DATABASE_URI = db_url
    try:
        engine = sa.create_engine(db_url)
        # Step 1: Create 0004-era base tables using metadata (excluding 0005-0008 tables),
        # plus pre-existing 0006 & 0007 tables matching ciphora_db state, and stamp 0004_anomaly_detection
        base_tables = [
            tbl for name, tbl in Base.metadata.tables.items()
            if name not in (
                'forensic_dossiers',
                'forensic_dossier_exhibits',
                'merkle_notarization_batches',
                'custody_transfers',
                'forensic_examinations',
            )
        ]
        Base.metadata.create_all(engine, tables=base_tables)
        with engine.begin() as conn:
            conn.execute(sa.text("""
                CREATE TABLE custody_transfers (
                    transfer_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    transfer_code VARCHAR(64) NOT NULL UNIQUE,
                    report_id INTEGER NOT NULL REFERENCES report(report_id) ON DELETE RESTRICT,
                    source_custodian_id INTEGER NOT NULL REFERENCES login(login_id) ON DELETE RESTRICT,
                    destination_custodian_id INTEGER REFERENCES login(login_id) ON DELETE SET NULL,
                    destination_station_id INTEGER,
                    destination_station_type VARCHAR(30),
                    initiated_by_id INTEGER NOT NULL REFERENCES login(login_id) ON DELETE RESTRICT,
                    token_hash VARCHAR(64) NOT NULL,
                    nonce VARCHAR(32) NOT NULL,
                    status VARCHAR(30) NOT NULL,
                    expected_sha256 VARCHAR(64) NOT NULL,
                    verified_sha256 VARCHAR(64),
                    initiated_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    expires_at DATETIME NOT NULL,
                    completed_at DATETIME,
                    rejection_reason VARCHAR(500),
                    notes VARCHAR(500)
                )
            """))
            conn.execute(sa.text("""
                CREATE TABLE forensic_examinations (
                    examination_id VARCHAR(64) PRIMARY KEY,
                    report_id INTEGER NOT NULL REFERENCES report(report_id) ON DELETE RESTRICT,
                    examiner_id INTEGER REFERENCES login(login_id) ON DELETE SET NULL,
                    agency_name VARCHAR(100) NOT NULL,
                    purpose VARCHAR(255) NOT NULL,
                    methodology VARCHAR(255) NOT NULL,
                    tool_name VARCHAR(100) NOT NULL,
                    tool_version VARCHAR(50) NOT NULL,
                    operating_system VARCHAR(100) NOT NULL,
                    configuration_params TEXT NOT NULL,
                    input_sha256 VARCHAR(64) NOT NULL,
                    output_artifacts TEXT,
                    findings TEXT,
                    examiner_notes TEXT,
                    status VARCHAR(30) NOT NULL,
                    started_at DATETIME DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    completed_at DATETIME,
                    parent_examination_id VARCHAR(64) REFERENCES forensic_examinations(examination_id) ON DELETE SET NULL,
                    reproducibility_status VARCHAR(40),
                    reproducibility_notes TEXT,
                    signing_key_id VARCHAR(50),
                    signature_hex VARCHAR(128)
                )
            """))
            conn.execute(sa.text(
                "CREATE INDEX ix_forensic_examinations_parent_examination_id ON forensic_examinations(parent_examination_id)"
            ))

        command.stamp(cfg, "0004_anomaly_detection")

        # Step 2: Run full upgrade to head (0005 -> 0006 -> 0007 -> 0008)
        command.upgrade(cfg, "head")

        insp = sa.inspect(engine)
        assert insp.has_table("forensic_dossiers")
        assert insp.has_table("forensic_dossier_exhibits")
        assert insp.has_table("merkle_notarization_batches")
        assert insp.has_table("custody_transfers")
        assert insp.has_table("forensic_examinations")

        ex_indexes = {ix["name"] for ix in insp.get_indexes("forensic_examinations")}
        # Alternate index honored, duplicate ix_forensic_examinations_parent NOT created
        assert "ix_forensic_examinations_parent_examination_id" in ex_indexes
        assert "ix_forensic_examinations_parent" not in ex_indexes

        # Step 3: Exercise ORM persistence for multi-exhibit dossier + persistent Merkle batch
        init_engine(db_url)
        with db_session() as session:
            login = Login(user_name="admin_mig", password="x", type="admin", status="approved")
            session.add(login)
            session.flush()
            st = PoliceStation(station_name="Central", phone_no="555-0001", email_id="c@police.gov", login_id=login.login_id)
            lab = Lab(name="Central Lab", phone_no="555-0002", email_id="l@lab.gov", login_id=login.login_id)
            session.add_all([st, lab])
            session.flush()
            cr = Crime(
                fir_no="FIR-2026-MIG",
                crime_type="Cyber",
                description="Mig test case",
                venue_place="Lab",
                venue_city="City",
                venue_state="State",
                date_of_crime=utc_now_naive().date(),
                station_id=st.station_id,
            )
            session.add(cr)
            session.flush()
            r1 = Report(crime_id=cr.crime_id, lab_id=lab.lab_id, file_name="e1.bin", sha256_hash="1" * 64, md5_hash="a" * 32)
            r2 = Report(crime_id=cr.crime_id, lab_id=lab.lab_id, file_name="e2.bin", sha256_hash="2" * 64, md5_hash="b" * 32)
            session.add_all([r1, r2])
            session.flush()

            manifest = build_multi_exhibit_manifest(
                exhibits_data=[
                    {"report_id": r1.report_id, "file_name": r1.file_name, "sha256_hash": r1.sha256_hash, "custody_events": [], "anomalies": []},
                    {"report_id": r2.report_id, "file_name": r2.file_name, "sha256_hash": r2.sha256_hash, "custody_events": [], "anomalies": []},
                ],
                case_metadata={"crime_id": cr.crime_id, "fir_no": cr.fir_no, "crime_type": cr.crime_type, "station_id": st.station_id, "station_name": st.station_name},
                issuing_user="admin_mig",
                issuance_timestamp_utc="2026-12-08T12:00:00Z",
                dossier_number="DOS-MIG-001",
            )
            cjson, _, msha = serialize_canonical_manifest(manifest)

            dossier = ForensicDossier(
                dossier_number="DOS-MIG-001",
                report_id=None,  # Nullable for CASE_BUNDLE
                crime_id=cr.crime_id,
                station_id=st.station_id,
                dossier_scope="CASE_BUNDLE",
                exhibit_count=2,
                merkle_root=manifest["merkle_notarization"]["merkle_root"],
                merkle_algorithm="rfc6962",
                generated_by_id=login.login_id,
                manifest_version="1.1",
                manifest_payload=cjson,
                manifest_sha256=msha,
                pdf_sha256="c" * 64,
                signing_key_id="ciphora-ed25519-2026-v1",
                status="ACTIVE",
            )
            session.add(dossier)
            session.flush()

            for ex in manifest["exhibits"]:
                session.add(ForensicDossierExhibit(
                    dossier_id=dossier.dossier_id,
                    report_id=ex["report_id"],
                    exhibit_order=ex["exhibit_order"],
                    exhibit_code=ex["exhibit_code"],
                    logical_filename=ex["file_name"],
                    baseline_sha256=ex["baseline_sha256"],
                    leaf_index=ex["leaf_index"],
                    leaf_sha256=ex["leaf_sha256"],
                    inclusion_proof_json=json.dumps(ex["inclusion_proof"]),
                ))
            session.flush()
            d_dict = dossier.to_dict()
            assert d_dict["dossier_scope"] == "CASE_BUNDLE"
            assert d_dict["exhibit_count"] == 2
            assert len(d_dict["exhibits"]) == 2

        # Persistent Merkle batch survives fresh MerkleNotarizationService instance
        svc1 = MerkleNotarizationService()
        batch = svc1.create_batch_notarization(["4" * 64, "5" * 64, "6" * 64], notes="Persist check")
        assert batch["algorithm"] == "rfc6962"
        svc2 = MerkleNotarizationService()
        reloaded = svc2.get_batch(batch["batch_id"])
        assert reloaded is not None
        assert reloaded["merkle_root"] == batch["merkle_root"]
        ok_batch, _ = svc2.verify_manifest_in_batch(batch["batch_id"], "5" * 64)
        assert ok_batch is True

        # Clean out CASE_BUNDLE NULL report_id row, then test downgrade 0008 -> 0007 and upgrade back
        with db_session() as session:
            session.query(ForensicDossier).delete()
            session.query(MerkleNotarizationBatch).delete()
        command.downgrade(cfg, "0007_forensic_examinations")
        insp2 = sa.inspect(engine)
        assert not insp2.has_table("forensic_dossier_exhibits")
        assert not insp2.has_table("merkle_notarization_batches")
        command.upgrade(cfg, "head")
        insp3 = sa.inspect(engine)
        assert insp3.has_table("forensic_dossier_exhibits")
        assert insp3.has_table("merkle_notarization_batches")
    finally:
        import app.database as db_mod
        if db_mod._engine is not None:
            db_mod._engine.dispose()
        db_mod._engine = None
        db_mod._engine_url = None
        db_mod._config_url_at_init = None
        db_mod._SessionFactory = None
        Config.DATABASE_URL = old_cfg_url
        Config.SQLALCHEMY_DATABASE_URI = old_cfg_sqla
        if old_env is not None:
            os.environ["DATABASE_URL"] = old_env
        else:
            os.environ.pop("DATABASE_URL", None)
