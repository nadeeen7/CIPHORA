import pytest
from sqlalchemy import create_engine, text
from dotenv import dotenv_values
from datetime import datetime, date

env_vals = dotenv_values('.env')
PG_URL = env_vals.get('DATABASE_URL')

def check_pg_connectable():
    if not PG_URL or 'sqlite' in PG_URL:
        return False
    try:
        engine = create_engine(PG_URL)
        with engine.connect() as conn:
            conn.execute(text("SELECT 1;"))
        return True
    except Exception:
        return False

PG_ACCESSIBLE = check_pg_connectable()

@pytest.mark.skipif(not PG_ACCESSIBLE, reason="Requires accessible live PostgreSQL connection (skips when port 5432 is unreachable or restricted by execution sandbox)")
class TestPostgreSQLLive:
    """Direct integration verification against live PostgreSQL 18 database."""

    def test_live_postgres_connection_metadata(self):
        engine = create_engine(PG_URL)
        with engine.connect() as conn:
            res = conn.execute(text("SELECT current_database(), current_user, version();")).fetchone()
            assert res[0] == 'ciphora_db'
            assert res[1] == 'postgres'
            assert 'PostgreSQL 18' in res[2]

    def test_live_postgres_crud_and_hash_persistence(self):
        """Verify inserting and querying entities directly against live PostgreSQL."""
        engine = create_engine(PG_URL)
        with engine.connect() as conn:
            # Insert test user
            conn.execute(
                text("INSERT INTO login (user_name, password, type, status) VALUES (:u, :p, :t, :s);"),
                {'u': 'pg_test_officer', 'p': 'hash123', 't': 'police', 's': 'approved'}
            )
            lid = conn.execute(
                text("SELECT login_id FROM login WHERE user_name = 'pg_test_officer';")
            ).scalar()
            assert lid is not None

            # Insert police station
            conn.execute(
                text("INSERT INTO police_station (station_name, place, post, pin, district, state, phone_no, email_id, login_id) "
                     "VALUES (:n, 'Metro', 'Metro', 123456, 'Metro', 'State', '555-0199', 'test@police.gov', :lid);"),
                {'n': 'Postgres Test Station', 'lid': lid}
            )
            sid = conn.execute(
                text("SELECT station_id FROM police_station WHERE login_id = :lid;"),
                {'lid': lid}
            ).scalar()
            assert sid is not None

            # Insert Crime
            conn.execute(
                text("INSERT INTO crime (crime_type, station_id, date_of_crime, description, fir_no, venue_place, venue_city, venue_state) "
                     "VALUES ('Forensic Tampering', :sid, :doc, 'Test live description', 'FIR-PG-001', 'Room 1', 'City', 'State');"),
                {'sid': sid, 'doc': date.today()}
            )
            cid = conn.execute(
                text("SELECT crime_id FROM crime WHERE fir_no = 'FIR-PG-001';")
            ).scalar()
            assert cid is not None

            # Insert Lab
            conn.execute(
                text("INSERT INTO lab (name, phone_no, email_id, login_id) VALUES ('PG Test Lab', '555-0299', 'lab@pg.gov', :lid);"),
                {'lid': lid}
            )
            lab_id = conn.execute(
                text("SELECT lab_id FROM lab WHERE login_id = :lid;"),
                {'lid': lid}
            ).scalar()

            # Insert Evidence Report with SHA-256 hash
            test_sha256 = 'b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9'
            conn.execute(
                text("INSERT INTO report (crime_id, lab_id, file_name, status, sha256_hash, md5_hash, blockchain_status, created_at) "
                     "VALUES (:cid, :lab_id, 'live_test.bin', 'pending', :sha, 'md5hash', 'pending', :now);"),
                {'cid': cid, 'lab_id': lab_id, 'sha': test_sha256, 'now': datetime.utcnow()}
            )
            conn.commit()

            # Verify report query
            rep = conn.execute(
                text("SELECT report_id, file_name, sha256_hash, blockchain_status FROM report WHERE sha256_hash = :sha;"),
                {'sha': test_sha256}
            ).fetchone()
            assert rep is not None
            assert rep[1] == 'live_test.bin'
            assert rep[2] == test_sha256
            assert rep[3] == 'pending'

            # Clean up test rows
            conn.execute(text("DELETE FROM login WHERE user_name = 'pg_test_officer';"))
            conn.commit()

            # Verify cleanup
            assert conn.execute(text("SELECT count(*) FROM login WHERE user_name = 'pg_test_officer';")).scalar() == 0
            assert conn.execute(text("SELECT count(*) FROM report WHERE sha256_hash = :sha;"), {'sha': test_sha256}).scalar() == 0

    def test_live_postgres_chain_of_custody_and_forensic_preservation(self):
        """
        Verify live PostgreSQL chain_of_custody schema, insertion, foreign key constraints,
        and forensic event preservation.
        """
        engine = create_engine(PG_URL)
        with engine.connect() as conn:
            # 1. Verify chain_of_custody table exists in information_schema
            table_exists = conn.execute(
                text("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_name='chain_of_custody';")
            ).scalar()
            assert table_exists == 'chain_of_custody'

            # 2. Insert test user, station, crime, lab, report
            conn.execute(
                text("INSERT INTO login (user_name, password, type, status) VALUES (:u, 'pw', 'lab', 'approved');"),
                {'u': 'pg_custody_user'}
            )
            lid = conn.execute(text("SELECT login_id FROM login WHERE user_name='pg_custody_user';")).scalar()

            conn.execute(
                text("INSERT INTO police_station (station_name, place, post, pin, district, state, phone_no, email_id, login_id) "
                     "VALUES ('Custody Station', 'Metro', 'Metro', 123456, 'Metro', 'State', '555-0399', 'custody@police.gov', :lid);"),
                {'lid': lid}
            )
            sid = conn.execute(text("SELECT station_id FROM police_station WHERE login_id=:lid;"), {'lid': lid}).scalar()

            conn.execute(
                text("INSERT INTO crime (crime_type, station_id, date_of_crime, description, fir_no, venue_place, venue_city, venue_state) "
                     "VALUES ('Forensic Custody Check', :sid, :doc, 'Live custody test', 'FIR-COC-001', 'Lab Room', 'City', 'State');"),
                {'sid': sid, 'doc': date.today()}
            )
            cid = conn.execute(text("SELECT crime_id FROM crime WHERE fir_no='FIR-COC-001';")).scalar()

            conn.execute(
                text("INSERT INTO lab (name, phone_no, email_id, login_id) VALUES ('Custody Lab', '555-0499', 'lab@coc.gov', :lid);"),
                {'lid': lid}
            )
            lab_id = conn.execute(text("SELECT lab_id FROM lab WHERE login_id=:lid;"), {'lid': lid}).scalar()

            test_hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
            conn.execute(
                text("INSERT INTO report (crime_id, lab_id, file_name, status, sha256_hash, current_custodian_id) "
                     "VALUES (:cid, :lab_id, 'coc_test.bin', 'pending', :sha, :lid);"),
                {'cid': cid, 'lab_id': lab_id, 'sha': test_hash, 'lid': lid}
            )
            rid = conn.execute(text("SELECT report_id FROM report WHERE sha256_hash=:sha;"), {'sha': test_hash}).scalar()
            assert rid is not None

            # 3. Insert ChainOfCustody event
            conn.execute(
                text("""
                    INSERT INTO chain_of_custody (
                        report_id, crime_id, actor_id, source_custodian_id, destination_custodian_id,
                        action_type, event_timestamp, transfer_status, integrity_status, notes
                    ) VALUES (
                        :rid, :cid, :lid, NULL, :lid,
                        'COLLECTION', CURRENT_TIMESTAMP, 'COMPLETED', 'VERIFIED', 'Live test collection event'
                    );
                """),
                {'rid': rid, 'cid': cid, 'lid': lid}
            )
            conn.commit()

            # 4. Query ChainOfCustody event
            coc_row = conn.execute(
                text("SELECT custody_id, action_type, integrity_status, transfer_status FROM chain_of_custody WHERE report_id = :rid;"),
                {'rid': rid}
            ).fetchone()
            assert coc_row is not None
            assert coc_row[1] == 'COLLECTION'
            assert coc_row[2] == 'VERIFIED'
            assert coc_row[3] == 'COMPLETED'

            # 5. Clean up
            conn.execute(text("DELETE FROM chain_of_custody WHERE report_id = :rid;"), {'rid': rid})
            conn.execute(text("DELETE FROM report WHERE report_id = :rid;"), {'rid': rid})
            conn.execute(text("DELETE FROM crime WHERE crime_id = :cid;"), {'cid': cid})
            conn.execute(text("DELETE FROM login WHERE login_id = :lid;"), {'lid': lid})
            conn.commit()
