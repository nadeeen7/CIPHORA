import os
from contextlib import contextmanager
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker, scoped_session
from .config import Config

Base = declarative_base()

_engine = None
_engine_url = None
_config_url_at_init = None
_SessionFactory = None
_engines = {}


def get_engine(database_url=None):
    global _engine, _engine_url, _SessionFactory, _engines
    url = database_url or Config.DATABASE_URL

    if url in _engines:
        return _engines[url]

    # Handle dialect-specific parameters for testing and consistent timezone behavior
    connect_args = {}
    engine_kwargs = {
        'pool_pre_ping': True,
        'connect_args': connect_args,
    }
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    elif url.startswith("postgresql"):
        connect_args["options"] = "-c timezone=utc"
        engine_kwargs["pool_size"] = 10
        engine_kwargs["max_overflow"] = 20

    engine = create_engine(url, **engine_kwargs)
    _engines[url] = engine
    return engine


def init_engine(database_url=None):
    global _engine, _engine_url, _config_url_at_init, _SessionFactory
    url = database_url or Config.DATABASE_URL
    _engine = get_engine(url)
    _engine_url = url
    _config_url_at_init = Config.DATABASE_URL
    _SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=_engine)
    return _engine


def get_session():
    global _SessionFactory, _engine, _engine_url, _config_url_at_init
    url = Config.DATABASE_URL
    if _SessionFactory is None or _config_url_at_init != url:
        init_engine(url)
    return _SessionFactory()

@contextmanager
def db_session(database_url=None):
    """Provide a transactional scope around a series of operations."""
    session = get_session()
    try:
        yield session
        try:
            session.commit()
        except Exception:
            try:
                session.rollback()
            except Exception:
                pass
            raise
    except Exception:
        try:
            session.rollback()
        except Exception:
            pass
        raise
    finally:
        try:
            session.close()
        except Exception:
            pass

