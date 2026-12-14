"""SEC-005 shared, atomic request quota regression tests with synthetic tenants."""
from concurrent.futures import ThreadPoolExecutor

from secureops.db import Database


def test_quota_is_atomic_between_independent_database_instances(tmp_path):
    path = str(tmp_path / "shared.sqlite")
    one, two = Database(path), Database(path)

    def request(i):
        db = one if i % 2 else two
        return db.consume_shared_quota("alpha", "alice", max_requests=9, window=60, now=1800000000)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(request, range(36)))
    assert sum(results) == 9
    assert not one.consume_shared_quota("alpha", "alice", max_requests=9, now=1800000000)


def test_quota_isolated_by_user_tenant_and_window(tmp_path):
    db = Database(str(tmp_path / "isolation.sqlite"))
    base = 1800000000
    assert db.consume_shared_quota("alpha", "alice", max_requests=1, window=60, now=base)
    assert not db.consume_shared_quota("alpha", "alice", max_requests=1, window=60, now=base)
    assert db.consume_shared_quota("alpha", "bob", max_requests=1, window=60, now=base)
    assert db.consume_shared_quota("beta", "alice", max_requests=1, window=60, now=base)
    assert db.consume_shared_quota("alpha", "alice", max_requests=1, window=60, now=base + 60)


def test_pruning_only_removes_expired_buckets(tmp_path):
    db = Database(str(tmp_path / "prune.sqlite"))
    base = 1800000000
    assert db.consume_shared_quota("alpha", "alice", max_requests=1, now=base)
    assert db.consume_shared_quota("alpha", "alice", max_requests=1, now=base + 60)
    assert db.prune_expired_quota_buckets(base + 60) == 1
    assert not db.consume_shared_quota("alpha", "alice", max_requests=1, now=base + 60)
    assert db.consume_shared_quota("alpha", "alice", max_requests=1, now=base)


def test_invalid_quota_parameters_fail_closed(tmp_path):
    db = Database(str(tmp_path / "invalid.sqlite"))
    for args in [
        {"tenant": "", "user": "alice"},
        {"tenant": "alpha", "user": ""},
        {"tenant": "alpha", "user": "alice", "window": 0},
        {"tenant": "alpha", "user": "alice", "max_requests": 0},
    ]:
        try:
            db.consume_shared_quota(**args)
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid quota was accepted")
