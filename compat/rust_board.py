"""Exercise the unmodified upstream HTTP tests against the compiled Rust server."""
import os
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

import httpx
import pytest
import msgboard.local

BINARY = os.environ["MSGBOARD_BIN"]
_starts = 0


class FixtureDatabase:
    """Execute upstream's historical-data fixtures against the real on-disk WAL."""

    def __init__(self, data_dir):
        self.path = data_dir / "board.db"

    async def write(self, fn, *args):
        with closing(sqlite3.connect(self.path, timeout=15)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                return fn(conn, *args)


class RustServer:
    """Own one native process and expose its actual admin endpoints to fixtures."""

    def __init__(self, data_dir, host="127.0.0.1", port=0, replicator=None):
        self.data_dir = Path(data_dir)
        self.host, self.port = host, port
        self.db = FixtureDatabase(self.data_dir)
        self.replica_args = []
        if replicator is not None:
            self.replica_args = [
                "--replica", str(replicator.store.root),
                "--snapshot-interval", str(replicator.interval),
            ]
        self.admin_token = None

    def start(self):
        global _starts
        self.proc = subprocess.Popen(
            [BINARY, "serve", "--data-dir", str(self.data_dir), "--host", self.host,
             "--port", str(self.port), *self.replica_args],
            stdout=subprocess.PIPE, text=True,
        )
        self.url = self.proc.stdout.readline().strip()
        if not self.url.startswith("http://"):
            self.stop()
            raise RuntimeError("Rust server did not start: " + self.url)
        self.port = int(self.url.rsplit(":", 1)[-1])
        _starts += 1
        return self

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                raise
        self.proc.stdout.close()

    @property
    def board(self):
        return self

    def _admin(self, path):
        token = self.admin_token or (self.data_dir / "operator.token").read_text().strip()
        resp = httpx.get(self.url + "/v1/" + path, headers={"X-Msgboard-Token": token}, trust_env=False)
        resp.raise_for_status()
        return resp.json()

    @property
    def presence(self):
        return self

    def snapshot(self):
        return {p["id"]: p["presence"] for p in self._admin("presence")["principals"]
                if p["presence"]["last_seen_at"] is not None}

    @property
    def open_polls(self):
        return self._admin("metrics")["open_polls"]

    def __enter__(self):
        return self.start()

    def __exit__(self, *args):
        self.stop()


msgboard.local.ThreadedServer = RustServer


def pytest_addoption(parser):
    parser.addoption("--http-only", action="store_true",
                     help="select upstream tests that run against the native HTTP board")
    parser.addoption("--api-only", action="store_true",
                     help="run the native HTTP selection without Playwright browser tests")


# These tests require mutating or observing objects in a Python process.
# Exclude them at collection instead of replacing their assertions.
_INTERNALS = {
    "test_activity_cursor_does_not_skip_concurrent_posts",  # monkeypatch store._attach_mentions
    "test_unflushed_samples_visible_without_request_writes",  # replace Presence and inspect generation
    "test_cached_auth_and_failed_polls",  # Python token cache
    "test_polls_are_batched_and_flush_preserves_auth_cache",  # generation and token cache
    "test_message_reactions_shorthand_and_access",  # Python token cache; native coverage in tests/client.rs
    "test_copy_failure_rolls_back_and_retry_is_safe",  # monkeypatch LocalBlobStore.commit
}

# These start their own board rather than using the env or pair fixtures.
_LAUNCHERS = {
    "test_migrate_v24_preserves_presence",
    "test_claim_renames_operator_and_preserves_identity",
    "test_promotion_admin_invite_and_restart_do_not_reassign_agents",
    "test_repeated_init_preserves_state_and_credentials",
    "test_rotate_operator_token",
    "test_command_line_init_gives_a_new_board_general_and_random",
    "test_a_private_request_is_never_answered_with_the_public_default",
    "test_creating_general_does_not_put_back_someone_who_left_random",
    "test_acknowledged_posts_survive_sigkill",
    "test_migrate_existing_board_to_presence",
    "test_snapshot_round_trip_with_attachments",
    "test_wait_ready_waits_for_the_board_to_accept_its_token",
    "test_v30_migration_preserves_items_receipts_order_and_pending_notice",
    "test_new_board_invites_show_default_channels_and_one_use_owner_setup",
}


def _http_test(item):
    name = item.originalname or item.name
    module = item.path.stem
    if module == "test_load_shedding" or name in _INTERNALS:
        return False
    if module == "test_transfer_concurrency" and "monkeypatch" in item.fixturenames:
        return False
    return name in _LAUNCHERS or bool({"env", "pair"}.intersection(item.fixturenames))


def pytest_collection_modifyitems(config, items):
    api_only = config.getoption("--api-only")
    if api_only or config.getoption("--http-only"):
        selected, others = [], []
        for item in items:
            # At the pinned revision all UI tests use one of these fixtures
            # or open a Playwright session directly in the test function.
            skip_browser = api_only and (
                {"browser", "dashboard"}.intersection(item.fixturenames)
                or "sync_playwright" in item.obj.__code__.co_names
            )
            if _http_test(item) and not skip_browser:
                selected.append(item)
            else:
                others.append(item)
        config.hook.pytest_deselected(items=others)
        items[:] = selected


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item):
    item._native_starts = _starts


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item):
    env = item.funcargs.get("env")
    if env is not None and isinstance(getattr(env, "server", None), RustServer):
        env.server.admin_token = env.operator_token
    outcome = yield
    if ((item.config.getoption("--http-only") or item.config.getoption("--api-only"))
            and outcome.excinfo is None
            and item._native_starts == _starts):
        outcome.force_exception(AssertionError("no native board started for this test"))
