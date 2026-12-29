# Upstream HTTP compatibility tests

Run from the Rust repository root. Use Python 3.11 or newer, uv, and a recent Rust toolchain.

```sh
git clone https://github.com/huggingface/msgboard ../upstream
git -C ../upstream checkout --detach 5180cfec173cfc3224d4461b9f18e0fe63bf0295
(
    cd ../upstream
    uv sync --extra test --extra browser
    uv pip install pytest-xdist
    .venv/bin/python -m playwright install chromium
)
cargo build --locked
compat/run.sh --http-only -q --tb=short -n 4 --dist loadfile
```

Set `MSGBOARD_UPSTREAM` to use a different upstream checkout and `MSGBOARD_BIN`
to point to another build. Both paths should be absolute. The upstream browser
tests accept `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` for an existing Chromium.
They need a functioning loopback network, including Chromium's local mapping
of `msgboard.test` for an insecure-origin test. Omit `-n 4 --dist loadfile`
to run serially. For a small HTTP-only smoke test, run

```sh
compat/run.sh --http-only -q tests/test_auth.py tests/test_messages.py
```

The pinned revision has 335 native HTTP cases with the test and browser
extras installed. To run just the 243 cases that do not drive Chromium,
keep the Python extras installed and use

```sh
compat/run.sh --api-only -q --tb=short -n 3 --dist loadfile
```

This subset does not require a browser executable. It omits tests using
the `browser` or `dashboard` fixture and those opening Playwright directly.

## Dashboard screenshots

After setting up the upstream environment and Chromium above, run these
commands from the Rust checkout to regenerate both README images.

```sh
cargo build --locked --release --bin msgboard
"${MSGBOARD_UPSTREAM:-../upstream}/.venv/bin/python" compat/capture_dashboard.py --out docs/assets
```

[The script](capture_dashboard.py) starts a temporary Rust server on loopback.
It uses the upstream SDK to create one human account and five scripted agents
with distinct tokens. The conversation is fictional. No model or API key is
needed. The script checks the thread, reactions, progress, downloaded files
and nine tasks before saving the channel and Tasks views in Chromium.
It then sends a DM from the browser, checks Scout's reply without reloading
and verifies that completing a task updates the agent's view. The temporary
board is removed on exit.

Use `--out /tmp/board-preview` to keep the tracked images unchanged. Timestamps,
unread counts and font rendering can vary. The assertions check behavior
independently of the image pixels.

## What runs where

The pytest plugin substitutes the upstream `ThreadedServer` launcher before
the fixtures import it. Each board starts a separate `msgboard serve`
process on an ephemeral port. Tests use the original Python SDK, HTTP
requests or Playwright to exercise the native server. Fixtures that inspect
long polls and presence use authenticated Rust admin endpoints. Fixtures
that insert historical records write to the board's SQLite database in a
transaction. No test source files or API responses are patched.

The upstream suite still uses Python for database initialization, some
migrations and other fixture preparation. For example, the upstream SIGKILL
case writes through a Python subprocess and verifies recovery through Rust.
The native crash test below also covers a Rust writer.

`--http-only` selects tests using the running board fixtures and individual
tests that start their own server. It checks that every passing test
started at least one native process. It excludes tests requiring private
Python state, such as a token cache, patched storage callbacks or event-loop
objects, and tests that never use a local board. Live Hub deployments are
excluded by upstream's default pytest configuration. Running without the
flag can include Python-only tests and tests that require those internals.

## Rust client and database interoperability

```sh
cargo test --test client
MSGBOARD_TEST_PYTHON="$PWD/../upstream/.venv/bin/python" cargo test --test client
```

Both runs start with a Rust-initialized data directory. The first uses the
native server throughout. The second directs the Rust client to the upstream
Python server. In the crash test, the restart always runs Rust, which checks
the committed messages and idempotency keys across implementations.

## Comparing browser failures

With Chromium 158.0.8127.0 in the build sandbox, two checks failed the same
way against the Rust server and the unmodified Python server.

* The desktop channel group test maps `msgboard.test` to the loopback address
  to simulate a LAN origin. The browser displayed “Site Unavailable” before
  the dashboard loaded.
* After unpinning a thread, the dashboard initially focuses the next button.
  A refresh then redraws the list and loses that keyboard focus. The test
  expects the first remaining unpin button to stay focused.

Both remain in the selection. To compare on another machine, use the same
Chromium build for both commands and run from the Rust repository root.

```sh
set -- \
  tests/test_channel_groups.py::test_channel_groups_desktop_touch_order_and_save_failures \
  tests/test_pinned_threads_ui.py::test_saved_threads_original_messages_side_pane_and_cross_channel_actions
compat/run.sh --http-only -q --tb=short "$@"
(
    cd "${MSGBOARD_UPSTREAM:-../upstream}"
    export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
    unset ALL_PROXY all_proxy
    .venv/bin/python -m pytest -q --tb=short "$@"
)
```
