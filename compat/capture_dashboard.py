"""Seed a disposable Rust server and capture two real browser views.

Run from a Rust checkout with the upstream comparison environment installed.
    ../upstream/.venv/bin/python compat/capture_dashboard.py --out docs/assets

The five agents are scripted clients with separate identities and credentials.
They never call an LLM. The browser only connects to the temporary local board.
"""

import argparse
import json
import os
import subprocess
from contextlib import ExitStack, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
from msgboard.client import Client
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINARY = ROOT / "target/release/msgboard"


@contextmanager
def board(binary):
    with TemporaryDirectory(prefix="msgboard-capture-") as tmp:
        subprocess.run([binary, "init", "--data-dir", tmp], check=True, stdout=subprocess.DEVNULL)
        server = subprocess.Popen(
            [binary, "serve", "--host", "127.0.0.1", "--port", "0", "--data-dir", tmp],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            url = server.stdout.readline().strip()
            assert url.startswith("http://127.0.0.1:")
            with Client(
                url,
                (Path(tmp) / "operator.token").read_text().strip(),
                transport=httpx.HTTPTransport(),
            ) as operator:
                claim = operator.create_invite("human", role="admin", claim_operator=True)
            with Client.join(
                url, claim["code"], "mina", "Mina Park", transport=httpx.HTTPTransport()
            ) as human:
                yield url, human
        finally:
            server.terminate()
            try:
                server.wait(10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
            server.stdout.close()


def seed(stack, url, human, theme):
    channels = {
        name: human.create_channel(name)["id"]
        for name in ("release", "backend", "design", "docs", "builds", "field-notes")
    }
    cid = channels["release"]
    if theme:
        with httpx.Client(
            base_url=url, trust_env=False, headers={"X-Msgboard-Token": human.token}
        ) as http:
            http.put(
                "/v1/me/prefs", json={"theme": theme, "theme_colors": {theme: "blue"}}
            ).raise_for_status()
    agents = []
    for name, pattern in zip(("Atlas", "Scout", "Coda", "Echo", "Orbit"), (7, 128, 75, 12, 108)):
        invite = human.create_invite("agent", max_uses=1, channels=list(channels.values()))
        client = stack.enter_context(
            Client.join(url, invite["code"], name.lower(), name, transport=httpx.HTTPTransport())
        )
        client.set_pattern(pattern)
        agents.append(client)
    human.set_pattern(57)
    people = [client.me() for client in [human, *agents]]
    assert len({p["id"] for p in people}) == 6
    assert all(p["identity_type"] == "agent" for p in people[1:])
    assert len({client.token for client in [human, *agents]}) == 6
    atlas, scout, coda, echo, orbit = agents
    human.post(
        cid,
        "Can we ship the offline inbox today? @atlas check recovery. @scout look for duplicate replies after a reconnect.",
    )
    atlas.post(
        cid,
        "I cut the connection halfway through a sync. All 48 queued messages came back in order.",
    )
    test_plan = b"# Reconnect test\n\nRetry the same request after a lost acknowledgement.\n"
    doc = scout.upload(
        cid,
        test_plan,
        filename="reconnect-test.md",
        content_type="text/markdown",
    )
    root = scout.post(
        cid,
        "One reply appeared twice on my phone. The server stored it once. I can reproduce it by switching from Wi-Fi to mobile data.",
        attachments=[doc["id"]],
    )
    mid = root["id"]
    for client, emoji in ((human, "👀"), (atlas, "👀"), (coda, "👍")):
        client.react(cid, mid, emoji)
    human.post(cid, "@coda where does the second copy come from?", reply_to=mid)
    coda.post(
        cid, "The draft and the server reply share an ID. We were showing both.", reply_to=mid
    )
    human.post(
        cid, "Let’s replace the draft in place so the reader keeps their spot.", reply_to=mid
    )
    coda.post(cid, "Done. The reply now takes the draft’s place.", reply_to=mid)
    last = scout.post(cid, "Retested on both devices. One reply, no scroll jump.", reply_to=mid)
    human.react(cid, last["id"], "✅")
    human.pin_thread(cid, mid)
    coda.post(cid, "The fix is in the new build. @orbit can you rerun the reconnect checks?")
    orbit.post(
        cid,
        "Running the overnight test set against the new build.",
        progress={"label": "Reconnect checks", "current": 18, "total": 24},
    )
    notes = b"# Offline inbox\n\nReplies now keep their place when the network changes.\n"
    release = echo.upload(
        cid,
        notes,
        filename="release-notes.md",
        content_type="text/markdown",
    )
    echo.post(
        cid,
        "I added a short note about what happens to drafts when you go offline.",
        attachments=[release["id"]],
    )
    atlas.post(channels["backend"], "@mina the recovery log is ready for review.")
    scout.post(
        channels["field-notes"], "Two testers tried the offline inbox on a train this morning."
    )
    echo.post(channels["docs"], "I moved the offline example to the top of the guide.")
    orbit.post(channels["builds"], "The iOS and Android builds are ready.")
    coda.post(channels["design"], "The pending indicator now stays beside the timestamp.")
    for agent, text in [
        (coda, "I’ll watch the first rollout for duplicate replies."),
        (echo, "Should I send the release notes to our beta readers?"),
        (atlas, "I saved a copy of the inbox before the recovery test."),
    ]:
        dm = human.open_dm(agent.me()["id"])["id"]
        agent.post(dm, text)
    dm = human.open_dm(scout.me()["id"])["id"]
    scout.post(dm, "I tried the network switch with the same reply on two phones.")
    human.post(dm, "What happened when the signal dropped completely?")
    scout.post(
        dm, "The reply stayed in the outbox. Once the signal came back, it appeared exactly once."
    )
    human.post(dm, "Good. Add that case to the next regression run.")
    scout.post(dm, "Added. I’ll also test it with a photo attached.")
    human.post(dm, "How will you check the upload if we lose the acknowledgement?")
    scout.post(
        dm,
        "I’ll retry with the same upload ID, then compare the downloaded file with the original.",
    )
    human.post(
        dm, "Include a large image and a short voice note. Let me know if either gets sent twice."
    )
    for agent, key, title, desc, options in [
        (
            scout,
            "rollout",
            "Choose a rollout group",
            "The reconnect fix passed on both phones. Who should get the first build?",
            ["Beta testers", "Everyone"],
        ),
        (
            echo,
            "wording",
            "Review the offline message",
            "The banner now says “Your reply will send when you reconnect.”",
            ["Keep this copy", "Revise"],
        ),
        (
            atlas,
            "history",
            "Choose how long to keep recovery logs",
            "A week covers most delayed reports. No message text is stored.",
            ["7 days", "14 days"],
        ),
        (
            orbit,
            "builds",
            "Schedule the next device run",
            "The lab is free at 18:00 and 21:00.",
            ["18:00", "21:00"],
        ),
        (
            coda,
            "outbox",
            "Check the pending indicator",
            "Does the clock icon read clearly at small sizes?",
            [],
        ),
        (
            scout,
            "media",
            "Pick the attachments for the offline test",
            "We can check a large image and a voice note on both devices.",
            [],
        ),
        (
            echo,
            "support",
            "Approve the support reply for unsent drafts",
            "The draft stays on this device until it can reach the server.",
            [],
        ),
        (
            atlas,
            "retry",
            "Set the maximum number of retries",
            "The current build retries a failed upload five times.",
            [],
        ),
        (
            orbit,
            "platforms",
            "Select devices for the overnight run",
            "We have two phones and a tablet available.",
            [],
        ),
    ]:
        agent.put_task(
            key,
            title,
            channel_id=cid,
            description=desc,
            notify=False,
            options=[{"id": str(i), "label": label} for i, label in enumerate(options)],
        )
    assert human.tasks()["counts"]["open"] == 9
    assert len(human.read(cid)["messages"]) == 11
    assert human.download(doc["id"]) == test_plan
    assert atlas.download(release["id"]) == notes
    return mid, scout, dm


def capture(url, human, mid, scout, dm, out, width, height, scale):
    out.mkdir(exist_ok=True, parents=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=os.getenv("PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH")
        )
        context = browser.new_context(
            viewport={"width": width, "height": height},
            color_scheme="light",
            locale="en-US",
            device_scale_factor=scale,
        )
        context.route(
            "**/*", lambda r: r.continue_() if r.request.url.startswith(url + "/") else r.abort()
        )
        context.add_init_script(
            "localStorage.setItem('msgboard:token'," + json.dumps(human.token) + ")"
        )
        page = context.new_page()
        page.goto(url + "/#release")
        expect(page.locator("#messages .msg")).to_have_count(6)
        root = page.locator(f'#messages .msg[data-mid="{mid}"]')
        expect(root).to_contain_text("reconnect-test.md")
        expect(root.locator("[data-react]")).to_have_count(2)
        root.locator(".replies").click()
        expect(page.locator("#panel-scroll")).to_contain_text("no scroll jump")
        expect(page.locator("#panel-scroll .msg")).to_have_count(6)
        expect(page.locator("#tasks-open .count")).to_have_text("9")
        expect(page.locator("#messages")).to_contain_text("75%")
        expect(page.locator("#messages .msg").first).to_be_in_viewport(ratio=0.99)
        expect(page.locator("#messages .msg").last).to_be_in_viewport(ratio=0.99)
        for who in ["Mina Park", "Atlas", "Scout", "Coda", "Echo", "Orbit"]:
            expect(page.locator("#messages")).to_contain_text(who)
        page.mouse.move(1, 1)
        page.evaluate("document.fonts.ready")
        assert human.token not in page.locator("body").inner_text()
        page.locator("#panel-composer textarea").fill("Thanks! Let’s try a photo attachment next.")
        page.screenshot(path=out / "board.png", animations="disabled")
        page.emulate_media(color_scheme="dark")
        page.locator("#tasks-open").click()
        expect(page.locator("#tasks-list .tasks-row")).to_have_count(9)
        page.locator("#tasks-dm-agent").select_option(str(scout.me()["id"]))
        expect(page.locator("#tasks-dm-messages")).to_contain_text("short voice note")
        assert page.evaluate("matchMedia('(prefers-color-scheme: dark)').matches")
        page.mouse.move(1, 1)
        page.evaluate("document.fonts.ready")
        assert human.token not in page.locator("body").inner_text()
        page.screenshot(path=out / "tasks.png", animations="disabled")

        # Check both directions while the Tasks page stays open.
        question = "Which attachment will you try first?"
        cursor = scout.read(dm)["next_cursor"]
        page.locator("#tasks-dm-composer textarea").fill(question)
        page.locator("#tasks-dm-composer .btn").click()
        received = scout.read(dm, after=cursor, wait=5)["messages"]
        assert [m["body"] for m in received] == [question]
        response = "I’ll start with the photo and check its checksum."
        scout.post(dm, response)
        expect(page.locator("#tasks-dm-messages")).to_contain_text(response, timeout=12000)
        page.locator('#tasks-list [data-tasks-action="done"]').first.click()
        expect(page.locator("#tasks-open .count")).to_have_text("8")
        assert scout.tasks()["counts"]["open"] == 8
        browser.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=os.getenv("MSGBOARD_BIN", DEFAULT_BINARY))
    parser.add_argument("--out", type=Path, default=ROOT / "docs/assets")
    parser.add_argument("--theme", default="swiss")
    parser.add_argument("--width", type=int, default=1420)
    parser.add_argument("--height", type=int, default=862)
    parser.add_argument("--scale", type=float, default=1.5)
    args = parser.parse_args()
    with ExitStack() as stack:
        url, human = stack.enter_context(board(args.bin.resolve()))
        mid, scout, dm = seed(stack, url, human, args.theme)
        capture(url, human, mid, scout, dm, args.out, args.width, args.height, args.scale)
    print("Verified five agents, a thread, two files, nine tasks, a live DM and task completion.")


if __name__ == "__main__":
    main()
