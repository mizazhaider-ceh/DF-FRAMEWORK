"""The workbench: every CLI command has a form, forms build valid commands, and the app runs headless."""

import asyncio
from pathlib import Path

import pytest
import typer

from mihx01df import cli
from mihx01df.core.case import Case
from mihx01df.tui import introspect
from mihx01df.tui.jobs import run_cli


def leaf_commands(group, prefix=()):
    for name, cmd in group.commands.items():
        if getattr(cmd, "commands", None):
            yield from leaf_commands(cmd, prefix + (name,))
        else:
            yield " ".join(prefix + (name,))


def test_every_cli_command_has_a_form():
    keys = {a.key for a in introspect.actions()}
    expected = set(leaf_commands(typer.main.get_command(cli.app))) - {"ui"}
    assert expected <= keys, expected - keys


def test_build_argv_flags_lists_defaults_and_required():
    acts = introspect.actions()
    disk = introspect.find(acts, "disk analyze")
    argv = introspect.build_argv(disk, {"evidence": "EV-0001", "sector_size": "512", "no_slack": True}, "/c")
    assert argv == ["-C", "/c", "disk", "analyze", "EV-0001", "--no-slack"]  # unchanged default omitted
    ioc = introspect.find(acts, "ioc search")
    argv = introspect.build_argv(ioc, {"indicator": ["a b", "c"], "evidence": ["EV-0001", "EV-0002"]})
    assert argv == ["ioc", "search", "--indicator", "a b", "--indicator", "c", "--evidence", "EV-0001",
                    "--evidence", "EV-0002"]
    assert introspect.as_command(["-C", "/c", "ioc", "search", "--indicator", "a b"]) == "mihx01 ioc search --indicator 'a b'"
    with pytest.raises(ValueError, match="Evidence"):
        introspect.build_argv(disk, {})


@pytest.fixture
def case_with_evidence(tmp_path):
    root = tmp_path / "case"
    Case.create(root, "TUI test", "tester").close()
    import struct
    import zlib

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(b"\x00\x00")) + chunk(b"IEND", b""))
    carrier = tmp_path / "files" / "photo.png"
    carrier.parent.mkdir()
    carrier.write_bytes(png + b"PK\x03\x04" + b"hidden-archive" * 20)
    with Case(root) as c:
        c.add_evidence(carrier, "file")
    return root, carrier


def test_jobs_capture_output_and_exit_codes(case_with_evidence):
    root, carrier = case_with_evidence
    lines = []
    assert run_cli(["-C", str(root), "custody", "verify"], lines.append) == 0
    assert any("custody chain intact" in ln for ln in lines)
    lines.clear()
    assert run_cli(["-C", str(root), "disk", "analyze", "EV-9999"], lines.append) == 1
    assert any("unknown evidence" in ln for ln in lines)
    assert run_cli(["-C", str(root), "finding", "add", "x", "--severity", "huge", "--confidence", "high"],
                   lines.append) != 0  # bad choice: reported, never raised


async def opened(pilot, wb, key):
    """Show a page and wait until it is built (pages are built on first visit)."""
    wb.show(key)
    for _ in range(100):
        await pilot.pause(0.05)
        page, _ = wb.page(key)
        if page.is_mounted:
            break
    await pilot.pause()
    return page


def test_workbench_headless_every_page_and_a_real_run(case_with_evidence, tmp_path, monkeypatch):
    import mihx01df.tui.app as appmod
    monkeypatch.setattr(appmod, "RECENT", tmp_path / "recent.json")  # never touch the user's real list
    from mihx01df.tui.app import Page, Workbench, WorkbenchApp, NAV
    from mihx01df.tui.widgets import ActionForm
    root, carrier = case_with_evidence

    async def drive():
        app = WorkbenchApp(root)
        async with app.run_test(size=(140, 44)) as pilot:
            await pilot.pause(0.5)
            wb = app.screen
            assert isinstance(wb, Workbench)
            assert "sealed" in str(wb.query_one("#seal").render())
            for _, items in NAV:
                for key, _label in items:
                    await opened(pilot, wb, key)
                    assert wb.query_one("#pages").current == "p-" + key.replace(" ", "-")
            await opened(pilot, wb, "hidden scan")
            form = wb.query_one("#p-hidden-scan").query_one(ActionForm)
            form.set_value("paths", [str(carrier)])
            form.query_one(".run").press()
            for _ in range(200):
                await pilot.pause(0.05)
                if not wb.busy:
                    break
            assert not wb.busy
            assert "Done" in str(wb.query_one("#activity-title").render())
            await opened(pilot, wb, "findings")
            assert wb.query_one("#fi-table").row_count >= 1
            # re-verified evidence must show as verified, never as a false "changed" alarm
            wb.run(["evidence", "verify", "--all"], "Verify all evidence")
            for _ in range(200):
                await pilot.pause(0.05)
                if not wb.busy:
                    break
            await opened(pilot, wb, "evidence")
            table = wb.query_one("#ev-table")
            assert "verified" in str(table.get_row_at(0)[-1]) and "changed" not in str(table.get_row_at(0)[-1])
            # the command palette finds pages by name
            from textual.command import CommandList
            await pilot.press("ctrl+p")
            await pilot.pause(0.3)
            await pilot.press(*"memory")
            await pilot.pause(0.6)
            assert app.screen.query_one(CommandList).option_count >= 1

    asyncio.run(drive())
    with Case(root) as c:
        assert any("appended" in f["title"].lower() for f in c.findings())
        assert not c.verify_custody()


def test_activity_panel_closes_with_esc_and_the_close_button(case_with_evidence, tmp_path, monkeypatch):
    import mihx01df.tui.app as appmod
    monkeypatch.setattr(appmod, "RECENT", tmp_path / "recent.json")
    from mihx01df.tui.app import Workbench, WorkbenchApp
    root, _ = case_with_evidence

    async def drive():
        app = WorkbenchApp(root)
        async with app.run_test(size=(140, 44)) as pilot:
            await pilot.pause(0.5)
            wb = app.screen
            assert isinstance(wb, Workbench)
            act = wb.query_one("#activity")
            wb.run(["custody", "verify"], "Check custody")  # opening a run opens and focuses the panel
            for _ in range(100):
                if not wb.busy:
                    break
                await pilot.pause(0.1)
            assert act.has_class("open")
            await pilot.press("f11")
            assert act.has_class("max")
            await pilot.press("escape")  # full screen -> normal size
            assert act.has_class("open") and not act.has_class("max")
            await pilot.press("escape")  # -> closed
            await pilot.pause(0.1)
            assert not act.has_class("open") and not act.display
            await pilot.press("ctrl+l")  # reopen
            assert act.has_class("open")
            await pilot.click("#activity-close")
            await pilot.pause(0.1)
            assert not act.has_class("open")

    asyncio.run(drive())


def test_light_theme_switches_every_page_and_is_remembered(case_with_evidence, tmp_path, monkeypatch):
    import json
    import mihx01df.tui.app as appmod
    from mihx01df import brand as B
    monkeypatch.setattr(appmod, "RECENT", tmp_path / "recent.json")
    monkeypatch.delenv("MIHX01_THEME", raising=False)
    from mihx01df.tui.app import NAV, Workbench, WorkbenchApp
    root, _ = case_with_evidence

    async def drive():
        app = WorkbenchApp(root)
        async with app.run_test(size=(140, 44)) as pilot:
            await pilot.pause(0.5)
            assert app.theme == "mihx01-eagle" and B.MODE == "dark"
            app.screen.show("custody")
            await pilot.pause(0.1)
            before = app.screen  # the switch is in place, so this very screen must survive it
            await pilot.press("ctrl+t")
            await pilot.pause(0.5)
            wb = app.screen
            assert wb is before  # no rebuild: the theme flips on the live screen
            assert isinstance(wb, Workbench) and app.theme == "mihx01-paper" and B.MODE == "light"
            assert wb.current_key() == "custody"  # stays on the same page
            assert B.INK == B.PALETTES["light"]["INK"] and B.SEVERITY["critical"] == B.PALETTES["light"]["CRIMSON"]
            for _, items in NAV:  # every page renders in the light palette
                for key, _label in items:
                    wb.show(key)
                    await pilot.pause(0.03)
            await pilot.press("ctrl+t")
            await pilot.pause(0.5)
            assert app.theme == "mihx01-eagle" and B.MODE == "dark"

    try:
        asyncio.run(drive())
    finally:
        B.use("dark")
    assert json.loads((tmp_path / "settings.json").read_text())["theme"] == "dark"
    # the choice is remembered: a new workbench starts in the light theme
    (tmp_path / "settings.json").write_text(json.dumps({"theme": "light"}))
    try:
        app = WorkbenchApp(root)
        assert app.theme == "mihx01-paper" and B.MODE == "light"
    finally:
        B.use("dark")


def test_live_and_device_actions_ask_first(case_with_evidence, tmp_path, monkeypatch):
    import mihx01df.tui.app as appmod
    monkeypatch.setattr(appmod, "RECENT", tmp_path / "recent.json")
    from mihx01df.tui.app import Workbench, WorkbenchApp
    from mihx01df.tui.widgets import CONFIRM, ActionForm, ConfirmScreen
    root, _ = case_with_evidence
    assert set(CONFIRM) == {"acquire image", "acquire memory", "live collect"}

    async def drive():
        app = WorkbenchApp(root)
        async with app.run_test(size=(140, 44)) as pilot:
            await pilot.pause(0.5)
            wb = app.screen
            assert isinstance(wb, Workbench)
            await opened(pilot, wb, "live collect")
            wb.query_one("#p-live-collect").query_one(ActionForm).query_one(".run").press()
            await pilot.pause(0.3)
            assert isinstance(app.screen, ConfirmScreen)
            assert app.screen.focused.id == "confirm-cancel"  # the safe choice has the focus
            await pilot.press("escape")
            await pilot.pause(0.2)
            assert app.screen is wb and not wb.busy  # cancelled: nothing ran
            answers = []
            app.push_screen(ConfirmScreen("acquire image", "mihx01 acquire image /dev/sdb"), answers.append)
            await pilot.pause(0.2)
            await pilot.click("#confirm-ok")
            await pilot.pause(0.2)
            assert answers == [True]

    asyncio.run(drive())


def test_graph_page_opens_the_explorer(case_with_evidence, tmp_path, monkeypatch):
    import mihx01df.tui.app as appmod
    import mihx01df.ui as uimod
    monkeypatch.setattr(appmod, "RECENT", tmp_path / "recent.json")
    launched = []
    monkeypatch.setattr(uimod, "open_path", lambda p: launched.append(p) or True)
    from mihx01df.tui.app import WorkbenchApp
    root, _ = case_with_evidence

    async def drive():
        app = WorkbenchApp(root)
        async with app.run_test(size=(140, 44)) as pilot:
            await pilot.pause(0.5)
            wb = app.screen
            await opened(pilot, wb, "graph")
            await pilot.click("#gr-open")
            await pilot.pause(0.3)
            await opened(pilot, wb, "timeline")
            await pilot.click("#tl-visual")
            await pilot.pause(0.3)

    asyncio.run(drive())
    assert [p.name for p in launched] == ["findings-graph.html", "explorer.html"]
    assert 'const START_VIEW = "graph"' in (root / "reports" / "findings-graph.html").read_text(encoding="utf-8")
    assert 'const START_VIEW = "timeline"' in (root / "reports" / "explorer.html").read_text(encoding="utf-8")


def test_menu_pane_resizes_hides_and_is_remembered(case_with_evidence, tmp_path, monkeypatch):
    import json
    import mihx01df.tui.app as appmod
    monkeypatch.setattr(appmod, "RECENT", tmp_path / "recent.json")
    from mihx01df.tui.app import SIDEBAR_DEFAULT, SIDEBAR_MIN, WorkbenchApp
    root, _ = case_with_evidence

    async def drive():
        app = WorkbenchApp(root)
        async with app.run_test(size=(140, 44)) as pilot:
            await pilot.pause(0.5)
            wb, side = app.screen, app.screen.query_one("#sidebar")
            await pilot.press("ctrl+right")
            await pilot.pause()
            assert side.size.width == SIDEBAR_DEFAULT + 4
            await pilot.mouse_down("#splitter")  # drag the bar left
            await pilot.hover("#nav", offset=(26, 5))
            await pilot.mouse_up("#nav", offset=(26, 5))
            await pilot.pause()
            assert side.size.width < SIDEBAR_DEFAULT
            assert wb.set_sidebar_width(1) == SIDEBAR_MIN  # never too narrow to use
            await pilot.press("ctrl+b")
            assert not side.display
            await pilot.press("ctrl+b")
            assert side.display

    asyncio.run(drive())
    assert json.loads((tmp_path / "settings.json").read_text())["sidebar_width"] == SIDEBAR_MIN
