"""Windows launcher regression checks using small, locally generated fixtures."""
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from drop_in import ingame_menu, controls_dialog, pc_display, pc_settings, play, prompt_icons
import recompile_guest as guest


class UnreachableTlsFallback(unittest.TestCase):
    def test_patches_redundant_prefix_fs_self_loads(self):
        image = bytearray(0xC00)
        pe = 0x80
        optional = pe + 24
        section_table = optional + 0xF0
        image[:2] = b"MZ"
        struct.pack_into("<I", image, 0x3C, pe)
        image[pe:pe + 4] = b"PE\0\0"
        struct.pack_into("<H", image, pe + 6, 3)
        struct.pack_into("<H", image, pe + 20, 0xF0)
        struct.pack_into("<H", image, optional, 0x20B)
        struct.pack_into("<Q", image, optional + 24, 0x400000)
        struct.pack_into("<I", image, optional + 56, 0x4000)

        def section(index, name, virtual_size, rva, raw_size, raw_offset, characteristics):
            header = section_table + index * 40
            image[header:header + 8] = name.encode("ascii").ljust(8, b"\0")
            struct.pack_into("<IIII", image, header + 8, virtual_size, rva, raw_size, raw_offset)
            struct.pack_into("<I", image, header + 36, characteristics)

        section(0, ".elf0", 0x200, 0x1000, 0x200, 0x400, 0x60000020)
        section(1, ".gtls", 0x100, 0x2000, 0x200, 0x600, 0xC0000040)
        section(2, ".gtcode", 0x200, 0x3000, 0x400, 0x800, 0x60000020)
        struct.pack_into("<Q", image, 0x610, 0x400000 + 0x2028)
        pointer_load = guest.TLS_THREAD_POINTER_LOAD + struct.pack("<I", 0x180)
        image[0x800:0x800 + len(pointer_load)] = pointer_load
        access = b"\x66\x66\x66" + guest.TLS_SELF_LOAD
        sites = (0x1010, 0x1030)
        for rva in sites:
            offset = 0x400 + rva - 0x1000
            image[offset:offset + len(access)] = access

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "Saros.exe"
            path.write_bytes(image)
            self.assertEqual(guest.patch_unreachable_tls_self_loads(path), 2)
            patched = path.read_bytes()
            self.assertEqual(guest.patch_unreachable_tls_self_loads(path), 0)

        for index, rva in enumerate(sites):
            site_offset = 0x400 + rva - 0x1000
            site = patched[site_offset:site_offset + len(access)]
            self.assertEqual(site[0], 0xE9)
            self.assertEqual(site[5:], b"\x90" * (len(access) - 5))
            stub_rva = 0x3200 + index * guest.TLS_SELF_LOAD_STUB_SIZE
            self.assertEqual(rva + 5 + struct.unpack_from("<i", site, 1)[0], stub_rva)
            stub_offset = 0xA00 + index * guest.TLS_SELF_LOAD_STUB_SIZE
            stub = patched[stub_offset:stub_offset + guest.TLS_SELF_LOAD_STUB_SIZE]
            self.assertEqual(stub[:8], bytes.fromhex("488d642480518b0d"))
            self.assertEqual(stub[28:32], struct.pack("<I", 0x180))
            self.assertEqual(stub[41], 0xE9)
            tls_index_rva = stub_rva + 12 + struct.unpack_from("<i", stub, 8)[0]
            self.assertEqual(tls_index_rva, 0x2028)
            continuation = stub_rva + len(stub) + struct.unpack_from("<i", stub, 42)[0]
            self.assertEqual(continuation, rva + len(access))
        self.assertEqual(struct.unpack_from("<I", patched, section_table + 2 * 40 + 8)[0], 0x200 + 2 * guest.TLS_SELF_LOAD_STUB_SIZE)


class LauncherCompatibility(unittest.TestCase):
    def test_window_can_appear_after_shader_warmup(self):
        from experiments.interpolation import windowed_client

        elapsed = 0.0
        def advance(seconds):
            nonlocal elapsed
            elapsed += seconds

        def windows(pid):
            return [(42, "Saros", True)] if elapsed >= 100 else []

        with (patch.object(windowed_client.subprocess, "Popen") as popen,
              patch.object(windowed_client.time, "monotonic", lambda: elapsed),
              patch.object(windowed_client.time, "sleep", advance),
              patch.object(windowed_client, "_windows", windows),
              patch.object(windowed_client.win32gui, "GetClientRect", return_value=(0, 0, 2560, 1440)),
              patch.object(windowed_client, "resize") as resize):
            game = popen.return_value.__enter__.return_value
            game.pid = 123
            game.poll.side_effect = lambda: None if elapsed < 120 else 0
            windowed_client.run_windowed([], ".", {})
            resize.assert_called_once_with(123, windows, client_size=(2560, 1440))

    def test_native_display_menu_changes_only_on_value_selection(self):
        with tempfile.TemporaryDirectory() as folder:
            kit = Path(folder)
            path = kit / "display.ini"
            original = b"[display]\nmode = exclusive\npreset = 3440x1440\n[input]\naim = controller\n"
            path.write_bytes(original)
            menu = ingame_menu.Menu(kit, kit, (3440, 1440))

            menu.command(6, 0, 0)
            header, tab_names, active_tab, rows = menu.view()
            self.assertEqual(header, "PC SETTINGS")
            self.assertEqual(len(tab_names), ingame_menu.TABS)
            self.assertEqual(active_tab, 0)
            self.assertEqual(path.read_bytes(), original)

            mode_row = next(i for i, r in enumerate(rows) if r[6] == "mode")
            menu.command(5, 1, 0)
            self.assertEqual(path.read_bytes(), original)
            menu.command(5, 0, 0)
            self.assertEqual(path.read_bytes(), original)

            menu.command(1, mode_row, -1)
            self.assertEqual(menu.display().get("display", "mode"), "borderless")
            self.assertEqual(menu.display().get("input", "aim"), "controller")
            self.assertEqual(menu.display().get("display", "preset"), "3440x1440")
            menu.command(1, mode_row, 1)
            self.assertEqual(menu.display().get("display", "mode"), "exclusive")

    def test_native_menu_reaches_every_option_and_binding(self):
        with tempfile.TemporaryDirectory() as folder:
            kit = Path(folder)
            (kit / "anyps5-input.ini").write_text("R2 = MOUSE:Left\n")
            menu = ingame_menu.Menu(kit, kit, (3440, 1440))
            visited = set()
            menu.command(6, 0, 0)
            for tab_idx in range(len(ingame_menu.TAB_SPECS)):
                menu.command(5, tab_idx, 0)
                _header, tab_names, active_tab, rows = menu.view()
                self.assertEqual(active_tab, tab_idx)
                self.assertEqual(len(tab_names), ingame_menu.TABS)
                self.assertLessEqual(len(rows), ingame_menu.ROWS)
                for _label, _val, _kind, _flags, _permille, desc, tok in rows:
                    self.assertTrue(desc.strip())
                    visited.add(tok)
            self.assertTrue(set(ingame_menu.OPTIONS) | set(ingame_menu.ACTIONS) <= visited)

    def test_native_fov_slider_sets_clamps_and_resets_default(self):
        with tempfile.TemporaryDirectory() as folder:
            kit = Path(folder)
            menu = ingame_menu.Menu(kit, kit, (3440, 1440))
            menu.command(6, 0, 0)
            menu.command(5, 1, 0)  # GRAPHICS tab
            rows = menu.view()[3]
            fov_idx, fov_row = next((i, r) for i, r in enumerate(rows) if r[6] == "fov")
            self.assertEqual(fov_row[1], "Default")
            self.assertEqual(fov_row[2], ingame_menu.KIND_SLIDER)
            self.assertEqual(fov_row[3], 0)  # live (no FLAG_RESTART), unmodified
            self.assertEqual(fov_row[4], 0)

            # arg=0 no-op for sliders; arg=-1 clamps at Default without wrapping to 120
            menu.command(1, fov_idx, 0)
            self.assertEqual(pc_settings.load(kit)["graphics", "fov"], "default")
            menu.command(1, fov_idx, -1)
            self.assertEqual(pc_settings.load(kit)["graphics", "fov"], "default")

            # Set to max via SetSlider (10000 -> 120), verify clamping on +1, then step -1 -> 119
            menu.command(7, fov_idx, 10000)
            self.assertEqual(pc_settings.load(kit)["graphics", "fov"], "120")
            menu.command(1, fov_idx, 1)
            self.assertEqual(pc_settings.load(kit)["graphics", "fov"], "120")
            menu.command(1, fov_idx, -1)
            self.assertEqual(pc_settings.load(kit)["graphics", "fov"], "119")

            # 62 keys (default, 60..120): index 36 ("95") is round(36 * 10000 / 61) == 5902
            menu.command(7, fov_idx, 5902)
            self.assertEqual(pc_settings.load(kit)["graphics", "fov"], "95")
            fov_row = menu.view()[3][fov_idx]
            self.assertEqual(fov_row[1], "95°")
            self.assertEqual(fov_row[3], ingame_menu.FLAG_MODIFIED)

            # Slide all the way left (0) resets to "default" ("Default")
            menu.command(7, fov_idx, 0)
            self.assertEqual(pc_settings.load(kit)["graphics", "fov"], "default")
            fov_row = menu.view()[3][fov_idx]
            self.assertEqual(fov_row[1], "Default")
            self.assertEqual(fov_row[3], 0)
            self.assertEqual(fov_row[4], 0)

    def test_native_binding_appends_mouse_and_cancels_capture(self):
        with tempfile.TemporaryDirectory() as folder:
            kit = Path(folder)
            controls = kit / "anyps5-input.ini"
            controls.write_text("LeftStickUp = KEY:W\nR2 = MOUSE:Left\n")
            menu = ingame_menu.Menu(kit, kit, (2560, 1440))

            def select(token):
                rows = menu.view()[3]
                row = next(i for i, r in enumerate(rows) if r[6] == token)
                return menu.command(1, row, 1)

            menu.command(6, 0, 0)
            menu.command(5, 4, 0)
            select("LeftStickUp")
            self.assertEqual(menu.view()[0], "PC SETTINGS - MOVE FORWARD")
            self.assertEqual(select("append"), 2)
            menu.command(4, 0, 4)
            self.assertEqual(controls_dialog.read(controls)["LeftStickUp"], ["KEY:W", "MOUSE:X1"])
            self.assertEqual(select("replace"), 2)
            menu.command(2, 0, 0)
            self.assertEqual(controls_dialog.read(controls)["LeftStickUp"], ["KEY:W", "MOUSE:X1"])
            self.assertEqual(controls_dialog.read(controls)["R2"], ["MOUSE:Left"])
            self.assertEqual(menu.command(2, 0, 0), 1)
            self.assertEqual(menu.command(2, 0, 0), 0)

    def test_prompts_setting_is_automatic_live_and_icons_are_bundled(self):
        with tempfile.TemporaryDirectory() as folder:
            kit = Path(folder)
            menu = ingame_menu.Menu(kit, kit, (3440, 1440))
            menu.command(6, 0, 0)
            menu.command(5, 3, 0)  # CONTROLS tab
            rows = menu.view()[3]
            prompts_row = next(r for r in rows if r[6] == "prompts")
            self.assertEqual(prompts_row[1], "Automatic")
            self.assertEqual(prompts_row[3], 0)  # live (no FLAG_RESTART), unmodified
            self.assertEqual(ingame_menu.HEADER.size, 48)
            self.assertEqual(ingame_menu.BYTES, 25424)

            prompts_idx = next(i for i, r in enumerate(rows) if r[6] == "prompts")
            menu.command(1, prompts_idx, 1)
            self.assertEqual(pc_settings.load(kit)["input", "prompts"], "keyboard")
            self.assertEqual(menu.view()[3][prompts_idx][1], "Keyboard and mouse")
            menu.command(1, prompts_idx, 1)
            self.assertEqual(pc_settings.load(kit)["input", "prompts"], "controller")
            self.assertEqual(menu.view()[3][prompts_idx][1], "Controller")

        icons_dir = Path(__file__).resolve().parent / "prompt_icons"
        self.assertTrue((icons_dir / "LICENSE-CC0-Kenney.txt").is_file())
        for name in ("keyboard_q.png", "keyboard_e.png", "keyboard_escape.png", "keyboard_space.png",
                     "keyboard_shift.png", "mouse_left.png", "mouse_right.png", "wasd.png", "mouse_move.png"):
            raw = (icons_dir / name).read_bytes()
            self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"), f"{name} is not a PNG")
            w, h = struct.unpack_from(">II", raw, 16)
            self.assertEqual((w, h), (128, 128), f"{name} unexpected dimensions {(w, h)}")

    def test_build_pak_keeps_font_dynamic_in_automatic_mode(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            controls = root / "controls.ini"
            controls.write_text("Cross = KEY:Space\n", encoding="utf-8")
            destination = root / "out.pak"
            values = pc_settings.load(root)
            self.assertEqual(values["input", "prompts"], "default")

            packed_entries = []
            def fake_pack(cmd, **kwargs):
                packed_root = Path(cmd[-2])
                packed_entries.extend(str(p.relative_to(packed_root).as_posix()) for p in packed_root.rglob("*") if p.is_file())
                Path(cmd[-1]).write_bytes(b"pak")

            with (patch.object(pc_settings.subprocess, "check_output", return_value=b"[SarosNativeFXAA DeviceProfile]\r\n"),
                  patch.object(pc_settings.subprocess, "run", side_effect=fake_pack) as pak_run):
                pc_settings.build_pak("repak.exe", "orig.pak", "profile.pak", destination, values, controls, True, (3440, 1440))
                self.assertEqual(pak_run.call_count, 1)
                self.assertNotIn(prompt_icons.ENTRY, packed_entries)
                self.assertEqual(packed_entries, [pc_settings.ENTRY])

    def test_resized_title_checks_every_other_byte(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(pc_display, "SIZE_WORDS", (7, 17)):
            title = Path(temp) / "Saros.exe"
            original = bytearray(32)
            for offset, value in zip(pc_display.SIZE_WORDS, pc_display.DEFAULT_SIZE):
                original[offset-3:offset] = bytes.fromhex("41c707")
                struct.pack_into("<I", original, offset, value)
            title.write_bytes(original)
            digest = hashlib.sha256(original).hexdigest()
            wide = (3440, 1440)
            self.assertFalse(pc_display.verified_title(title, wide, digest))
            self.assertTrue(pc_display.verified_title(title, wide, digest, resize=True))
            self.assertTrue(pc_display.verified_title(title, wide, digest))
            modified = title.read_bytes()[:-1] + b"!"
            title.write_bytes(modified)
            self.assertFalse(pc_display.verified_title(title, wide, digest, resize=True))
            self.assertEqual(title.read_bytes(), modified)

    def test_frame_limits_use_preset_clock_until_a_higher_rate_is_needed(self):
        for limit in ("default", "30", "90", "120"):
            self.assertIsNone(pc_settings.high_vblank(limit, (3440, 1440)))
        self.assertEqual(pc_settings.high_vblank("90", (1280, 720)), "90")
        self.assertEqual(pc_settings.high_vblank("165", (3440, 1440)), "165")
        self.assertEqual(pc_settings.high_vblank("0", (2560, 1440)), "360")

    def test_binding_edits_and_prompt_priority(self):
        with tempfile.TemporaryDirectory() as temp:
            controls = Path(temp) / "input.ini"
            text = "# player controls\r\nCross = KEY:E\r\nMouseSensitivity = 1\r\nCross = KEY:Q\r\n"
            controls.write_bytes(text.encode("utf-8-sig"))
            controls_dialog.write(controls, "Cross", ["MOUSE:X1", "KEY:F"])
            pc_settings.write_input(controls, {("input", "mouse_sensitivity"): "2"})
            actual = controls.read_bytes().decode("utf-8-sig")
            self.assertEqual(actual, "# player controls\r\nCross = MOUSE:X1\r\nCross = KEY:F\r\nMouseSensitivity = 2\r\n")
            self.assertEqual(prompt_icons.bindings(actual)[prompt_icons.BUTTONS["Cross"]], prompt_icons.MOUSE["X1"])
            controls_dialog.write(controls, "Cross", [])
            self.assertNotIn("Cross", controls_dialog.read(controls))

    def test_movement_tutorial_preserves_other_localized_strings_and_keys(self):
        header = bytes(16) + bytes([3]) + struct.pack("<q", 29) + b"keys"
        def entry(text, refs):
            raw = (text + chr(0)).encode("ascii")
            return struct.pack("<i", len(raw)) + raw + struct.pack("<I", refs)
        unchanged = entry("unrelated", 2)
        before = header + struct.pack("<I", 2) + unchanged + entry('Use <input action="Move"/>', 7)
        keys = prompt_icons.move_keys("LeftStickUp = KEY:I\nLeftStickLeft = KEY:J\nLeftStickDown = KEY:K\nLeftStickRight = KEY:L")
        after = prompt_icons.movement_tutorial(before, keys)
        self.assertTrue(after.startswith(header + struct.pack("<I", 2) + unchanged))
        self.assertIn(("Use [I] [J] [K] [L]" + chr(0)).encode("utf-16-le"), after)
        self.assertEqual(after[-4:], struct.pack("<I", 7))
        self.assertEqual(prompt_icons.movement_tutorial(after, keys), after)

    def test_profile_selection_with_older_installs_and_presets(self):
        runtime = {"performance_renderer_sha256": "available"}
        self.assertEqual(play.resolve_profile("auto", False, runtime), "performance")
        self.assertEqual(play.resolve_profile("auto", True, runtime), "classic")
        self.assertEqual(play.resolve_profile("auto", False, {}), "classic")
        for profile in ("performance", "fast", "reduced-detail"):
            self.assertEqual(play.resolve_profile(profile, False, runtime), profile)
            with self.assertRaises(ValueError):
                play.resolve_profile(profile, True, runtime)
            with self.assertRaises(ValueError):
                play.resolve_profile(profile, False, {})

    def test_framing_changes_only_the_title_in_each_manifest(self):
        for low in (False, True):
            old = guest.guest_manifest(low)
            corrected = guest.guest_manifest(low, updated_framing=True)
            self.assertEqual(old.keys(), corrected.keys())
            self.assertEqual([name for name in old if old[name] != corrected[name]], ["Saros.exe"])
        self.assertNotEqual(guest.FRAMED_EXE, guest.FRAMED_LOW_EXE)

    @unittest.skipUnless(os.getenv("SAROS_TEST_KIT") and os.getenv("ZARCHIVE_EXE"),
                         "requires the assembled Windows kit, Dokan and the ZArchive writer")
    def test_compressed_source_survives_remount(self):
        tools = Path(os.environ["SAROS_TEST_KIT"]) / "tools"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            game = root / "source/app0"
            for directory in play.DIRECTORIES:
                (game / directory).mkdir(parents=True)
            (game / "eboot.bin").write_bytes(b"test executable")
            (game / "sce_sys/param.json").write_text("{}")
            pak = play.PAKS / "test.pak"
            (game / play.PAKS).mkdir()
            data = bytes(range(256)) * 1024
            (game / pak).write_bytes(data)
            archive = root / "source.zar"
            subprocess.run([os.environ["ZARCHIVE_EXE"], game.parent, archive],
                           stdout=subprocess.DEVNULL, check=True)
            workspace = root / "prepared"
            app = workspace / "play/app0"
            workspace.mkdir()
            # Simulate a hard launcher exit as soon as the mount appears,
            # before the context manager can yield or run cleanup.
            crash = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from drop_in.archive_view import mounted_archive
is_junction = Path.is_junction
def crash_at_mount(path):
    if is_junction(path):
        os._exit(73)
    return False
Path.is_junction = crash_at_mount
with mounted_archive(*map(Path, sys.argv[2:])):
    sys.exit(1)
"""
            result = subprocess.run([sys.executable, "-I", "-B", "-c", crash,
                                     str(play.WINDOWS), archive, workspace, tools], timeout=75)
            self.assertEqual(result.returncode, 73)
            for _ in range(2):
                with play.mounted_archive(archive, workspace, tools) as mounted:
                    play.stage_assets(mounted, app, True, False)
                    self.assertTrue((app / pak).is_symlink())
                    with (app / pak).open("rb") as stream:
                        stream.seek(65530)
                        self.assertEqual(stream.read(32), data[65530:65562])
                self.assertFalse(os.path.lexists(workspace / "archive-view"))
            play.stage_assets(game, app, False, False)
            self.assertFalse((app / pak).is_symlink())
            self.assertTrue((app / pak).samefile(game / pak))

    def test_readonly_asset_replacement_preserves_originals(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            original, replacement, target = root / "old", root / "new", root / "staged"
            original.write_bytes(b"old")
            replacement.write_bytes(b"new")
            for path in (original, replacement):
                path.chmod(stat.S_IREAD)
            try:
                os.link(original, target)
                self.assertTrue(play.link_asset(replacement, target, allow_symlink=False))
                self.assertTrue(target.samefile(replacement))
                play.write_changed(target, b"private")
                self.assertEqual(target.read_bytes(), b"private")
                for path, expected in ((original, b"old"), (replacement, b"new")):
                    self.assertTrue(path.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY)
                    self.assertEqual(path.read_bytes(), expected)
                probe = root / "probe"
                os.link(original, probe)
                play.update_entry(probe)
                self.assertFalse(probe.exists())
                self.assertTrue(original.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY)
            finally:
                for path in (original, replacement):
                    path.chmod(stat.S_IWRITE)

    def test_cooked_dump_without_project_or_command_line(self):
        with tempfile.TemporaryDirectory() as temp:
            game = Path(temp) / "input"
            app = Path(temp) / "install/app0"
            for directory in play.DIRECTORIES:
                (game / directory).mkdir(parents=True)
            (game / "eboot.bin").write_bytes(b"local title")
            (game / "sce_sys/param.json").write_text("{}")
            pak = play.PAKS / "test.pak"
            (game / play.PAKS).mkdir()
            (game / pak).write_bytes(b"local data")
            self.assertEqual(play.discover(game / "eboot.bin"), game.resolve())
            play.stage_assets(game, app, True, True)
            self.assertTrue((app / pak).samefile(game / pak))
            self.assertEqual(json.loads((app / play.PROJECT).read_bytes()), {"FileVersion": 3})
            self.assertFalse((game / play.PROJECT).exists())
            self.assertIn("-ResX=1280 -ResY=720", (app / play.COMMAND_LINE).read_text())
            (game / play.PROJECT).write_text('{"FileVersion": 3, "Description": "original"}')
            (game / play.COMMAND_LINE).write_text("-ResX=740 -ResY=480 -Sound")
            play.stage_assets(game, app, True, False)
            self.assertTrue((app / play.PROJECT).samefile(game / play.PROJECT))
            cmd = (app / play.COMMAND_LINE).read_text()
            self.assertEqual(cmd.count("-ResX="), 1)
            self.assertIn("-ResX=2560 -ResY=1440", cmd)
            self.assertEqual((game / play.COMMAND_LINE).read_text(), "-ResX=740 -ResY=480 -Sound")

    def test_in_place_resume_and_replaced_input(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first, second, workspace = root / "first", root / "second", root / "workspace"
            for path in (first, second, workspace):
                path.mkdir()
            (first / "eboot.bin").write_bytes(b"first SELF")
            (second / "eboot.bin").write_bytes(b"unrelated source")
            self.assertTrue(play.record_source(first, first, workspace, True, False))
            stamp = workspace / "prepared.json"
            stamp.write_text("{}")
            self.assertTrue(play.record_source(first, first, workspace, False, False))
            self.assertTrue(stamp.is_file())
            with self.assertRaisesRegex(ValueError, "different game files"):
                play.record_source(second, second, workspace, False, False)
            self.assertTrue(stamp.is_file())
            (first / "eboot.bin").write_bytes(b"corrected SELF wrapper")
            self.assertTrue(play.record_source(first, first, workspace, False, True))
            self.assertFalse(stamp.exists())

    def test_equivalent_layout_and_changed_code(self):
        # Only a tiny load segment is needed to cover both initializer VAs.
        data = bytearray(4096)
        data[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<Q", data, 32, 64)
        struct.pack_into("<HH", data, 54, 56, 14)
        struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 2048, 0x20AEEE6, 0, 64, 64, 1)
        for offset, width in ((2048, 3840), (2081, 2160)):
            struct.pack_into("<3sI", data, offset, b"\x41\xc7\x07", width)
        identity = guest.segment_hash(data, guest.program_segments(data))
        with tempfile.TemporaryDirectory() as temp, patch.object(guest, "REFERENCE_SEGMENTS", identity):
            src, out = Path(temp) / "input", Path(temp) / "output"
            data[1500] = 1
            src.write_bytes(data)
            guest.native_title(src, out, low=True)
            self.assertEqual(struct.unpack_from("<I", out.read_bytes(), 2051)[0], 1280)
            data[2070] ^= 1
            src.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "Unrecognized"):
                guest.native_title(src, out)
            # Even an explicitly reported hash still has to pass the patch-site checks.
            data[2048] = 0
            src.write_bytes(data)
            with patch.object(guest, "REPORTED_ELF", hashlib.sha256(data).hexdigest()):
                with self.assertRaisesRegex(ValueError, "Unexpected display initializer"):
                    guest.native_title(src, out)

    def test_mismatched_relinker_result_is_never_installed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("prx", "sce_module"):
                (root / name).mkdir()
            elf, relinker, destination = root / "input.elf", root / "relinker", root / "play"
            elf.write_bytes(b"fixture")
            relinker.touch()
            args = ["recompile_guest", "--elf", str(elf), "--relinker", str(relinker),
                    "--modules", str(root), "--output", str(destination)]
            def relink(command, **kwargs):
                Path(command[-1]).write_bytes(b"different image")
            with patch.object(sys, "argv", args), patch.object(guest, "native_title"), \
                    patch.object(guest.subprocess, "run", side_effect=relink):
                with self.assertRaisesRegex(ValueError, "Saros.exe: got"):
                    guest.main()
            self.assertFalse(destination.exists())

    def _minimal_pe64(self, *, is_dll=False, size_words=None):
        image = bytearray(0x200)
        image[0:2] = b"MZ"
        struct.pack_into("<I", image, 0x3C, 0x80)
        image[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", image, 0x84, 0x8664)  # AMD64
        struct.pack_into("<H", image, 0x96, 0x2022 if is_dll else 0x0022)
        if size_words:
            (w_off, h_off), prefix, (w, h) = size_words
            image[w_off - len(prefix):w_off] = prefix
            struct.pack_into("<I", image, w_off, w)
            image[h_off - len(prefix):h_off] = prefix
            struct.pack_into("<I", image, h_off, h)
        return bytes(image)

    def test_variant_elf_and_relinker_outputs_succeed_with_allow_variant(self):
        # Variant ELF with 12 program headers and display initializers at different VAs (#4, #7, #9, #10, #12, #19).
        data = bytearray(4096)
        data[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<Q", data, 32, 64)
        struct.pack_into("<HH", data, 54, 56, 12)
        struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 2048, 0x2500000, 0, 128, 128, 1)
        prefix = bytes.fromhex("41c707")
        struct.pack_into("<3sI", data, 2060, prefix, 3840)
        struct.pack_into("<3sI", data, 2093, prefix, 2160)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("prx", "sce_module"):
                (root / name).mkdir()
            elf, relinker, destination = root / "variant.elf", root / "relinker", root / "play"
            manifest_out = root / "relink-manifest.json"
            elf.write_bytes(data)
            relinker.touch()

            pe_exe = self._minimal_pe64(size_words=((0x120, 0x141), prefix, (2560, 1440)))
            pe_dll = self._minimal_pe64(is_dll=True)

            def fake_relink(command, **kwargs):
                patched_elf = Path(command[-2]).read_bytes()
                self.assertEqual(struct.unpack_from("<I", patched_elf, 2063)[0], 2560)
                self.assertEqual(struct.unpack_from("<I", patched_elf, 2096)[0], 1440)
                out_exe = Path(command[-1])
                out_exe.write_bytes(pe_exe)
                (out_exe.parent / "prx").mkdir(exist_ok=True)
                (out_exe.parent / "prx" / "mod.guest.prx").write_bytes(pe_dll)

            args = ["recompile_guest", "--elf", str(elf), "--relinker", str(relinker),
                    "--modules", str(root), "--output", str(destination),
                    "--allow-variant", "--manifest-out", str(manifest_out)]
            with patch.object(sys, "argv", args), patch.object(guest.subprocess, "run", side_effect=fake_relink):
                guest.main()
            self.assertTrue((destination / "Saros.exe").is_file())
            manifest = json.loads(manifest_out.read_text(encoding="utf-8"))
            self.assertFalse(manifest["is_reference"])
            self.assertEqual(manifest["size_words"]["offsets"], [0x120, 0x141])
            self.assertEqual(manifest["size_words"]["base_size"], [2560, 1440])
            # Verify variant Saros.exe can be resized and reverified via pc_display.verified_title.
            sw = manifest["size_words"]
            exe_path = destination / "Saros.exe"
            self.assertTrue(pc_display.verified_title(
                exe_path, (3440, 1440), manifest["files"]["Saros.exe"], resize=True,
                size_words=tuple(sw["offsets"]), size_prefix=bytes.fromhex(sw["prefix"]),
                base_size=tuple(sw["base_size"])))
            self.assertTrue(pc_display.verified_title(
                exe_path, (3440, 1440), manifest["files"]["Saros.exe"],
                size_words=tuple(sw["offsets"]), size_prefix=bytes.fromhex(sw["prefix"]),
                base_size=tuple(sw["base_size"])))

    def test_variant_relinker_rejects_corrupt_non_pe_output(self):
        data = bytearray(4096)
        data[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<Q", data, 32, 64)
        struct.pack_into("<HH", data, 54, 56, 4)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("prx", "sce_module"):
                (root / name).mkdir()
            elf, relinker, destination = root / "variant.elf", root / "relinker", root / "play"
            elf.write_bytes(data)
            relinker.touch()
            def bad_relink(command, **kwargs):
                Path(command[-1]).write_bytes(b"not a pe")
            args = ["recompile_guest", "--elf", str(elf), "--relinker", str(relinker),
                    "--modules", str(root), "--output", str(destination), "--allow-variant"]
            with patch.object(sys, "argv", args), patch.object(guest.subprocess, "run", side_effect=bad_relink):
                with self.assertRaisesRegex(ValueError, "valid x86-64 Saros.exe"):
                    guest.main()
            self.assertFalse(destination.exists())

    def test_variant_display_and_performance_profile_configs(self):
        import build_display_profile
        from experiments.interpolation import build_performance_profile

        sample_profiles = (
            "[DeviceProfiles]\r\n+DeviceProfileNameAndTypes=PS5,PS5\r\n\r\n"
            "[PS5 DeviceProfile]\r\n+CVars=r.SetRes=3840x2160f\r\n+CVars=r.Example=1\r\n"
        ).encode("utf-8")
        sample_engine = b"[Engine.GameEngine]\r\nFoo=Bar\r\n"
        with self.assertRaisesRegex(ValueError, "Unrecognized local"):
            build_display_profile.configure(build_display_profile.PROFILES, sample_profiles)
        patched_profiles = build_display_profile.configure(
            build_display_profile.PROFILES, sample_profiles, allow_variant=True)
        self.assertIn(b"+CVars=r.SetRes=2560x1440f", patched_profiles)
        self.assertIn(b"+CVars=r.Example=1", patched_profiles)
        patched_engine = build_display_profile.configure(
            build_display_profile.ENGINE, sample_engine, allow_variant=True)
        self.assertIn(b"[SystemSettings]", patched_engine)
        self.assertIn(b"r.SetRes=2560x1440f", patched_engine)

        with self.assertRaisesRegex(ValueError, "Expected the display profile"):
            build_performance_profile.configure(patched_profiles, "selectable")
        perf = build_performance_profile.native_profile(
            build_performance_profile.configure(patched_profiles, "selectable", allow_variant=True),
            reduced=False)
        self.assertIn(b"[SarosNativeFXAA DeviceProfile]", perf)
        self.assertIn(b"+CVars=r.Nanite.MaxPixelsPerEdge=4", perf)

    def test_cutscenes_do_not_seek_intros_and_language_setting_maps_env(self):
        env_30 = json.loads((play.WINDOWS / "30fps-environment.json").read_text(encoding="utf-8"))
        self.assertNotIn("APS5_SAROS_SEEK_INTROS", env_30)
        self.assertEqual(env_30.get("APS5_AVPLAYER_EOS_REWIND"), "1")

        with tempfile.TemporaryDirectory() as folder:
            cfg = Path(folder)
            values = pc_settings.load(cfg)
            self.assertEqual(values["display", "language"], "default")
            self.assertNotIn("ANYPS5_LANGUAGE", pc_settings.applied(values, "env"))
            values["display", "language"] = "2"
            pc_settings.save(cfg, values)
            reloaded = pc_settings.load(cfg)
            self.assertEqual(reloaded["display", "language"], "2")
            self.assertEqual(pc_settings.applied(reloaded, "env")["ANYPS5_LANGUAGE"], "2")

    def test_supported_versions_and_recomplauncher_manifest_consistency(self):
        self.assertIn("01.000.000", play.SUPPORTED_VERSIONS)
        self.assertIn("01.005.002", play.SUPPORTED_VERSIONS)
        manifest_path = play.WINDOWS.parent / "recomplauncher.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["format"], 1)
        self.assertEqual(manifest["repo"], "portingpete/Saros-Recomp")
        self.assertEqual(manifest["inputs"][0]["id"], "game")
        self.assertEqual(manifest["inputs"][0]["check"]["ids"], ["PPSA07631"])
        self.assertIn("--recomp-launcher", manifest["prepare"]["args"])
        self.assertIn("--prepare-only", manifest["prepare"]["args"])
        self.assertIn("--game={input:game}", manifest["prepare"]["args"])
        self.assertIn("{data}/play/_sd", manifest["saves"])
        # Verify every setting value in recomplauncher.json is accepted by pc_settings or play.
        options = {(o.section, o.key): o for o in pc_settings.OPTIONS}
        for setting in manifest["settings"]:
            target = setting.get("in", "main")
            for choice in setting["choices"]:
                for full_key, val in choice["set"].items():
                    section, key = full_key.split("/", 1)
                    if target == "settings":
                        self.assertIn((section, key), options, f"Unknown setting {full_key}")
                        self.assertIn(val, options[section, key].choices, f"Unknown value {val} for {full_key}")

    def test_recomplauncher_wrong_input_and_already_built_protocol(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            workspace = root / "recompdata"
            workspace.mkdir()
            (workspace / "display.ini").write_text("[display]\nmode = windowed\n", encoding="utf-8")
            bad_game = root / "wrong_game"
            (bad_game / "sce_sys").mkdir(parents=True)
            (bad_game / "eboot.bin").write_bytes(b"fake")
            (bad_game / "sce_sys" / "param.json").write_text(
                json.dumps({"titleId": "PPSA99999", "contentVersion": "01.000.000"}), encoding="utf-8")
            env = dict(os.environ, RECOMPLAUNCHER="1", RECOMPLAUNCHER_DATA=str(workspace))
            proc = subprocess.run(
                [sys.executable, "-I", "-B", str(play.HERE / "play.py"),
                 "--prepare-only", "--recomp-launcher", f"--game={bad_game}", "--workspace", str(workspace)],
                env=env, capture_output=True, text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("wrong-input game ", proc.stdout)
            self.assertIn("PPSA99999", proc.stdout)

    def test_01005002_launch_gates_01000_hooks_and_recomplauncher_already_built(self):
        import io
        import types
        import run_milestone

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            game = root / "PPSA07631_01005002"
            for directory in play.DIRECTORIES:
                (game / directory).mkdir(parents=True)
            (game / "eboot.bin").write_bytes(b"\x7fELF" + b"\0" * 60)
            (game / "sce_sys" / "param.json").write_text(
                json.dumps({"titleId": "PPSA07631", "contentVersion": "01.005.002"}), encoding="utf-8")
            paks_dir = game / play.PAKS
            paks_dir.mkdir(parents=True, exist_ok=True)
            for name in ("global.utoc", "pakchunk0-ps5.pak", "pakchunk0-ps5.ucas"):
                (paks_dir / name).write_bytes(b"pakdata")

            kit = root / "kit"
            (kit / "runtime" / "libs").mkdir(parents=True)
            (kit / "runtime" / "performance").mkdir(parents=True)
            runtime_files = {
                "kyty_gpu.prx": "a" * 64, "libSceAgcDriver.prx": "b" * 64,
                "libSceVideoOut.prx": "c" * 64, "libkernel.prx": "d" * 64, "libc.prx": "e" * 64,
            }
            manifest_path = kit / "runtime" / "manifest.json"
            manifest_path.write_text(json.dumps({
                "files": runtime_files,
                "performance_renderer_sha256": "f" * 64,
                "guest_framing": "late-frame-pointer",
            }), encoding="utf-8")

            workspace = root / "recompdata"
            workspace.mkdir()
            (workspace / "settings.ini").write_text("[display]\nlanguage = 2\n", encoding="utf-8")

            def fake_prepare_guest(g, play_dir, ws, low, uf, size, **kw):
                play_dir.mkdir(parents=True, exist_ok=True)
                exe = play_dir / "Saros.exe"
                exe.write_bytes(self._minimal_pe64())
                return {
                    "is_reference": False,
                    "elf_sha256": "0" * 64,
                    "files": {"Saros.exe": play.digest(exe)},
                    "size_words": None,
                }

            def fake_build_display(repak, src, dest, **kw):
                dest.write_bytes(b"display")

            def fake_build_perf(repak, src, dest, mode, **kw):
                dest.write_bytes(b"perf")

            def fake_install_host(play_dir, host_files, opt):
                (play_dir / "libs").mkdir(parents=True, exist_ok=True)
                for n in host_files:
                    (play_dir / "libs" / n).write_bytes(b"lib")

            captured_launch = {}
            def fake_launch(play_dir, profile, **kw):
                captured_launch.update(kw)
                captured_launch["play_dir"] = play_dir
                return 0

            args = types.SimpleNamespace(
                game=game, game_option=None, preset="1440p120", display=None, profile="performance",
                aim=None, in_place=False, workspace=workspace, prepare_only=True, check=False,
                recomp_launcher=True,
            )
            env_patch = {"RECOMPLAUNCHER": "1", "RECOMPLAUNCHER_DATA": str(workspace),
                         "RECOMPLAUNCHER_MODE": "bigpicture", "RECOMPLAUNCHER_PAD": "playstation"}
            with (patch.dict(os.environ, env_patch, clear=False),
                  patch.object(play, "KIT", kit),
                  patch.object(play, "prepare_guest", side_effect=fake_prepare_guest) as prep_mock,
                  patch.object(play.build_display_profile, "build", side_effect=fake_build_display),
                  patch.object(play.build_performance_profile, "build", side_effect=fake_build_perf),
                  patch.object(play, "install_host", side_effect=fake_install_host),
                  patch.object(play.pc_settings, "build_pak"),
                  patch.object(play, "launch", side_effect=fake_launch),
                  patch.object(play.pc_display, "display_size", return_value=(2560, 1440))):
                # First prepare-only run builds everything and prints progress 1 Ready to play.
                buf1 = io.StringIO()
                with patch.object(sys, "stdout", buf1):
                    self.assertEqual(play.run(args), 0)
                self.assertIn("progress 1 Ready to play", buf1.getvalue())
                self.assertEqual(prep_mock.call_count, 1)
                self.assertFalse((workspace / "play" / "assets" / "pipelines" / "PPSA07631_01.000.000.kpm").exists())

                # Second prepare-only run is already up to date -> prints progress 1 Already built without relinking.
                buf2 = io.StringIO()
                with patch.object(sys, "stdout", buf2):
                    self.assertEqual(play.run(args), 0)
                self.assertIn("progress 1 Already built", buf2.getvalue())
                self.assertEqual(prep_mock.call_count, 1)

                # Launch run verifies 01.005.002 hook gating + Big Picture borderless + pad controller + language=2 + {data}/cache!
                args.prepare_only = False
                self.assertEqual(play.run(args), 0)
                self.assertEqual(captured_launch["display_mode"], "borderless")
                self.assertTrue(captured_launch["disable_native_1440p"])
                env_out = captured_launch["env_overrides"]
                self.assertEqual(env_out["ANYPS5_LANGUAGE"], "2")
                self.assertEqual(env_out["ANYPS5_MOUSE_PAD"], "0")  # RECOMPLAUNCHER_PAD=playstation default
                self.assertNotIn("SAROS_NATIVE_UI", env_out)
                self.assertNotIn("SAROS_DIRECT_MOUSE", env_out)
                self.assertNotIn("SAROS_MENU_CURSOR", env_out)
                self.assertIn(str(workspace / "cache"), env_out["ANYPS5_SHADER_CACHE_DIR"])
                self.assertIn(str(workspace / "cache"), env_out["__GL_SHADER_DISK_CACHE_PATH"])
                self.assertEqual(env_out["__GL_SHADER_DISK_CACHE_SIZE"], "4294967296")

            # Verify run_milestone preserves user-provided ANYPS5_LANGUAGE from os.environ when not overridden.
            seen_env = {}
            def fake_run_sub(cmd, cwd=None, env=None, **kw):
                seen_env.update(env)
                return types.SimpleNamespace(returncode=0)
            with (patch.dict(os.environ, {"ANYPS5_LANGUAGE": "4", "ANYPS5_OTHER": "ignored"}, clear=False),
                  patch.object(run_milestone.subprocess, "run", side_effect=fake_run_sub)):
                run_milestone.launch(workspace / "play", "native-fxaa", display_mode="borderless")
            self.assertEqual(seen_env.get("ANYPS5_LANGUAGE"), "4")
            self.assertNotIn("ANYPS5_OTHER", seen_env)


if __name__ == "__main__":
    unittest.main()
