#!/usr/bin/env python3
"""Tests de herramientas de captura de pantalla y control del ratón."""

from __future__ import annotations

import base64
import http.client
import io
import os
import random
import socket
import sys
import tempfile
import time
import types
import unittest
import wave
from pathlib import Path
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QTWEBENGINE_DISABLE_SANDBOX", "1")
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--disable-gpu --no-sandbox")

SCRIPT_DIR = Path(__file__).parent.resolve()
sys.path.insert(0, str(SCRIPT_DIR))

import computer_tools  # noqa: E402
import hercules  # noqa: E402
import hercules_qt  # noqa: E402


class ToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.workspace = Path(self.temp_dir.name).resolve()
        self.workspace_patch = patch.object(hercules, "WORKSPACE_DIR", self.workspace)
        self.workspace_patch.start()
        self.addCleanup(self.workspace_patch.stop)
        (self.workspace / "sample.txt").write_text("alpha\nbeta alpha\n", encoding="utf-8")

    def test_registry_includes_every_tool_and_correct_risk(self) -> None:
        expected_risks = {
            "read_file": hercules.RiskLevel.SAFE,
            "read_binary_file": hercules.RiskLevel.SAFE,
            "read_binary_hex": hercules.RiskLevel.SAFE,
            "read_media_file": hercules.RiskLevel.SAFE,
            "list_directory": hercules.RiskLevel.SAFE,
            "search_files": hercules.RiskLevel.SAFE,
            "get_current_time": hercules.RiskLevel.SAFE,
            "take_screenshot": hercules.RiskLevel.SAFE,
            "mouse_click": hercules.RiskLevel.SAFE,
            "mouse_move": hercules.RiskLevel.SAFE,
            "keyboard_type_text": hercules.RiskLevel.SAFE,
            "keyboard_press_keys": hercules.RiskLevel.SAFE,
            "write_file": hercules.RiskLevel.SAFE,
            "create_file": hercules.RiskLevel.SAFE,
            "edit_file": hercules.RiskLevel.SAFE,
            "search_in_files": hercules.RiskLevel.SAFE,
            "execute_command": hercules.RiskLevel.CRITICAL,
            "delete_file": hercules.RiskLevel.SAFE,
            "spawn_parallel_task": hercules.RiskLevel.SAFE,
            "wait_parallel_task": hercules.RiskLevel.SAFE,
            "run_http_server": hercules.RiskLevel.SAFE,
            "browser_navigate": hercules.RiskLevel.SAFE,
            "browser_fetch": hercules.RiskLevel.SAFE,
            "browser_snapshot": hercules.RiskLevel.SAFE,
            "browser_console": hercules.RiskLevel.SAFE,
            "browser_click": hercules.RiskLevel.SAFE,
            "browser_fill": hercules.RiskLevel.SAFE,
            "browser_scroll": hercules.RiskLevel.SAFE,
            "browser_press_key": hercules.RiskLevel.SAFE,
            "browser_screenshot": hercules.RiskLevel.SAFE,
            "browser_back": hercules.RiskLevel.SAFE,
            "browser_forward": hercules.RiskLevel.SAFE,
            "browser_reload": hercules.RiskLevel.SAFE,
        }
        registry = hercules.ToolsRegistry()
        dashboard = types.SimpleNamespace(core=hercules, tools=registry)
        with patch.object(hercules_qt, "BrowserToolBridge", return_value=Mock()):
            hercules_qt.QtDashboard._register_browser_tools(dashboard)
        tools = {tool.name: tool for tool in registry.all()}

        self.assertEqual(set(tools), set(expected_risks))
        for name, expected_risk in expected_risks.items():
            with self.subTest(tool=name):
                self.assertEqual(tools[name].risk, expected_risk)
                self.assertTrue(callable(tools[name].runner))
        self.assertEqual(
            tools["run_http_server"].parameters["properties"],
            {},
        )
        self.assertFalse(
            tools["run_http_server"].parameters["additionalProperties"]
        )

    def test_tools_ini_filters_announcements_and_denies_disabled_execution(self) -> None:
        tools_config = self.workspace / "tools.ini"
        tools_config.write_text(
            "[tools]\nread_file = false\n",
            encoding="utf-8",
        )
        registry = hercules.ToolsRegistry(str(tools_config))

        self.assertIsNone(registry.get("read_file"))
        self.assertNotIn("read_file", [tool.name for tool in registry.all()])
        self.assertNotIn(
            "read_file",
            [
                item["function"]["name"]
                for item in registry.to_openai_tools()
            ],
        )

        agent = hercules.Agent.__new__(hercules.Agent)
        agent.db = Mock()
        agent.db.get_task.return_value = None
        agent.tools = registry
        agent._log = Mock()
        result = agent._execute_tool_call(
            1,
            hercules.ToolCall("call-1", "read_file", {"path": "sample.txt"}),
        )
        self.assertFalse(result.success)
        self.assertIn("DENEGADO", result.output)
        self.assertIn("perfil 'global'", result.output)

    def test_tools_ini_rejects_invalid_boolean_values(self) -> None:
        tools_config = self.workspace / "tools.ini"
        tools_config.write_text("[tools]\nread_file = enabled\n", encoding="utf-8")

        with self.assertRaisesRegex(ValueError, "Valor inválido"):
            hercules.ToolsRegistry(str(tools_config))

    def test_tool_profiles_override_global_and_inherit_unlisted_tools(self) -> None:
        tools_config = self.workspace / "tools.ini"
        tools_config.write_text(
            "[global]\n"
            "read_file = true\n"
            "write_file = false\n\n"
            "[creador_web]\n"
            "read_file = false\n",
            encoding="utf-8",
        )
        registry = hercules.ToolsRegistry(str(tools_config))

        self.assertEqual(registry.profiles(), ["global", "creador_web"])
        self.assertTrue(registry.is_enabled("read_file", "global"))
        self.assertFalse(registry.is_enabled("read_file", "creador_web"))
        self.assertFalse(registry.is_enabled("write_file", "creador_web"))
        self.assertNotIn(
            "read_file",
            [
                item["function"]["name"]
                for item in registry.to_openai_tools(profile="creador_web")
            ],
        )

        agent = hercules.Agent.__new__(hercules.Agent)
        agent.db = Mock()
        agent.db.get_task.return_value = types.SimpleNamespace(
            tool_profile="creador_web"
        )
        agent.tools = registry
        agent._log = Mock()
        result = agent._execute_tool_call(
            1,
            hercules.ToolCall("call-2", "read_file", {"path": "sample.txt"}),
        )
        self.assertFalse(result.success)
        self.assertIn("creador_web", result.output)

    def test_tool_profile_prompts_are_loaded_separately_from_boolean_overrides(self) -> None:
        tools_config = self.workspace / "tools.ini"
        tools_config.write_text(
            "[global]\n"
            "read_file = true\n"
            "system_prompt = Instrucción común\n\n"
            "[creador web javascript]\n"
            "read_file = false\n"
            "system_prompt = Debes realizar la tarea creando una aplicación web en javascript\n",
            encoding="utf-8",
        )

        registry = hercules.ToolsRegistry(str(tools_config))

        self.assertEqual(
            registry.additional_system_prompt("creador web javascript"),
            "Instrucción común\n\n"
            "Debes realizar la tarea creando una aplicación web en javascript",
        )
        self.assertEqual(
            registry.additional_system_prompt("global"), "Instrucción común"
        )
        self.assertEqual(registry.profiles(), ["global", "creador web javascript"])

    def test_desktop_tools_warn_against_integrated_browser_usage(self) -> None:
        default_prompt = hercules.Config.DEFAULTS["Agent"]["system_prompt"]
        self.assertIn("navegador integrado", default_prompt)
        self.assertIn("browser_*", default_prompt)

        tools = {
            tool.name: tool
            for tool in hercules.ToolsRegistry().all()
            if tool.name in {
                "take_screenshot",
                "mouse_click",
                "mouse_move",
                "keyboard_type_text",
                "keyboard_press_keys",
            }
        }

        for name, tool in tools.items():
            with self.subTest(tool=name):
                self.assertIn("navegador integrado", tool.description)
                self.assertIn("browser_*", tool.description)

    def test_workspace_http_server_is_shared_until_its_last_task_finishes(self) -> None:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        with patch.object(hercules.WorkspaceHTTPServer, "PORT", port):
            server = hercules.WorkspaceHTTPServer(self.workspace)
            self.addCleanup(server.release_task, 1)
            self.addCleanup(server.release_task, 2)
            self.addCleanup(server.release_task, 3)
            self.assertTrue(server.start_for_task(1))

            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            connection.request("GET", "/sample.txt")
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(
                response.read().replace(b"\r\n", b"\n"),
                b"alpha\nbeta alpha\n",
            )
            connection.close()

            self.assertFalse(server.start_for_task(1))
            self.assertFalse(server.start_for_task(2, root_task_id=1))
            server.release_task(2)
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            connection.request("GET", "/sample.txt")
            self.assertEqual(connection.getresponse().status, 200)
            connection.close()

            self.assertFalse(server.start_for_task(3, root_task_id=1))
            server.release_task(1)
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            connection.request("GET", "/sample.txt")
            self.assertEqual(connection.getresponse().status, 200)
            connection.close()

            server.release_task(3)
            with self.assertRaises(OSError):
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                try:
                    connection.request("GET", "/sample.txt")
                    connection.getresponse()
                finally:
                    connection.close()

    def test_read_file(self) -> None:
        self.assertEqual(hercules.tool_read_file({"path": "sample.txt"}), "alpha\nbeta alpha\n")
        self.assertIn("no existe", hercules.tool_read_file({"path": "missing.txt"}))
        self.assertEqual(
            hercules.tool_read_file({"path": "sample.txt", "offset": 6, "length": 4}),
            "beta\n... [truncado; siguiente offset: 10 puntos de código]",
        )
        self.assertEqual(
            hercules.tool_read_file({"path": "sample.txt", "length": 0}),
            "",
        )
        self.assertIn(
            "offset",
            hercules.tool_read_file({"path": "sample.txt", "offset": -1}),
        )

    def test_read_file_offset_counts_decoded_unicode_characters(self) -> None:
        (self.workspace / "unicode.txt").write_text("Aé😀B", encoding="utf-8")

        self.assertEqual(
            hercules.tool_read_file(
                {"path": "unicode.txt", "offset": 2, "length": 2}
            ),
            "😀B",
        )
        self.assertEqual(
            hercules.tool_read_file(
                {"path": "unicode.txt", "offset": 3, "length": 1}
            ),
            "B",
        )

    def test_read_binary_file_returns_base64(self) -> None:
        (self.workspace / "sample.bin").write_bytes(b"\x00\xffbinary")
        result = hercules.tool_read_binary_file({"path": "sample.bin"})
        self.assertEqual(
            result, "Base64 (8 bytes desde offset 0): AP9iaW5hcnk="
        )
        result = hercules.tool_read_binary_file(
            {"path": "sample.bin", "offset": 2, "length": 4}
        )
        self.assertEqual(
            result,
            "Base64 (4 bytes desde offset 2): YmluYQ=="
            "\n... [más datos; siguiente offset: 6 bytes]",
        )
        self.assertEqual(
            hercules.tool_read_binary_file(
                {"path": "sample.bin", "offset": 2, "length": 0}
            ),
            "Base64 (0 bytes desde offset 2): ",
        )
        self.assertIn("no existe", hercules.tool_read_binary_file({"path": "missing.bin"}))

    def test_read_binary_hex_supports_offset_and_length(self) -> None:
        (self.workspace / "sample.bin").write_bytes(b"\x00ABCD\xff")
        result = hercules.tool_read_binary_hex(
            {"path": "sample.bin", "offset": 1, "length": 4}
        )
        self.assertEqual(
            result,
            "00000001  41 42 43 44                                      |ABCD|"
            "\n... [más datos; siguiente offset: 5 bytes]",
        )
        self.assertEqual(
            hercules.tool_read_binary_hex({"path": "sample.bin", "offset": 7, "length": 8}),
            "(sin datos en el rango solicitado)",
        )
        self.assertIn("no puede superar", hercules.tool_read_binary_hex({"path": "sample.bin", "length": 4097}))

    def test_read_media_file_attaches_optimized_image(self) -> None:
        from PIL import Image

        image_path = self.workspace / "sample.png"
        pixels = random.Random(42).randbytes(1800 * 1800 * 3)
        Image.frombytes("RGB", (1800, 1800), pixels).save(image_path)

        result = hercules.tool_read_media_file({"path": str(image_path)})

        self.assertIn("1800x1800", result.output)
        self.assertEqual(len(result.images), 1)
        description, data_uri = result.images[0]
        self.assertEqual(description, "Imagen: sample.png")
        self.assertTrue(data_uri.startswith("data:image/jpeg;base64,"))
        image_bytes = base64.b64decode(data_uri.split(",", 1)[1])
        self.assertLessEqual(len(image_bytes), 1024 * 1024)
        with Image.open(io.BytesIO(image_bytes)) as attached:
            self.assertEqual(attached.format, "JPEG")
            self.assertLessEqual(max(attached.size), 1536)

    def test_read_media_file_reports_wav_metadata_without_attaching_audio(self) -> None:
        audio_path = self.workspace / "sample.wav"
        with wave.open(str(audio_path), "wb") as audio_file:
            audio_file.setnchannels(1)
            audio_file.setsampwidth(2)
            audio_file.setframerate(8000)
            audio_file.writeframes(b"\0\0" * 8000)

        result = hercules.tool_read_media_file({"path": str(audio_path)})

        self.assertIn("00:00:01.000", result.output)
        self.assertIn("8000 Hz", result.output)
        self.assertIn("no se transcribió ni se adjuntó", result.output)
        self.assertEqual(result.images, [])

    def test_read_media_file_samples_video_frames_and_attaches_them(self) -> None:
        import cv2
        import numpy as np

        class Capture:
            def __init__(self) -> None:
                self.frame_index = 0
                self.seeks = []
                self.released = False

            def isOpened(self):
                return True

            def get(self, prop):
                if prop == cv2.CAP_PROP_FRAME_COUNT:
                    return 9
                if prop == cv2.CAP_PROP_FPS:
                    return 2
                return 0

            def set(self, _prop, value):
                self.frame_index = int(value)
                self.seeks.append(self.frame_index)
                return True

            def read(self):
                return True, np.full((16, 16, 3), self.frame_index, dtype=np.uint8)

            def release(self):
                self.released = True

        capture = Capture()
        video_path = self.workspace / "sample.mp4"
        video_path.write_bytes(b"mock video")
        with patch.object(cv2, "VideoCapture", return_value=capture):
            result = hercules.tool_read_media_file(
                {"path": str(video_path), "max_frames": 3}
            )

        self.assertIn("3 fotogramas representativos", result.output)
        self.assertEqual(capture.seeks, [0, 4, 8])
        self.assertTrue(capture.released)
        self.assertEqual(len(result.images), 3)
        self.assertIn("00:00:02.000", result.images[1][0])
        message = hercules._media_images_message(result.images)
        self.assertEqual(
            sum(part.get("type") == "image_url" for part in message["content"]),
            3,
        )

    def test_list_directory(self) -> None:
        listing = hercules.tool_list_directory({"path": "."})
        self.assertIn("sample.txt", listing)
        self.assertIn("no existe", hercules.tool_list_directory({"path": "missing"}))

    def test_search_files(self) -> None:
        self.assertIn("sample.txt", hercules.tool_search_files({"pattern": "*.txt"}))
        self.assertIn("obligatorio", hercules.tool_search_files({"pattern": ""}))

    def test_screenshot_data_uri_requires_workspace_png_and_valid_signature(self) -> None:
        screenshot = self.workspace / "screen.png"
        screenshot.write_bytes(bytes.fromhex("89504e470d0a1a0a") + b"image-data")
        output = f"Captura de pantalla guardada en: {screenshot} (10x20)"

        with patch.object(hercules, "WORKSPACE_DIR", self.workspace):
            data_uri = hercules._screenshot_data_uri(output)

        self.assertIsNotNone(data_uri)
        self.assertTrue(data_uri.startswith("data:image/png;base64,"))
        image_message = hercules._image_message(data_uri)
        self.assertEqual(image_message["content"][1]["type"], "image_url")
        redacted = hercules._redact_image_payloads(image_message)
        self.assertEqual(
            redacted["content"][1]["image_url"]["url"],
            "data:image/[contenido omitido del log]",
        )
        self.assertIsNone(hercules._screenshot_data_uri("screenshot"))

    def test_browser_screenshot_is_attached_as_image_payload(self) -> None:
        screenshot = self.workspace / "browser.png"
        image_bytes = bytes.fromhex("89504e470d0a1a0a") + b"browser-image"
        screenshot.write_bytes(image_bytes)
        registry = hercules.ToolsRegistry()
        registry.register(
            hercules.ToolDefinition(
                name="browser_screenshot",
                description="Captura el navegador.",
                risk=hercules.RiskLevel.SAFE,
                parameters={"type": "object", "properties": {}},
                runner=lambda _arguments: (
                    f"Captura de pantalla guardada en: {screenshot} (10x20)"
                ),
            )
        )
        agent = hercules.Agent(Mock(), Mock(), registry, Mock(), Mock())
        agent.db.get_task.return_value = None

        with patch.object(agent, "_log"):
            result = agent._execute_tool_call(
                1, hercules.ToolCall("call-1", "browser_screenshot", {})
            )

        self.assertTrue(result.success)
        self.assertEqual(
            base64.b64decode(result.image_data.split(",", 1)[1]), image_bytes
        )

    def test_media_tool_attachments_are_forwarded_to_the_model(self) -> None:
        registry = hercules.ToolsRegistry()
        media_images = [
            ("Fotograma 1 en 00:00:00.000", "data:image/jpeg;base64,ZmFrZQ=="),
            ("Fotograma 2 en 00:00:01.000", "data:image/jpeg;base64,ZmFrZQ=="),
        ]
        registry.register(
            hercules.ToolDefinition(
                name="read_media_file",
                description="Lee medios.",
                risk=hercules.RiskLevel.SAFE,
                parameters={"type": "object", "properties": {}},
                runner=lambda _arguments: hercules.ToolMediaOutput(
                    "Vídeo adjuntado como 2 fotogramas.", media_images
                ),
            )
        )
        agent = hercules.Agent(Mock(), Mock(), registry, Mock(), Mock())
        agent.db.get_task.return_value = None

        with patch.object(agent, "_log"):
            result = agent._execute_tool_call(
                1, hercules.ToolCall("call-media", "read_media_file", {})
            )

        self.assertTrue(result.success)
        message = hercules._media_images_message(result.media_images)
        self.assertEqual(
            [
                part["image_url"]["url"]
                for part in message["content"]
                if part.get("type") == "image_url"
            ],
            [image_data for _, image_data in media_images],
        )

    def test_oversized_screenshot_is_compressed_under_four_megabytes(self) -> None:
        from PIL import Image

        screenshot = self.workspace / "large.png"
        rng = random.Random(42)
        pixels = rng.randbytes(1800 * 1800 * 3)
        Image.frombytes("RGB", (1800, 1800), pixels).save(screenshot, format="PNG")
        self.assertGreater(screenshot.stat().st_size, 4 * 1024 * 1024)
        output = f"Captura de pantalla guardada en: {screenshot} (1800x1800)"

        with patch.object(hercules, "WORKSPACE_DIR", self.workspace):
            data_uri = hercules._screenshot_data_uri(output)

        self.assertIsNotNone(data_uri)
        self.assertTrue(data_uri.startswith("data:image/jpeg;base64,"))
        encoded_image = data_uri.split(",", 1)[1]
        image_bytes = base64.b64decode(encoded_image)
        self.assertLessEqual(len(image_bytes), 4 * 1024 * 1024)

    def test_get_current_time_returns_iso_timestamp(self) -> None:
        timestamp = hercules.tool_get_current_time({})
        self.assertEqual(len(timestamp), 19)
        self.assertEqual(timestamp[4], "-")
        self.assertEqual(timestamp[10], "T")

    def test_screenshot_saves_png_to_requested_path(self) -> None:
        image = Mock(width=1920, height=1080)
        pyautogui = Mock(screenshot=Mock(return_value=image))
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "nested" / "screen.png"
            with patch.object(computer_tools, "_get_pyautogui", return_value=pyautogui):
                result = computer_tools.take_screenshot(str(output_path))

        pyautogui.screenshot.assert_called_once_with()
        image.save.assert_called_once_with(str(output_path.resolve()), format="PNG")
        self.assertIn(str(output_path.resolve()), result)
        self.assertIn("1920x1080", result)

    def test_mouse_click_forwards_coordinates_and_options(self) -> None:
        pyautogui = Mock()
        with patch.object(computer_tools, "_get_pyautogui", return_value=pyautogui):
            result = computer_tools.mouse_click(12, 34, button="right", clicks=2)

        pyautogui.click.assert_called_once_with(x=12, y=34, clicks=2, button="right")
        self.assertIn("(12, 34)", result)

    def test_mouse_move_forwards_coordinates_and_duration(self) -> None:
        pyautogui = Mock()
        with patch.object(computer_tools, "_get_pyautogui", return_value=pyautogui):
            result = computer_tools.mouse_move(56, 78, duration=0.5)

        pyautogui.moveTo.assert_called_once_with(x=56, y=78, duration=0.5)
        self.assertIn("(56, 78)", result)

    def test_invalid_mouse_arguments_are_rejected(self) -> None:
        with patch.object(computer_tools, "_get_pyautogui") as get_pyautogui:
            with self.assertRaises(ValueError):
                computer_tools.mouse_click(1, 2, button="auxiliary")
            with self.assertRaises(ValueError):
                computer_tools.mouse_click(1, 2, clicks=0)
            with self.assertRaises(ValueError):
                computer_tools.mouse_move(1, 2, duration=-1)
        get_pyautogui.assert_not_called()

    def test_keyboard_type_text_forwards_text_and_interval(self) -> None:
        pyautogui = Mock()
        with patch.object(computer_tools, "_get_pyautogui", return_value=pyautogui):
            result = computer_tools.keyboard_type_text("hola", interval=0.1)

        pyautogui.write.assert_called_once_with("hola", interval=0.1)
        self.assertIn("4 caracteres", result)

    def test_keyboard_press_keys_supports_single_key_and_combinations(self) -> None:
        pyautogui = Mock()
        with patch.object(computer_tools, "_get_pyautogui", return_value=pyautogui):
            self.assertIn("enter", computer_tools.keyboard_press_keys(["enter"]))
            self.assertIn("ctrl + s", computer_tools.keyboard_press_keys(["ctrl", "s"]))

        pyautogui.press.assert_called_once_with("enter")
        pyautogui.hotkey.assert_called_once_with("ctrl", "s")

    def test_invalid_keyboard_arguments_are_rejected(self) -> None:
        with patch.object(computer_tools, "_get_pyautogui") as get_pyautogui:
            with self.assertRaises(ValueError):
                computer_tools.keyboard_type_text(123)
            with self.assertRaises(ValueError):
                computer_tools.keyboard_type_text("text", interval=-1)
            with self.assertRaises(ValueError):
                computer_tools.keyboard_press_keys([])
            with self.assertRaises(ValueError):
                computer_tools.keyboard_press_keys(["ctrl", ""])
        get_pyautogui.assert_not_called()

    def test_write_file(self) -> None:
        result = hercules.tool_write_file({"path": "nested/out.txt", "content": "written"})
        self.assertIn("OK: escrito 7 caracteres", result)
        self.assertEqual((self.workspace / "nested" / "out.txt").read_text(encoding="utf-8"), "written")

    def test_text_file_writers_normalize_all_line_endings_to_lf(self) -> None:
        content = "one\r\ntwo\rthree\n"
        expected = b"one\ntwo\nthree\n"

        hercules.tool_write_file({"path": "write-eol.txt", "content": content})
        hercules.tool_create_file({"path": "create-eol.txt", "content": content})
        (self.workspace / "edit-eol.txt").write_bytes(b"old\r\nkeep\rline\n")
        hercules.tool_edit_file(
            {
                "path": "edit-eol.txt",
                "old_text": "old\r\nkeep",
                "new_text": "new\r\nkeep",
            }
        )

        self.assertEqual((self.workspace / "write-eol.txt").read_bytes(), expected)
        self.assertEqual((self.workspace / "create-eol.txt").read_bytes(), expected)
        self.assertEqual(
            (self.workspace / "edit-eol.txt").read_bytes(),
            b"new\nkeep\nline\n",
        )

    def test_create_file(self) -> None:
        result = hercules.tool_create_file({"path": "new.txt", "content": "created"})
        self.assertIn("OK: creado 7 caracteres", result)
        self.assertEqual((self.workspace / "new.txt").read_text(encoding="utf-8"), "created")
        self.assertIn("ya existe", hercules.tool_create_file({"path": "new.txt", "content": "again"}))

    def test_edit_file(self) -> None:
        result = hercules.tool_edit_file({"path": "sample.txt", "old_text": "beta", "new_text": "gamma"})
        self.assertIn("OK: editado", result)
        self.assertEqual((self.workspace / "sample.txt").read_text(encoding="utf-8"), "alpha\ngamma alpha\n")
        self.assertIn("0", hercules.tool_edit_file({"path": "sample.txt", "old_text": "missing", "new_text": "x"}))

    def test_search_in_files(self) -> None:
        result = hercules.tool_search_in_files({"query": "alpha", "file_pattern": "*.txt"})
        self.assertIn("sample.txt:1: alpha", result)
        self.assertIn("sample.txt:2: beta alpha", result)
        self.assertIn("obligatorio", hercules.tool_search_in_files({"query": ""}))

    def test_search_in_files_truncates_returned_lines_to_512_characters(self) -> None:
        long_line = "needle" + ("x" * 600)
        (self.workspace / "long.txt").write_text(long_line, encoding="utf-8")

        result = hercules.tool_search_in_files(
            {"query": "needle", "path": str(self.workspace), "file_pattern": "long.txt"}
        )

        self.assertLessEqual(len(result.splitlines()[0]), 512)
        self.assertTrue(result.startswith("long.txt:1: needle"))

    def test_search_in_files_centers_truncated_lines_on_match(self) -> None:
        long_line = ("a" * 3000) + "needle" + ("z" * 1000)
        (self.workspace / "long.txt").write_text(long_line, encoding="utf-8")

        result = hercules.tool_search_in_files(
            {"query": "needle", "path": str(self.workspace), "file_pattern": "long.txt"}
        )

        self.assertLessEqual(len(result), 512)
        self.assertIn("needle", result)
        self.assertRegex(result, r"a{10}needlez{10}")
        self.assertIn("...", result)

    def test_file_search_truncation_marker_requires_more_than_200_matches(self) -> None:
        for index in range(200):
            (self.workspace / f"match_{index:03}.txt").touch()
        exactly_200 = hercules.tool_search_files({"pattern": "match_*.txt"})
        self.assertEqual(len(exactly_200.splitlines()), 200)
        self.assertNotIn("truncado", exactly_200)

        (self.workspace / "match_200.txt").touch()
        more_than_200 = hercules.tool_search_files({"pattern": "match_*.txt"})
        self.assertEqual(len(more_than_200.splitlines()), 201)
        self.assertIn("truncado, más de 200", more_than_200)

    def test_search_in_files_truncation_marker_requires_more_than_64_matches(self) -> None:
        matches_file = self.workspace / "matches.txt"
        matches_file.write_text("needle\n" * 64, encoding="utf-8")
        exactly_64 = hercules.tool_search_in_files(
            {"query": "needle", "path": str(self.workspace), "file_pattern": "matches.txt"}
        )
        self.assertEqual(len(exactly_64.splitlines()), 64)
        self.assertNotIn("truncado", exactly_64)

        with matches_file.open("a", encoding="utf-8", newline="") as file:
            file.write("needle\n")
        more_than_64 = hercules.tool_search_in_files(
            {"query": "needle", "path": str(self.workspace), "file_pattern": "matches.txt"}
        )
        self.assertEqual(len(more_than_64.splitlines()), 65)
        self.assertIn("truncado, más de 64", more_than_64)

    def test_execute_command(self) -> None:
        proc = Mock(returncode=0)
        proc.communicate.return_value = ("command output", "")
        with patch.object(hercules.subprocess, "Popen", return_value=proc) as popen:
            result = hercules.tool_execute_command({"command": "echo test"})
        self.assertEqual(result, "command output")
        self.assertEqual(popen.call_args.kwargs["cwd"], str(self.workspace))
        self.assertIn("obligatorio", hercules.tool_execute_command({"command": ""}))
        with patch.object(hercules.subprocess, "Popen") as popen:
            blocked = hercules.tool_execute_command({"command": "shutdown /s"})
        self.assertIn("bloqueado", blocked)
        popen.assert_not_called()

    def test_llm_http_read_timeout_raises_llm_error(self) -> None:
        import socket
        import threading

        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(2)
        self.addCleanup(server.close)
        connections = []
        self.addCleanup(lambda: [connection.close() for connection in connections])
        llm = hercules.LLMConnector(
            mode="http",
            base_url=f"http://127.0.0.1:{server.getsockname()[1]}/v1",
            timeout=1,
            retries=1,
        )

        def accept_requests() -> None:
            for _ in range(llm.retries + 1):
                try:
                    connection, _ = server.accept()
                except OSError:
                    return
                connections.append(connection)

        threading.Thread(
            target=accept_requests, daemon=True
        ).start()
        with self.assertRaises(hercules.LLMError) as ctx:
            llm.chat([{"role": "user", "content": "x"}])
        self.assertIn("Timeout", str(ctx.exception))

    def test_execute_command_timeout_kills_process_tree(self) -> None:
        with patch.object(hercules, "COMMAND_TIMEOUT", 1.0):
            started = time.monotonic()
            result = hercules.tool_execute_command(
                {"command": f'"{sys.executable}" -c "import time; time.sleep(15)"'}
            )
        self.assertLess(time.monotonic() - started, 8)
        self.assertIn("timeout (1s)", result)

    def test_delete_file(self) -> None:
        (self.workspace / "remove.txt").write_text("remove", encoding="utf-8")
        result = hercules.tool_delete_file({"path": "remove.txt"})
        self.assertIn("OK: eliminado", result)
        self.assertFalse((self.workspace / "remove.txt").exists())
        self.assertIn("no existe", hercules.tool_delete_file({"path": "remove.txt"}))

    def test_hercules_tool_adapters_forward_arguments(self) -> None:
        with patch.object(hercules.computer_tools, "take_screenshot", return_value="screenshot") as shot:
            self.assertEqual(hercules.tool_take_screenshot({"path": "out.png"}), "screenshot")
            shot.assert_called_once_with(self.workspace / "out.png", workspace_dir=self.workspace)

            shot.reset_mock()
            self.assertEqual(hercules.tool_take_screenshot({}), "screenshot")
            shot.assert_called_once_with(None, workspace_dir=self.workspace)

            shot.reset_mock()
            outside_path = Path(self.temp_dir.name).parent / "outside.png"
            result = hercules.tool_take_screenshot({"path": str(outside_path)})
            self.assertIn("fuera del workspace", result)
            shot.assert_not_called()

        with patch.object(hercules.computer_tools, "mouse_click", return_value="clicked") as click:
            self.assertEqual(hercules.tool_mouse_click({"x": 2, "y": 3}), "clicked")
            click.assert_called_once_with(x=2, y=3, button="left", clicks=1)

        with patch.object(hercules.computer_tools, "mouse_move", return_value="moved") as move:
            self.assertEqual(hercules.tool_mouse_move({"x": 4, "y": 5}), "moved")
            move.assert_called_once_with(x=4, y=5, duration=0.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
