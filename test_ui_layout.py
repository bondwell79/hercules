"""Headless Qt dashboard layout and JavaScript smoke tests."""

import configparser
import io
import json
import os
import tempfile
import threading
import types
import unittest
from unittest.mock import MagicMock, Mock, patch
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QTWEBENGINE_DISABLE_SANDBOX", "1")
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--disable-gpu --no-sandbox")

import hercules
from hercules_qt import BrowserToolBridge, QtDashboard, SettingsDialog, _is_within_workspace
from PySide6.QtCore import QEvent, QEventLoop, QTimer, QUrl, Qt
from PySide6.QtGui import QColor, QKeyEvent
from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineSettings
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QSplitter,
    QTabWidget,
)


class _EmptyDatabase:
    def delete_tasks_by_status(self, _statuses):
        return 0

    def list_tasks(self, _statuses):
        return []

    def get_task(self, _task_id):
        return None


class QtDashboardLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.workspace_dir = tempfile.TemporaryDirectory()
        workspace = Path(self.workspace_dir.name)
        tools_config = workspace / "tools.ini"
        tools_config.write_text(
            "[global]\nread_file = true\n\n[creador_web]\nread_file = false\n",
            encoding="utf-8",
        )
        self.core = types.SimpleNamespace(
            CONFIG=hercules.CONFIG,
            CONFIG_PATH=hercules.CONFIG_PATH,
            ToolDefinition=hercules.ToolDefinition,
            RiskLevel=hercules.RiskLevel,
            WORKSPACE_DIR=workspace,
            SCRIPT_DIR=hercules.SCRIPT_DIR,
            VERSION=hercules.VERSION,
            LLM_MODE=hercules.LLM_MODE,
            LLM_MODEL=hercules.LLM_MODEL,
            LLM_BASE_URL=hercules.LLM_BASE_URL,
            TaskStatus=hercules.TaskStatus,
            EventType=hercules.EventType,
            EVENT_LABELS=hercules.EVENT_LABELS,
            Database=_EmptyDatabase,
            ToolsRegistry=lambda: types.SimpleNamespace(
                profiles=lambda: ["global", "creador_web"]
            ),
            LLMConnector=lambda: object(),
            PermissionManager=lambda _queue: object(),
            Agent=lambda *_args: types.SimpleNamespace(
                parallel=types.SimpleNamespace(
                    cancel_all=lambda: None, wait_all=lambda _timeout=None: True
                )
            ),
            TaskOrchestrator=lambda *_args, **_kwargs: object(),
        )
        self.window = QtDashboard(self.core)

    def test_prompt_panel_lists_configured_tool_profiles(self):
        self.assertEqual(
            [
                self.window.tool_profile_combo.itemText(index)
                for index in range(self.window.tool_profile_combo.count())
            ],
            ["global", "creador_web"],
        )
        self.assertEqual(self.window.tool_profile_combo.currentText(), "global")

    def tearDown(self):
        self.window.close()
        self.workspace_dir.cleanup()

    def _wait_for_browser_page(self, page_path, ready_script):
        page_url = QUrl.fromLocalFile(str(page_path))
        loop = QEventLoop()
        timeout = QTimer()
        timeout.setSingleShot(True)
        timeout.timeout.connect(loop.quit)
        ready = []

        def on_loaded(success):
            if not success or self.window.web_view.url() != page_url:
                return
            self.window.web_view.page().runJavaScript(
                ready_script,
                lambda result: (ready.append(result), loop.quit()) if result else None,
            )

        self.window.web_view.loadFinished.connect(on_loaded)
        timeout.start(15000)
        self.window.web_view.setUrl(page_url)
        loop.exec()
        self.window.web_view.loadFinished.disconnect(on_loaded)
        self.assertEqual(ready, [True])

    def test_file_mutations_do_not_show_files_in_browser(self):
        self.assertFalse(hasattr(self.window, "_show_changed_file"))

        source_path = Path(hercules.__file__)
        source = source_path.read_text(encoding="utf-8")
        self.assertNotIn('"type": "show_file"', source)
        self.assertNotIn(
            'tc.name in {"create_file", "edit_file", "write_file"}',
            source,
        )
        for tool_name in ("create_file", "write_file", "edit_file"):
            self.assertIn(tool_name, source)

    def test_dashboard_uses_requested_two_column_layout(self):
        columns = self.window.centralWidget()
        self.assertIsInstance(columns, QSplitter)
        left, right = columns.widget(0), columns.widget(1)
        self.assertIsInstance(left, QSplitter)

        self.assertEqual(
            [left.widget(i).title() for i in range(left.count())],
            [
                "Nueva instrucción para el agente",
                "Tareas",
                "Historial de tarea",
            ],
        )
        self.assertEqual(right.title(), "Terminal y navegador")
        self.assertIsInstance(self.window.workspace_tabs, QTabWidget)
        self.assertEqual(
            [
                self.window.workspace_tabs.tabText(i)
                for i in range(self.window.workspace_tabs.count())
            ],
            ["Terminal de sistema", "Navegador web"],
        )
        self.assertEqual(
            self.window.web_view.url(),
            QUrl("https://bondwell79.github.io/hercules/welcome.html"),
        )
        self.assertIsInstance(self.window.terminal_view, QPlainTextEdit)
        self.assertTrue(self.window.terminal_view.isReadOnly())
        self.assertTrue(
            self.window.web_view.settings().testAttribute(
                QWebEngineSettings.WebAttribute.JavascriptEnabled
            )
        )

    def test_browser_tools_are_registered_without_replacing_existing_tools(self):
        self.assertIsNone(self.window._browser_tool_bridge)

        class Registry:
            def __init__(self):
                self.tools = {}

            def register(self, tool):
                self.tools[tool.name] = tool

        registry = Registry()
        existing_tool = object()
        registry.tools["read_file"] = existing_tool
        self.window.tools = registry
        self.window._register_browser_tools()

        expected = {
            "browser_navigate", "browser_fetch", "browser_snapshot", "browser_click", "browser_fill",
            "browser_scroll", "browser_press_key", "browser_screenshot", "browser_back",
            "browser_forward", "browser_reload", "browser_console",
        }
        self.assertEqual(set(registry.tools) - {"read_file"}, expected)
        self.assertIs(registry.tools["read_file"], existing_tool)
        self.assertIsNotNone(self.window._browser_tool_bridge)
        for name in expected:
            self.assertEqual(registry.tools[name].risk, hercules.RiskLevel.SAFE)
        self.assertIn("code", registry.tools["browser_console"].parameters["properties"])
        self.assertEqual(registry.tools["browser_console"].parameters["required"], [])
        self.assertEqual(registry.tools["browser_fetch"].parameters["required"], [])
        self.assertEqual(
            set(registry.tools["browser_fetch"].parameters["properties"]),
            {"url", "path", "offset"},
        )

    def test_browser_fetch_captures_current_html_and_saves_full_content(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        callbacks = []
        content = "<html>" + ("x" * 50_010) + "</html>"
        with patch.object(
            self.window.web_view.page(),
            "runJavaScript",
            side_effect=lambda script, callback: callbacks.append((script, callback)),
        ):
            bridge._execute(("fetch", {"path": "captures/page.html"}, completed, response))

        self.assertIn("outerHTML", callbacks[0][0])
        callbacks[0][1](content)

        saved = self.window.workspace / "captures" / "page.html"
        self.assertTrue(completed.is_set())
        self.assertEqual(saved.read_text(encoding="utf-8"), content)
        self.assertIn(content[:50_000], response["result"])
        self.assertNotIn(content[50_000:], response["result"])
        self.assertIn(
            "HTML truncado a 50000 puntos de código. Siguiente offset: 50000.",
            response["result"],
        )

    def test_browser_fetch_applies_offset_to_current_html(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        callbacks = []
        with patch.object(
            self.window.web_view.page(),
            "runJavaScript",
            side_effect=lambda script, callback: callbacks.append((script, callback)),
        ):
            bridge._execute(("fetch", {"offset": 3}, completed, response))

        self.assertIn("count < 3", callbacks[0][0])
        self.assertIn("codePointAt(start) > 0xFFFF ? 2 : 1", callbacks[0][0])
        callbacks[0][1]("3456789")

        self.assertTrue(completed.is_set())
        self.assertIn("Fragmento HTML desde offset 3", response["result"])
        self.assertIn("3456789", response["result"])
        self.assertNotIn("012", response["result"])

    def test_browser_fetch_truncation_reports_next_source_offset(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        callbacks = []
        with patch.object(
            self.window.web_view.page(),
            "runJavaScript",
            side_effect=lambda script, callback: callbacks.append(callback),
        ):
            bridge._execute(("fetch", {"offset": 12}, completed, response))

        callbacks[0]("😀" + ("x" * 50_000))

        self.assertTrue(completed.is_set())
        self.assertIn("Fragmento HTML desde offset 12", response["result"])
        self.assertIn("Siguiente offset: 50012", response["result"])

    def test_browser_fetch_rejects_negative_offset(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        bridge._execute(("fetch", {"offset": -1}, completed, response))

        self.assertTrue(completed.is_set())
        self.assertIn("offset debe ser un entero no negativo", response["result"])

    def test_browser_fetch_rejects_output_path_outside_workspace(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        callbacks = []
        with patch.object(
            self.window.web_view.page(),
            "runJavaScript",
            side_effect=lambda script, callback: callbacks.append(callback),
        ):
            bridge._execute(("fetch", {"path": "..\\outside.html"}, completed, response))
        callbacks[0]("<html></html>")

        self.assertTrue(completed.is_set())
        self.assertIn("dentro del workspace", response["result"])

    def test_browser_fetch_downloads_url_and_saves_raw_response(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        raw_content = b"<html>caf\xc3\xa9</html>"
        page = MagicMock()
        page.__enter__.return_value = page
        page.read.return_value = raw_content
        page.headers.get_content_charset.return_value = "utf-8"

        with patch("hercules_qt.urllib.request.urlopen", return_value=page) as urlopen:
            bridge._execute((
                "fetch",
                {
                    "url": "https://example.test/page",
                    "path": "raw.html",
                    "offset": 6,
                },
                completed,
                response,
            ))
            self.assertTrue(completed.wait(2))

        urlopen.assert_called_once()
        self.assertEqual(page.read.call_count, 1)
        self.assertEqual(
            (self.window.workspace / "raw.html").read_bytes(),
            raw_content,
        )
        self.assertIn("café</html>", response["result"])
        self.assertNotIn("<html>", response["result"])

    def test_browser_fetch_applies_offset_when_streaming_url_without_file(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}

        class Response(io.BytesIO):
            def __init__(self, content):
                super().__init__(content)
                self.headers = Mock()
                self.headers.get_content_charset.return_value = "utf-8"

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                self.close()

        page = Response("A😀BC".encode("utf-8"))
        with patch("hercules_qt.urllib.request.urlopen", return_value=page):
            bridge._execute((
                "fetch",
                {"url": "https://example.test/page", "offset": 2},
                completed,
                response,
            ))
            self.assertTrue(completed.wait(2))

        self.assertIn("Fragmento HTML desde offset 2", response["result"])
        self.assertIn("BC", response["result"])
        self.assertNotIn("A😀", response["result"])

    def test_browser_snapshot_assigns_interactive_refs(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        callbacks = []
        with patch.object(
            self.window.web_view.page(), "runJavaScript",
            side_effect=lambda script, callback: callbacks.append((script, callback)),
        ):
            bridge._execute(("snapshot", {}, completed, response))
        self.assertEqual(len(callbacks), 1)
        script = callbacks[0][0]
        self.assertIn("data-hercules-ref", script)
        self.assertIn("const ref = 'e'", script)
        callbacks[0][1]({
            "url": "https://example.test", "title": "Example", "text": "Contenido",
            "controls": [
                {"ref": "e1", "details": "button", "label": "Enviar"},
                {"ref": "e2", "details": "input text", "label": "Correo"},
            ],
        })
        self.assertTrue(completed.is_set())
        self.assertIn("@e1 button Enviar", response["result"])
        self.assertIn("@e2 input text Correo", response["result"])
        self.assertEqual(bridge._active_refs, {"e1", "e2"})

    def test_browser_console_returns_and_clears_captured_messages(self):
        page = self.window.web_view.page()
        page.javaScriptConsoleMessage(
            QWebEnginePage.JavaScriptConsoleMessageLevel.ErrorMessageLevel,
            "falló la aplicación",
            12,
            "https://example.test/app.js",
        )
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        bridge._execute(("console", {}, completed, response))

        self.assertTrue(completed.is_set())
        self.assertIn(
            "[ERROR] https://example.test/app.js:12: falló la aplicación",
            response["result"],
        )
        self.assertEqual(page.take_console_messages(), [])

    def test_browser_console_reports_when_no_messages_are_pending(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        bridge._execute(("console", {}, completed, response))

        self.assertTrue(completed.is_set())
        self.assertEqual(response["result"], "No hay mensajes de consola pendientes.")

    def test_browser_console_executes_code_on_loopback_page(self):
        bridge = BrowserToolBridge(self.window)
        executed = []
        page = types.SimpleNamespace(
            url=lambda: QUrl("http://127.0.0.1:8000/"),
            take_console_messages=lambda: [],
            runJavaScript=lambda code, callback: (
                executed.append(code),
                callback({"title": "demo"}),
            ),
        )
        bridge.dashboard = types.SimpleNamespace(
            workspace_tabs=types.SimpleNamespace(indexOf=lambda _widget: -1),
            web_view=types.SimpleNamespace(
                page=lambda: page,
                parentWidget=lambda: object(),
            ),
        )
        completed = threading.Event()
        response = {}

        bridge._execute(("console", {"code": "document.title"}, completed, response))

        self.assertTrue(completed.is_set())
        self.assertEqual(executed, ["document.title"])
        self.assertEqual(response["result"], 'Resultado JavaScript: {"title": "demo"}')

    def test_browser_console_rejects_code_on_non_loopback_page(self):
        bridge = BrowserToolBridge(self.window)
        executed = []
        page = types.SimpleNamespace(
            url=lambda: QUrl("https://example.test/"),
            take_console_messages=lambda: [],
            runJavaScript=lambda code, callback: executed.append(code),
        )
        bridge.dashboard = types.SimpleNamespace(
            workspace_tabs=types.SimpleNamespace(indexOf=lambda _widget: -1),
            web_view=types.SimpleNamespace(
                page=lambda: page,
                parentWidget=lambda: object(),
            ),
        )
        completed = threading.Event()
        response = {}

        bridge._execute(("console", {"code": "document.title"}, completed, response))

        self.assertTrue(completed.is_set())
        self.assertEqual(executed, [])
        self.assertIn("127.0.0.1", response["result"])

    def test_browser_snapshot_parses_serialized_javascript_result(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        callbacks = []
        with patch.object(
            self.window.web_view.page(), "runJavaScript",
            side_effect=lambda script, callback: callbacks.append((script, callback)),
        ):
            bridge._execute(("snapshot", {}, completed, response))
        self.assertIn("JSON.stringify", callbacks[0][0])
        callbacks[0][1](
            '{"url":"https://example.test","title":"Example",'
            '"text":"Contenido","controls":[]}'
        )
        self.assertTrue(completed.is_set())
        self.assertIn("URL: https://example.test", response["result"])
        self.assertIn("Título: Example", response["result"])
        self.assertIn("Contenido", response["result"])

    def test_browser_click_and_fill_accept_snapshot_refs(self):
        bridge = BrowserToolBridge(self.window)
        bridge._active_refs = {"e1", "e2"}
        for action, arguments, expected in (
            ("click", {"ref": "@e1"}, '[data-hercules-ref="e1"]'),
            ("fill", {"ref": "e2", "text": "hola"}, '[data-hercules-ref="e2"]'),
        ):
            with self.subTest(action=action):
                bridge._active_refs = {"e1", "e2"}
                callbacks = []
                completed = threading.Event()
                response = {}
                with patch.object(
                    self.window.web_view.page(), "runJavaScript",
                    side_effect=lambda script, callback: callbacks.append((script, callback)),
                ):
                    bridge._interact(action, arguments, completed, response)
                self.assertIn("data-hercules-ref=", callbacks[0][0])
                self.assertIn(action and arguments["ref"].lstrip("@"), callbacks[0][0])
                if action == "click":
                    self.assertIn("getBoundingClientRect()", callbacks[0][0])
                    self.assertNotIn(".click()", callbacks[0][0])
                    with (
                        patch.object(self.window.web_view, "width", return_value=100),
                        patch.object(self.window.web_view, "height", return_value=100),
                    ):
                        callbacks[0][1](
                            '{"x":10,"y":20,"width":100,"height":100,"tag":"button"}'
                        )
                        self.app.processEvents()
                else:
                    callbacks[0][1]("OK: control (@e1)")
                self.assertTrue(completed.is_set())
                self.assertEqual(bridge._active_refs, set())

    def test_browser_mouse_tools_dispatch_click_and_scroll_in_webengine(self):
        self.window.resize(1000, 800)
        self.window.show()
        page_path = Path(self.workspace_dir.name) / "mouse-tools.html"
        page_path.write_text(
            "<button id='target' style='position:absolute;left:20px;top:20px'>Click</button>"
            "<div style='height:3000px'></div>"
            "<script>"
            "window.mouseEvents=[];"
            "for (const type of ['pointerdown','mousedown','mouseup','click'])"
            "document.addEventListener(type,e=>window.mouseEvents.push("
            "{type:e.type,trusted:e.isTrusted,target:e.target.id}));"
            "</script>",
            encoding="utf-8",
        )
        self._wait_for_browser_page(
            page_path,
            "Boolean(window.mouseEvents && document.getElementById('target'))",
        )
        page = self.window.web_view.page()

        def wait_for_tool(completed):
            wait_loop = QEventLoop()
            poll = QTimer()
            poll.timeout.connect(
                lambda: wait_loop.quit() if completed.is_set() else None
            )
            poll.start(1)
            timeout = QTimer()
            timeout.setSingleShot(True)
            timeout.timeout.connect(wait_loop.quit)
            timeout.start(5000)
            wait_loop.exec()
            poll.stop()
            self.assertTrue(completed.is_set())

        def evaluate(script):
            values = []
            eval_loop = QEventLoop()
            eval_timer = QTimer()
            eval_timer.setSingleShot(True)
            eval_timer.timeout.connect(eval_loop.quit)
            page.runJavaScript(
                script, lambda value: (values.append(value), eval_loop.quit())
            )
            eval_timer.start(5000)
            eval_loop.exec()
            self.assertEqual(len(values), 1)
            return values[0]

        bridge = BrowserToolBridge(self.window)
        self.window.workspace_tabs.setCurrentIndex(0)
        completed = threading.Event()
        response = {}
        bridge._execute(("click", {"selector": "#target"}, completed, response))
        wait_for_tool(completed)
        self.assertEqual(
            self.window.workspace_tabs.currentIndex(),
            self.window.workspace_tabs.indexOf(self.window.web_view.parentWidget()),
        )
        self.assertTrue(response["result"].startswith("OK: button"))
        mouse_events = json.loads(evaluate("JSON.stringify(window.mouseEvents)"))
        self.assertEqual(
            [event["type"] for event in mouse_events],
            ["pointerdown", "mousedown", "mouseup", "click"],
        )
        self.assertTrue(all(event["trusted"] for event in mouse_events))
        self.assertTrue(all(event["target"] == "target" for event in mouse_events))

        completed = threading.Event()
        response = {}
        bridge._execute(
            ("scroll", {"direction": "down", "amount": 400}, completed, response)
        )
        wait_for_tool(completed)
        self.assertIn("posición vertical: 400", response["result"])
        self.assertEqual(evaluate("window.scrollY"), 400)

    def test_browser_ref_must_be_current_and_css_selector_stays_supported(self):
        bridge = BrowserToolBridge(self.window)
        with self.assertRaisesRegex(ValueError, "caducada"):
            bridge._interact("click", {"ref": "e9"}, threading.Event(), {})
        callbacks = []
        with patch.object(
            self.window.web_view.page(), "runJavaScript",
            side_effect=lambda script, callback: callbacks.append((script, callback)),
        ):
            bridge._interact("click", {"selector": "#submit"}, threading.Event(), {})
        self.assertIn('document.querySelector("#submit")', callbacks[0][0])

    def test_browser_tool_execution_selects_browser_tab(self):
        bridge = BrowserToolBridge(self.window)
        browser_index = self.window.workspace_tabs.indexOf(
            self.window.web_view.parentWidget()
        )
        self.window.workspace_tabs.setCurrentIndex(0)
        completed = threading.Event()
        response = {}

        bridge._execute(("back", {}, completed, response))

        self.assertEqual(self.window.workspace_tabs.currentIndex(), browser_index)
        self.assertTrue(completed.is_set())
        self.assertIn("back", response["result"])

    def test_browser_scroll_moves_page_by_requested_amount(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        callbacks = []

        with patch.object(
            self.window.web_view.page(), "runJavaScript",
            side_effect=lambda script, callback: callbacks.append((script, callback)),
        ) as run_js:
            bridge._execute(
                ("scroll", {"direction": "down", "amount": 450}, completed, response)
            )

        self.assertEqual(len(callbacks), 1)
        self.assertIn("window.scrollBy(0, 450)", callbacks[0][0])
        callbacks[0][1](900)
        run_js.assert_called_once()
        self.assertTrue(completed.is_set())
        self.assertEqual(
            response["result"],
            "Página desplazada hacia abajo 450 px; posición vertical: 900 px",
        )

    def test_browser_scroll_rejects_invalid_direction_and_amount(self):
        bridge = BrowserToolBridge(self.window)
        with self.assertRaisesRegex(ValueError, "direction"):
            bridge._scroll({"direction": "left"}, threading.Event(), {})
        with self.assertRaisesRegex(ValueError, "amount"):
            bridge._scroll(
                {"direction": "up", "amount": -1}, threading.Event(), {}
            )

    def test_browser_press_key_sends_native_qt_key_events(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}

        with (
            patch.object(self.window.web_view, "setFocus") as set_focus,
            patch("hercules_qt.QApplication.sendEvent") as send_event,
            patch.object(self.window.web_view.page(), "runJavaScript") as run_js,
        ):
            bridge._interact(
                "press_key", {"key": "[ArrowDown]"}, completed, response
            )
            self.app.processEvents()

        set_focus.assert_called_once_with(Qt.FocusReason.OtherFocusReason)
        run_js.assert_not_called()
        self.assertEqual(send_event.call_count, 2)
        self.assertTrue(
            all(
                call.args[0] == self.window.web_view.focusProxy()
                for call in send_event.call_args_list
            )
        )
        events = [call.args[1] for call in send_event.call_args_list]
        self.assertTrue(all(isinstance(event, QKeyEvent) for event in events))
        self.assertEqual(
            [event.type() for event in events],
            [QEvent.Type.KeyPress, QEvent.Type.KeyRelease],
        )
        self.assertTrue(all(event.key() == Qt.Key.Key_Down for event in events))
        self.assertTrue(all(event.text() == "" for event in events))
        self.assertTrue(completed.is_set())
        self.assertEqual(response["result"], "Tecla enviada: ArrowDown")

    def test_browser_press_key_reaches_focused_page_element(self):
        self.window.show()
        self.window.workspace_tabs.setCurrentIndex(
            self.window.workspace_tabs.indexOf(self.window.web_view.parentWidget())
        )
        page_path = Path(self.workspace_dir.name) / "key-input.html"
        page_path.write_text(
            "<input id='target'><script>"
            "window.keyEvents = [];"
            "const input = document.getElementById('target');"
            "input.addEventListener('keydown', e => window.keyEvents.push(e.key));"
            "input.focus();"
            "</script>",
            encoding="utf-8",
        )
        self._wait_for_browser_page(page_path, "Boolean(window.keyEvents)")
        self.assertEqual(self.window.web_view.url(), QUrl.fromLocalFile(str(page_path)))

        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}
        bridge._execute(("press_key", {"key": "x"}, completed, response))

        loop = QEventLoop()
        result = []
        timer = QTimer()
        timer.setSingleShot(True)
        timer.timeout.connect(loop.quit)
        script = (
            "JSON.stringify({active: document.activeElement.id, "
            "value: document.activeElement.value, keys: window.keyEvents})"
        )
        QTimer.singleShot(
            100,
            lambda: self.window.web_view.page().runJavaScript(
                script,
                lambda value: (result.append(value), loop.quit()),
            ),
        )
        timer.start(5000)
        loop.exec()

        self.assertTrue(completed.is_set())
        self.assertEqual(response["result"], "Tecla enviada: x")
        self.assertEqual(result, ['{"active":"target","value":"x","keys":["x"]}'])

    def test_browser_press_key_resolves_bracketed_names_and_rejects_unknown_keys(self):
        key, text, name = BrowserToolBridge._resolve_qt_key("[Enter]")
        self.assertEqual((key, text, name), (Qt.Key.Key_Return, "\r", "Enter"))

        key, text, name = BrowserToolBridge._resolve_qt_key("a")
        self.assertEqual((key, text, name), (Qt.Key.Key_A, "a", "a"))

        with self.assertRaisesRegex(ValueError, "tecla no reconocida"):
            BrowserToolBridge._resolve_qt_key("[NotAKey]")

    def test_browser_tool_bridge_validates_navigation_and_screenshot_paths(self):
        bridge = BrowserToolBridge(self.window)
        completed = threading.Event()
        response = {}

        with self.assertRaisesRegex(ValueError, r"HTTP\(S\)"):
            bridge._navigate("javascript:alert(1)", completed, response)
        with self.assertRaisesRegex(ValueError, "workspace"):
            bridge._screenshot("..\\outside.png")

        local_page = self.window.workspace / "page.html"
        local_page.write_text("<title>local</title>", encoding="utf-8")
        bridge._navigate(
            local_page.as_uri(),
            threading.Event(),
            {},
        )
        self.assertEqual(self.window.web_view.url(), QUrl.fromLocalFile(str(local_page)))
        self.assertEqual(self.window.address_bar.text(), local_page.as_uri())

    def test_browser_screenshot_is_saved_inside_workspace(self):
        bridge = BrowserToolBridge(self.window)
        with patch.object(self.window.web_view, "grab") as grab:
            image = types.SimpleNamespace(
                width=lambda: 800,
                height=lambda: 600,
                save=lambda path, _format: Path(path).write_bytes(b"png") > 0,
            )
            grab.return_value = image
            result = bridge._screenshot("captures\\page.png")
        screenshot = self.window.workspace / "captures" / "page.png"
        self.assertTrue(screenshot.is_file())
        self.assertIn(str(screenshot), result)
        self.assertIn("(800x600)", result)

    def test_command_tool_output_is_shown_without_rerunning_command(self):
        calls = []
        tool = types.SimpleNamespace(
            runner=lambda arguments: calls.append(arguments) or "salida del comando\n"
        )
        self.window.tools = types.SimpleNamespace(get=lambda _name: tool)
        self.window._monitor_command_tool()

        arguments = {"command": "echo prueba"}
        result = tool.runner(arguments)
        self.window.workspace_tabs.setCurrentIndex(1)
        self.window._poll_queue()

        self.assertEqual(
            self.window.workspace_tabs.currentIndex(),
            self.window.workspace_tabs.indexOf(self.window.terminal_view.parentWidget()),
        )
        self.assertEqual(result, "salida del comando\n")
        self.assertEqual(calls, [arguments])
        terminal_path = str(self.window.workspace).replace("\\", "/")
        if len(terminal_path) > 1 and terminal_path[1] == ":":
            terminal_path = terminal_path[2:]
        self.assertEqual(
            self.window.terminal_view.toPlainText(),
            f"{terminal_path}> echo prueba\nsalida del comando\n",
        )

    def test_aborting_task_returns_browser_to_workspace_url(self):
        target = self.window.workspace / "salida.txt"
        target.write_text("hola", encoding="utf-8")
        cancel_event = threading.Event()
        self.window._active_task_cancel_event = cancel_event
        self.window.web_view.setUrl(QUrl.fromLocalFile(str(target)))
        self.window.workspace_tabs.setCurrentIndex(0)

        self.window._abort_task()
        self.assertTrue(cancel_event.is_set())
        self.assertEqual(
            self.window.web_view.url(), QUrl.fromLocalFile(str(self.window.workspace))
        )

        target_url = QUrl.fromLocalFile(str(target))
        self.window.web_view.setUrl(target_url)
        self.window._finish_task_thread()

        browser_index = self.window.workspace_tabs.indexOf(
            self.window.web_view.parentWidget()
        )
        self.assertEqual(self.window.workspace_tabs.currentIndex(), browser_index)
        self.assertEqual(
            self.window.web_view.url(), QUrl.fromLocalFile(str(self.window.workspace))
        )

    def test_history_entries_keep_configured_event_colors(self):
        event = types.SimpleNamespace(
            event_type=hercules.EventType.FINAL_ANSWER,
            timestamp="2026-10-15 12:00:00",
            content="Respuesta final de prueba",
        )
        task = types.SimpleNamespace(
            id=1,
            title="Tarea de prueba",
            status=types.SimpleNamespace(value="COMPLETED"),
            parent_task_id=None,
        )
        self.window.db.get_task = lambda _task_id: task
        self.window.db.get_history = lambda _task_id: [event]

        self.window._select_task(1)

        answer = self.window.history_view.document().find("Respuesta final de prueba")
        self.assertTrue(answer.isNull() is False)
        self.assertEqual(
            answer.charFormat().foreground().color().name(),
            self.window.config.ui_final_answer_fg,
        )

    def test_history_shows_selected_events_as_bubbles(self):
        events = [
            types.SimpleNamespace(
                id=1,
                event_type=hercules.EventType.THOUGHT,
                timestamp="2026-10-15 12:00:00",
                content="El modelo explica su plan.",
            ),
            types.SimpleNamespace(
                id=2,
                event_type=hercules.EventType.TOOL_CALL,
                timestamp="2026-10-15 12:00:01",
                content=(
                    'Llamada a herramienta: read_file\n'
                    'Argumentos: {"path": "secreto.txt"}'
                ),
            ),
            types.SimpleNamespace(
                id=3,
                event_type=hercules.EventType.TOOL_RESULT,
                timestamp="2026-10-15 12:00:02",
                content="[read_file] OK\nContenido privado del archivo",
            ),
            types.SimpleNamespace(
                id=4,
                event_type=hercules.EventType.INFO,
                timestamp="2026-10-15 12:00:03",
                content="[browser_console] AVISO\nDetalle técnico privado",
            ),
            types.SimpleNamespace(
                id=5,
                event_type=hercules.EventType.FINAL_ANSWER,
                timestamp="2026-10-15 12:00:04",
                content="Respuesta final para el usuario.",
            ),
            types.SimpleNamespace(
                id=6,
                event_type=hercules.EventType.ERROR,
                timestamp="2026-10-15 12:00:05",
                content="Error al completar la tarea.",
            ),
            types.SimpleNamespace(
                id=7,
                event_type=hercules.EventType.CONTEXT_COMPACTED,
                timestamp="2026-10-15 12:00:06",
                content="Se compactó el contexto.",
            ),
            types.SimpleNamespace(
                id=8,
                event_type=hercules.EventType.CONTEXT_OVERFLOW,
                timestamp="2026-10-15 12:00:07",
                content="El contexto superó el límite.",
            ),
        ]
        task = types.SimpleNamespace(
            id=1,
            title="Tarea de prueba",
            status=types.SimpleNamespace(value="COMPLETED"),
            parent_task_id=None,
        )
        self.window.db.get_task = lambda _task_id: task
        self.window.db.get_history = lambda _task_id: events

        self.window._select_task(1)

        text = self.window.history_view.toPlainText()
        self.assertIn("El modelo explica su plan.", text)
        self.assertIn("Respuesta final para el usuario.", text)
        self.assertIn("Error al completar la tarea.", text)
        self.assertIn("Se compactó el contexto.", text)
        self.assertIn("El contexto superó el límite.", text)
        self.assertIn("Pensamiento", text)
        self.assertIn("Respuesta final", text)
        self.assertNotIn("Respuesta final de prueba", text)
        self.assertNotIn("Llamada a herramienta", text)
        self.assertNotIn("[read_file] OK", text)
        self.assertNotIn("[browser_console] AVISO", text)
        self.assertNotIn("secreto.txt", text)
        self.assertNotIn("Contenido privado del archivo", text)
        self.assertNotIn("Detalle técnico privado", text)
        rendered_html = self.window.history_view.toHtml()
        self.assertIn("bgcolor", rendered_html)
        self.assertIn("align=\"right\"", rendered_html)
        background = QColor(self.window.config.ui_history_bg)
        red = QColor("#b34444")
        red_bubble = QColor.fromRgb(
            round(background.red() * 0.72 + red.red() * 0.28),
            round(background.green() * 0.72 + red.green() * 0.28),
            round(background.blue() * 0.72 + red.blue() * 0.28),
        ).name()
        self.assertEqual(rendered_html.count(f'bgcolor="{red_bubble}"'), 3)

    def test_webengine_executes_javascript(self):
        page_path = Path(self.workspace_dir.name) / "page with spaces.html"
        page_path.write_text(
            "<html><head><title>pending</title></head>"
            "<body><script>document.title = 'qt-webengine-js-ok';</script></body></html>",
            encoding="utf-8",
        )

        self._wait_for_browser_page(
            page_path,
            "document.title === 'qt-webengine-js-ok'",
        )

    def test_local_document_policy_confines_files_to_workspace(self):
        workspace = Path(self.workspace_dir.name)
        inside = workspace / "document.html"
        outside = workspace.parent / "outside.html"
        self.assertTrue(_is_within_workspace(inside, workspace))
        self.assertFalse(_is_within_workspace(outside, workspace))
        page = self.window.web_view.page()
        self.assertTrue(
            page.acceptNavigationRequest(
                QUrl.fromLocalFile(str(inside)),
                QWebEnginePage.NavigationType.NavigationTypeOther,
                True,
            )
        )
        self.assertFalse(
            page.acceptNavigationRequest(
                QUrl.fromLocalFile(str(outside)),
                QWebEnginePage.NavigationType.NavigationTypeOther,
                True,
            )
        )

        class RequestInfo:
            def __init__(self, requested_url, first_party_url):
                self._requested_url = requested_url
                self._first_party_url = first_party_url
                self.blocked = False

            def requestUrl(self):
                return self._requested_url

            def firstPartyUrl(self):
                return self._first_party_url

            def block(self, blocked):
                self.blocked = blocked

        interceptor = self.window._request_interceptor
        outside_request = RequestInfo(
            QUrl.fromLocalFile(str(outside)),
            QUrl.fromLocalFile(str(inside)),
        )
        interceptor.interceptRequest(outside_request)
        self.assertTrue(outside_request.blocked)

        remote_page_request = RequestInfo(
            QUrl.fromLocalFile(str(inside)),
            QUrl("https://example.com/"),
        )
        interceptor.interceptRequest(remote_page_request)
        self.assertTrue(remote_page_request.blocked)

    def test_settings_dialog_uses_typed_controls_and_preserves_comments(self):
        config_path = Path(self.workspace_dir.name) / "config.ini"
        config_path.write_text(
            "[LLM]\n"
            "; Select local or HTTP mode\n"
            "mode = http\n\n"
            "[Agent]\n"
            "; Existing system instructions\n"
            "system_prompt = Instrucción anterior\n"
            "    continuación anterior\n\n"
            "[UI]\n"
            "; Start maximized\n"
            "fullscreen = true\n",
            encoding="utf-8",
        )
        config = hercules.Config(str(config_path))
        subtasks_path = Path(self.workspace_dir.name) / "subtareas.ini"
        subtasks_path.write_text("[ANALIZAR]\\nprompt = Analiza\\n", encoding="utf-8")
        tools_config_path = Path(self.workspace_dir.name) / "tools.ini"
        tools_config_path.write_text(
            "[global]\n"
            "read_file = true\n"
            "system_prompt = Instrucción global\n\n"
            "[creador web javascript]\n"
            "read_file = false\n"
            "system_prompt = Instrucción anterior del perfil\n",
            encoding="utf-8",
        )
        core = types.SimpleNamespace(
            CONFIG=config,
            SUBTAREAS_INI_PATH=str(subtasks_path),
            TOOLS_INI_PATH=str(tools_config_path),
            Config=hercules.Config,
            ToolsRegistry=hercules.ToolsRegistry,
            _scan_config_file=hercules._scan_config_file,
            _update_config_file=hercules._update_config_file,
            _HEX_COLOR_RE=hercules._HEX_COLOR_RE,
            re=hercules.re,
        )
        dialog = SettingsDialog(core, self.window)
        self.addCleanup(dialog.close)

        self.assertEqual(dialog.tabs.count(), len(config._parser.sections()) + 2)
        self.assertNotIn("Workspace", dialog.SECTION_TITLES)
        self.assertNotIn("Database", dialog.SECTION_TITLES)
        self.assertNotIn("Database", [dialog.tabs.tabText(i) for i in range(dialog.tabs.count())])
        self.assertIsInstance(dialog._fields[("Agent", "workspace_path")], QLineEdit)
        system_prompt = dialog._fields[("Agent", "system_prompt")]
        self.assertIsInstance(system_prompt, QPlainTextEdit)
        self.assertIsInstance(dialog._fields[("LLM", "database_path")], QLineEdit)
        self.assertEqual(dialog._fields[("LLM", "database_path")].text(), "hercules.db")
        self.assertEqual(
            sum(1 for key in dialog._fields if key == ("LLM", "database_path")), 1
        )
        theme = dialog._fields[("UI", "theme")]
        self.assertIsInstance(theme, QComboBox)
        self.assertEqual(theme.count(), 7)
        self.assertEqual(theme.currentData(), "dark")
        ui_tab_index = next(
            index
            for index in range(dialog.tabs.count())
            if dialog.tabs.tabText(index) == dialog.SECTION_TITLES["UI"]
        )
        ui_form = dialog.tabs.widget(ui_tab_index).widget().layout()
        ui_labels = [
            ui_form.itemAt(row, QFormLayout.ItemRole.LabelRole).widget().text()
            for row in range(ui_form.rowCount())
            if ui_form.itemAt(row, QFormLayout.ItemRole.LabelRole) is not None
        ]
        self.assertEqual(
            ui_labels,
            ["Tema", "Iniciar en pantalla completa", "Tipografía", "Tamaño de fuente"],
        )
        self.assertIsNotNone(dialog._theme_preview)
        self.assertIn("Vista previa", dialog._theme_preview.title())
        self.assertEqual(dialog._theme_preview_label.text(), "Así se verá el texto con el tema y la tipografía seleccionados.")
        self.assertEqual(dialog._theme_preview_button.text(), "Botón de ejemplo")
        self.assertNotIn("bg_color", ui_labels)
        self.assertEqual(
            dialog.tabs.tabText(dialog.tabs.count() - 1),
            dialog.SUBTASKS_TAB_TITLE,
        )
        self.assertIn("read_file", dialog._tool_fields)
        self.assertEqual(
            [
                dialog.tools_profile_combo.itemText(index)
                for index in range(dialog.tools_profile_combo.count())
            ],
            ["global", "creador web javascript"],
        )
        self.assertIn(
            dialog.TOOLS_TAB_TITLE,
            [dialog.tabs.tabText(index) for index in range(dialog.tabs.count())],
        )
        self.assertEqual(
            dialog.subtasks_edit.toPlainText(), "[ANALIZAR]\\nprompt = Analiza\\n"
        )
        self.assertIsInstance(dialog._fields[("LLM", "mode")], QComboBox)
        self.assertIsInstance(dialog._fields[("UI", "fullscreen")], QComboBox)
        api_key = dialog._fields[("LLM", "api_key")]
        self.assertIsInstance(api_key, QLineEdit)
        self.assertEqual(api_key.echoMode(), QLineEdit.EchoMode.Password)
        retries = dialog._fields[("LLM", "retries")]
        self.assertIsInstance(retries, QLineEdit)
        self.assertEqual(retries.text(), "3")
        self.assertIsNotNone(dialog._validate("LLM", "retries", "0"))
        self.assertIsNotNone(dialog._validate("LLM", "retries", "no"))
        self.assertEqual(
            dialog._fields[("LLM", "mode")].toolTip(),
            "Select local or HTTP mode",
        )
        form = dialog.tabs.widget(0).widget().layout()
        self.assertIsInstance(form, QFormLayout)
        description_row = next(
            row
            for row in range(form.rowCount())
            if form.itemAt(row, QFormLayout.ItemRole.SpanningRole) is not None
            and isinstance(
                form.itemAt(row, QFormLayout.ItemRole.SpanningRole).widget(), QLabel
            )
            and form.itemAt(row, QFormLayout.ItemRole.SpanningRole).widget().text()
            == "Select local or HTTP mode"
        )
        description = form.itemAt(
            description_row, QFormLayout.ItemRole.SpanningRole
        ).widget()
        self.assertEqual(
            description.alignment(),
            Qt.AlignmentFlag.AlignJustify | Qt.AlignmentFlag.AlignTop,
        )

        dialog._fields[("UI", "fullscreen")].setCurrentText("false")
        system_prompt.setPlainText(
            "Sigue estas instrucciones:\n\n"
            "Responde en español y conserva el 100% del contenido."
        )
        retries.setText("4")
        theme.setCurrentIndex(theme.findData("ocean"))
        dialog.subtasks_edit.setPlainText(
            "[ANALIZAR]\\nprompt = Analiza la petición\\n\\n[IMPLEMENTAR]\\n"
            "prompt = Ejecuta el plan\\n"
        )
        dialog._tool_fields["read_file"].setChecked(False)
        dialog.tools_profile_combo.setCurrentText("creador web javascript")
        self.assertEqual(
            dialog._tool_fields["read_file"].checkState(), Qt.CheckState.Unchecked
        )
        dialog._tool_fields["read_file"].setCheckState(Qt.CheckState.PartiallyChecked)
        dialog.tool_system_prompt_edit.setPlainText(
            "Debes realizar la tarea creando una aplicación web en javascript"
        )
        dialog.tools_profile_combo.setCurrentText("global")
        dialog.tool_system_prompt_edit.setPlainText("Instrucción global actualizada")
        with patch(
            "hercules_qt.QInputDialog.getText", return_value=("perfil nuevo", True)
        ):
            dialog._add_tool_profile()
        dialog.tool_system_prompt_edit.setPlainText("Instrucción del perfil nuevo")
        with patch("hercules_qt.QMessageBox.information"):
            dialog._save()
        saved_config = hercules.Config(str(config_path))
        self.assertEqual(
            saved_config.system_prompt,
            "Sigue estas instrucciones:\n\n"
            "Responde en español y conserva el 100% del contenido.",
        )
        self.assertEqual(saved_config._parser.get("UI", "theme"), "ocean")
        self.assertEqual(saved_config.llm_retries, 4)
        self.assertEqual(saved_config._parser.get("UI", "bg_color"), "#081521")
        self.assertEqual(
            subtasks_path.read_text(encoding="utf-8"),
            "[ANALIZAR]\\nprompt = Analiza la petición\\n\\n[IMPLEMENTAR]\\n"
            "prompt = Ejecuta el plan\\n",
        )
        saved = config_path.read_text(encoding="utf-8")
        self.assertIn("; Start maximized", saved)
        self.assertIn("fullscreen = false", saved)
        self.assertIn("; Select local or HTTP mode", saved)
        self.assertIn("mode = http", saved)
        self.assertNotIn("continuación anterior", saved)
        tools_parser = configparser.ConfigParser(interpolation=None)
        tools_parser.read(tools_config_path, encoding="utf-8")
        self.assertFalse(tools_parser.getboolean("global", "read_file"))
        self.assertEqual(
            tools_parser.get("global", "system_prompt"),
            "Instrucción global actualizada",
        )
        self.assertFalse(tools_parser.has_option("creador web javascript", "read_file"))
        self.assertEqual(
            tools_parser.get("creador web javascript", "system_prompt"),
            "Debes realizar la tarea creando una aplicación web en javascript",
        )
        self.assertEqual(
            tools_parser.get("perfil nuevo", "system_prompt"),
            "Instrucción del perfil nuevo",
        )
        self.assertFalse(tools_parser.has_option("perfil nuevo", "read_file"))
        saved_tools = hercules.ToolsRegistry(str(tools_config_path))
        self.assertFalse(saved_tools.is_enabled("read_file", "perfil nuevo"))

    def test_configuration_sections_are_not_migrated(self):
        config_path = Path(self.workspace_dir.name) / "old-config.ini"
        config_path.write_text(
            "[Workspace]\npath = ./old-workspace\n"
            "[Database]\npath = old.db\n",
            encoding="utf-8",
        )
        config = hercules.Config(str(config_path))
        self.assertEqual(config.workspace_path, "./workspace")
        self.assertEqual(config.db_path, "hercules.db")
        self.assertEqual(config._parser.get("Agent", "workspace_path"), "./workspace")
        self.assertEqual(config._parser.get("LLM", "database_path"), "hercules.db")


if __name__ == "__main__":
    unittest.main()
