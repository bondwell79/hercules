"""Headless smoke tests for the migrated Qt dashboard widgets."""

import os
import sys
import threading
import tempfile
import types
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import Mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QTWEBENGINE_DISABLE_SANDBOX", "1")
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--disable-gpu --no-sandbox")

SCRIPT_DIR = Path(__file__).parent.resolve()
sys.path.insert(0, str(SCRIPT_DIR))

import hercules
from hercules_qt import QtDashboard
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QApplication,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTreeWidget,
)
from PySide6.QtWebEngineWidgets import QWebEngineView


class _EmptyDatabase:
    def delete_tasks_by_status(self, _statuses):
        return 0

    def list_tasks(self, _statuses):
        return []

    def get_task(self, _task_id):
        return None


class DashboardWidgetTests(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        workspace = Path(self.temp_dir.name)
        self.core = types.SimpleNamespace(
            CONFIG=hercules.CONFIG,
            CONFIG_PATH=hercules.CONFIG_PATH,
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
            ToolsRegistry=lambda: object(),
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

    def tearDown(self):
        self.window.close()
        self.temp_dir.cleanup()

    def test_dashboard_exposes_native_qt_controls(self):
        self.assertIsInstance(self.window.prompt_edit, QPlainTextEdit)
        self.assertIsInstance(self.window.execute_button, QPushButton)
        self.assertIsInstance(self.window.abort_button, QPushButton)
        self.assertIsInstance(self.window.active_tasks, QTreeWidget)
        self.assertFalse(hasattr(self.window, "file_tree"))
        self.assertIsInstance(self.window.web_view, QWebEngineView)
        self.assertEqual(self.window.windowTitle(), f"Hercules {hercules.VERSION}")

    def test_execute_button_toggles_pause_and_resume_while_running(self):
        pause_event = threading.Event()
        self.window._active_task_pause_event = pause_event
        self.window._active_task_thread = types.SimpleNamespace(is_alive=lambda: True)

        self.window.execute_button.click()
        self.assertTrue(pause_event.is_set())
        self.assertEqual(self.window.execute_button.text(), "▶ Reanudar")

        self.window.execute_button.click()
        self.assertFalse(pause_event.is_set())
        self.assertEqual(self.window.execute_button.text(), "⏸ Pausar")

    def test_completed_task_can_be_continued(self):
        completed = types.SimpleNamespace(
            id=17,
            title="Tarea previa",
            prompt="Instrucción original",
            status=hercules.TaskStatus.COMPLETED,
            parent_task_id=None,
            final_answer="Resultado previo",
            tool_profile="global",
        )
        finished_subtask = types.SimpleNamespace(
            id=19,
            parent_task_id=completed.id,
            status=hercules.TaskStatus.COMPLETED,
        )
        self.window.db = types.SimpleNamespace(
            get_task=lambda task_id: {
                completed.id: completed,
                finished_subtask.id: finished_subtask,
            }.get(task_id),
            get_history=lambda _task_id: [],
        )
        self.window._refresh_task_lists = Mock()
        self.window._select_task = Mock()
        self.window._ask_task_action = Mock(return_value="continue")
        self.window.agent.run = Mock()
        self.window.orchestrator = types.SimpleNamespace(run=Mock())
        self.window.selected_task_id = finished_subtask.id
        self.window.prompt_edit.setPlainText("Añade una conclusión")

        self.window._execute_task()
        self.window._active_task_thread.join(timeout=5)

        self.window.agent.run.assert_called_once()
        args, kwargs = self.window.agent.run.call_args
        self.assertIs(args[0], completed)
        self.assertEqual(kwargs["continuation_prompt"], "Añade una conclusión")
        self.window.orchestrator.run.assert_not_called()

    def test_completion_dialog_offers_continue_and_new_task(self):
        def click_button(label):
            dialog = QApplication.activeModalWidget()
            self.assertIsInstance(dialog, QMessageBox)
            button = next(button for button in dialog.buttons() if button.text() == label)
            button.click()

        QTimer.singleShot(0, lambda: click_button("Continuar con la tarea"))
        self.assertEqual(self.window._ask_task_action(), "continue")
        QTimer.singleShot(0, lambda: click_button("Crear una nueva"))
        self.assertEqual(self.window._ask_task_action(), "new")

    def test_completed_task_can_start_a_new_task_instead(self):
        completed = types.SimpleNamespace(
            id=17,
            title="Tarea previa",
            prompt="Instrucción original",
            status=hercules.TaskStatus.COMPLETED,
            parent_task_id=None,
            final_answer="Resultado previo",
            tool_profile="global",
        )
        created = types.SimpleNamespace(id=18)
        create_task = Mock(return_value=created)
        self.window.db = types.SimpleNamespace(
            get_task=lambda _task_id: completed,
            create_task=create_task,
        )
        self.window._refresh_task_lists = Mock()
        self.window._select_task = Mock()
        self.window._ask_task_action = Mock(return_value="new")
        self.window.agent.run = Mock()
        self.window.orchestrator = types.SimpleNamespace(run=Mock())
        self.window.selected_task_id = completed.id
        self.window.prompt_edit.setPlainText("Otra tarea")

        self.window._execute_task()
        self.window._active_task_thread.join(timeout=5)

        create_task.assert_called_once_with(
            title="Otra tarea",
            prompt="Otra tarea",
            tool_profile=self.window.tool_profile_combo.currentText(),
        )
        self.window.orchestrator.run.assert_called_once()
        self.window.agent.run.assert_not_called()


if __name__ == "__main__":
    main()
