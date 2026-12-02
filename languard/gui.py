"""LanGuard desktop console (PyQt5).

The UI is a thin layer over languard.scanner / languard.pause. It never does network work on
the GUI thread: a scan takes tens of seconds and a frozen window reads as a crash.

The Pause Internet dialog deliberately leads with what the feature does NOT do. A user who
thinks a device has been "kicked off the network" will trust a boundary that does not exist.
"""

from __future__ import annotations

import sys
import traceback
from pathlib import Path

from PyQt5.QtCore import QObject, Qt, QThread, pyqtSignal
from PyQt5.QtGui import QColor, QFont
from PyQt5.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QFileDialog, QGroupBox, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton, QSpinBox,
    QTabWidget, QTableWidget, QTableWidgetItem, QTextEdit, QVBoxLayout, QWidget,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from languard.core import APP, VERSION, NoLANSuitable, pick_lan  # noqa: E402
from languard.pause import (  # noqa: E402
    DEFAULT_MINUTES, PauseError, PauseManager, PrivilegeError, RefusedTarget, have_raw_socket,
)
from languard.scanner import SEVERITY_ORDER, Scanner  # noqa: E402

SEVERITY_COLOR = {
    "critical": "#b00020", "high": "#c45a00", "medium": "#8a6d00",
    "low": "#2e6da4", "info": "#666666",
}
STATE_COLOR = {"active": "#1b7f3b", "idle": "#8a6d00", "gone": "#888888"}

DISCLAIMER = """<b>What Pause Internet does</b><br>
It answers this device's ARP request for the gateway with this machine's MAC, so its
internet-bound traffic arrives here and is dropped. You can undo it at any time; it also
expires automatically.<br><br>
<b>What it does NOT do</b><br>
&bull; It does <b>not</b> remove the device from the network. It can still reach other LAN
devices — a printer, a NAS, another guest.<br>
&bull; A reboot of that device clears it, and a static ARP entry defeats it.<br>
&bull; A device using its own DNS or a VPN may step around it.<br>
&bull; It only affects traffic that would have gone through this machine's gateway.<br><br>
Treat this as a deterrent on a network you share, not an enforcement boundary."""


class ScanWorker(QObject):
    done = pyqtSignal(list, list)
    failed = pyqtSignal(str)
    progress = pyqtSignal(str)

    def __init__(self, lan, inventory) -> None:
        super().__init__()
        self.lan = lan
        self.inventory = inventory

    def run(self) -> None:
        try:
            sc = Scanner(self.lan, self.inventory, log=self.progress.emit)
            devices, findings = sc.run(sweep=True, port_scan=True)
            self.done.emit(devices, findings)
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}")


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP} {VERSION}")
        self.resize(1180, 720)

        self.devices = []
        self.findings = []
        self.thread: QThread | None = None
        self._worker = None
        self.lan = None
        self.pause_manager: PauseManager | None = None

        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)

        # -- header -------------------------------------------------------
        header = QHBoxLayout()
        self.lan_lbl = QLabel("LAN: detecting…")
        self.lan_lbl.setFont(QFont("Segoe UI", 10, QFont.Bold))
        header.addWidget(self.lan_lbl)
        header.addStretch(1)
        self.priv_lbl = QLabel()
        header.addWidget(self.priv_lbl)
        self.scan_btn = QPushButton("Scan network")
        self.scan_btn.clicked.connect(self.start_scan)
        header.addWidget(self.scan_btn)
        outer.addLayout(header)

        # -- summary ------------------------------------------------------
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        outer.addWidget(self.summary)

        # -- tabs ---------------------------------------------------------
        self.tabs = QTabWidget()
        outer.addWidget(self.tabs, 1)

        self.device_table = QTableWidget(0, 7)
        self.device_table.setHorizontalHeaderLabels(
            ["State", "IP", "MAC", "Vendor", "Last seen", "Risk", "Open ports"])
        self.device_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.device_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.device_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.device_table.horizontalHeader().setStretchLastSection(True)
        self.tabs.addTab(self._device_pane(), "Devices")

        self.finding_table = QTableWidget(0, 4)
        self.finding_table.setHorizontalHeaderLabels(
            ["Severity", "Confidence", "Finding", "Device"])
        self.finding_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.finding_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.finding_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.finding_table.horizontalHeader().setStretchLastSection(True)
        self.tabs.addTab(self.finding_table, "Findings")

        self.audit_view = QTextEdit()
        self.audit_view.setReadOnly(True)
        self.tabs.addTab(self.audit_view, "Audit")

        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumHeight(120)
        outer.addWidget(self.log_view)

        self.refresh_privilege()
        self.detect_lan()
        self.render()
        self.reload_audit()

    # -- device pane with action buttons --------------------------------

    def _device_pane(self) -> QWidget:
        pane = QWidget()
        lay = QVBoxLayout(pane)

        actions = QHBoxLayout()
        self.pause_btn = QPushButton("Pause internet…")
        self.pause_btn.clicked.connect(self.pause_selected)
        actions.addWidget(self.pause_btn)

        self.resume_btn = QPushButton("Resume")
        self.resume_btn.clicked.connect(self.resume_selected)
        actions.addWidget(self.resume_btn)

        actions.addSpacing(20)
        self.scan_files_btn = QPushButton("Scan a folder for threats…")
        self.scan_files_btn.clicked.connect(self.scan_folder)
        actions.addWidget(self.scan_files_btn)

        actions.addStretch(1)
        lay.addLayout(actions)
        lay.addWidget(self.device_table, 1)

        note = QLabel(
            "Pause blocks internet access only — the device stays on the LAN. "
            "Click a row to select a device.")
        note.setStyleSheet("color:#666; font-size:11px;")
        lay.addWidget(note)
        return pane

    # -- state ---------------------------------------------------------

    def log(self, msg: str) -> None:
        self.log_view.append(msg)

    def refresh_privilege(self) -> None:
        if have_raw_socket():
            self.priv_lbl.setText("Administrator — pause enabled")
            self.priv_lbl.setStyleSheet(f"color:{STATE_COLOR['active']};")
        else:
            self.priv_lbl.setText("Not elevated — inventory and scanning only")
            self.priv_lbl.setStyleSheet(f"color:{SEVERITY_COLOR['high']};")
            self.pause_btn.setEnabled(False)
            self.pause_btn.setToolTip(
                "Pausing needs Administrator and Npcap to forge ARP replies. "
                "Run LanGuard as Administrator to enable it.")

    def detect_lan(self) -> None:
        try:
            self.lan = pick_lan()
            self.lan_lbl.setText(
                f"LAN: {self.lan.address}/{self.lan.prefix} "
                f"({self.lan.description.split('adapter')[-1].strip()}) "
                f"gateway {self.lan.gateway or 'none'}")
            self.pause_manager = PauseManager(self.lan, log=self.log)
        except NoLANSuitable as exc:
            self.lan = None
            self.lan_lbl.setText("LAN: not found")
            self.log(f"Cannot inspect any network: {exc}")
            self.scan_btn.setEnabled(False)

    # -- scanning ------------------------------------------------------

    def start_scan(self) -> None:
        if not self.lan or self.thread:
            return
        from languard.core import Inventory
        self.scan_btn.setEnabled(False)
        self.log("starting scan…")
        self.thread = QThread()
        # Keep a strong reference to the worker. Without it Python may collect the QObject
        # while the thread is still running, and Qt tears down a live thread - the window
        # vanished with an empty stderr the first time this was written.
        self._worker = ScanWorker(self.lan, Inventory())
        self._worker.moveToThread(self.thread)
        self.thread.started.connect(self._worker.run)
        self._worker.done.connect(self.on_scan_done)
        self._worker.failed.connect(self.on_scan_failed)
        self._worker.progress.connect(self.log)
        self.thread.start()

    def _finish_scan_thread(self) -> None:
        """Stop the thread, wait for it, and only then drop both references."""
        if self.thread:
            self.thread.quit()
            self.thread.wait(3000)
            self.thread = None
        self._worker = None
        self.scan_btn.setEnabled(True)

    def on_scan_done(self, devices, findings) -> None:
        self.devices, self.findings = devices, findings
        self.log(f"scan complete: {len(devices)} devices, {len(findings)} findings")
        self._finish_scan_thread()
        self.render()

    def on_scan_failed(self, message: str) -> None:
        self.log(f"scan failed: {message.splitlines()[0]}")
        self._finish_scan_thread()
        QMessageBox.critical(self, "Scan failed", message)

    # -- rendering -----------------------------------------------------

    def render(self) -> None:
        counts = {}
        for d in self.devices:
            counts[d.state] = counts.get(d.state, 0) + 1
        sev = {}
        for f in self.findings:
            sev[f.severity] = sev.get(f.severity, 0) + 1
        sev_txt = ", ".join(f"{k} {v}" for k, v in
                            sorted(sev.items(), key=lambda kv: -SEVERITY_ORDER[kv[0]])) or "none"
        self.summary.setText(
            f"<b>{len(self.devices)}</b> devices known — "
            f"active {counts.get('active', 0)}, idle {counts.get('idle', 0)}, "
            f"gone {counts.get('gone', 0)} &nbsp;|&nbsp; findings: {sev_txt}")

        self.device_table.setRowCount(len(self.devices))
        for r, d in enumerate(self.devices):
            vals = [d.state.upper(), d.ip, d.mac or "—", d.vendor or "—",
                    d.last_seen[:19].replace("T", " "),
                    str(d.risk), ",".join(str(p) for p in d.open_ports) or "—"]
            for c, v in enumerate(vals):
                item = QTableWidgetItem(v)
                if c == 0:
                    item.setForeground(QColor(STATE_COLOR.get(d.state, "#000")))
                if c == 5 and d.risk >= 3:
                    item.setForeground(QColor(SEVERITY_COLOR["high"]))
                item.setData(Qt.UserRole, d.ip)
                self.device_table.setItem(r, c, item)

        self.finding_table.setRowCount(len(self.findings))
        for r, f in enumerate(self.findings):
            for c, v in enumerate([f.severity.upper(), f.confidence, f.title, f.device_key]):
                item = QTableWidgetItem(v)
                if c == 0:
                    item.setForeground(QColor(SEVERITY_COLOR.get(f.severity, "#000")))
                self.finding_table.setItem(r, c, item)

    def reload_audit(self) -> None:
        from languard.core import app_dir
        p = app_dir() / "audit.jsonl"
        if not p.exists():
            self.audit_view.setPlainText("No actions taken yet.")
            return
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()[-200:]
        self.audit_view.setPlainText("\n".join(lines))

    # -- actions -------------------------------------------------------

    def selected_ip(self) -> str | None:
        rows = self.device_table.selectionModel().selectedRows()
        if not rows:
            return None
        item = self.device_table.item(rows[0].row(), 1)
        return item.text() if item else None

    def pause_selected(self) -> None:
        ip = self.selected_ip()
        if not ip:
            QMessageBox.information(self, "Select a device",
                                    "Choose a device in the list first.")
            return
        if not self.pause_manager:
            return

        box = QMessageBox(self)
        box.setWindowTitle(f"Pause internet for {ip}?")
        box.setTextFormat(Qt.RichText)
        box.setText(DISCLAIMER)
        box.setIcon(QMessageBox.Warning)

        spin = QSpinBox()
        spin.setRange(1, 24 * 60)
        spin.setValue(DEFAULT_MINUTES)
        spin.setSuffix(" minutes")
        box.layout().addWidget(spin, 1, 1)

        go = box.addButton("Pause internet", QMessageBox.AcceptRole)
        box.addButton("Cancel", QMessageBox.RejectRole)
        box.exec_()
        if box.clickedButton() is not go:
            return

        try:
            p = self.pause_manager.pause(ip, minutes=spin.value(), reason="from GUI")
            self.log(f"paused {p.target_ip} until {p.expires}")
            self.reload_audit()
        except RefusedTarget as exc:
            QMessageBox.warning(self, "Not allowed", str(exc))
        except PrivilegeError as exc:
            QMessageBox.warning(self, "Needs administrator", str(exc))
        except PauseError as exc:
            QMessageBox.warning(self, "Could not pause", str(exc))

    def resume_selected(self) -> None:
        ip = self.selected_ip()
        if not ip or not self.pause_manager:
            return
        ok = self.pause_manager.resume(ip)
        self.log(f"{'resumed' if ok else 'nothing to resume for'} {ip}")
        self.reload_audit()

    def scan_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Folder to scan for threats")
        if not folder:
            return
        from languard.filescan import FileScanner, HashBlacklist
        self.log(f"scanning {folder}…")
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            sc = FileScanner(blacklist=HashBlacklist())
            sc.scan_tree(Path(folder))
            self.log(f"file scan: {sc.scanned} files, {len(sc.findings)} findings, "
                     f"{len(sc.skipped)} skipped")
            if sc.findings:
                lines = "\n".join(
                    f"[{f.severity}/{f.confidence}] {f.title}\n    {f.path}"
                    for f in sc.findings[:40])
                QMessageBox.warning(self, f"{len(sc.findings)} finding(s)", lines)
            else:
                QMessageBox.information(self, "No findings",
                                        f"Scanned {sc.scanned} files. Nothing matched the "
                                        "built-in signatures or your hash blacklist.")
        finally:
            QApplication.restoreOverrideCursor()


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP)
    w = MainWindow()
    w.show()
    return app.exec_()


def excepthook(exc_type, exc, tb) -> None:
    """Surface uncaught exceptions instead of letting Qt swallow them.

    A Qt slot that raises otherwise terminates the process with an empty stderr, which is
    how this window disappeared on the first Scan click.
    """
    text = "".join(traceback.format_exception(exc_type, exc, tb))
    print(text, file=sys.stderr)
    try:
        QMessageBox.critical(None, "LanGuard error", text)
    except Exception:
        pass


sys.excepthook = excepthook


if __name__ == "__main__":
    sys.exit(main())
