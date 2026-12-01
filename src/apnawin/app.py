"""Native desktop shell with SSH SOCKS5 and elevated Xray TUN connection modes."""

import json
import sys
from html import escape
from pathlib import Path

from PySide6.QtCore import QStandardPaths, QThread, Qt, Signal
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QInputDialog,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from apnawin.domain.profile import ConnectionProfile, Transport
from apnawin.engines.ssh_forward import SSHForwardEngine
from apnawin.engines.xray_process import MAX_XRAY_CONFIG_BYTES
from apnawin.services.share_links import build_xray_tun_config, parse_share_link
from apnawin.services.elevated_xray import ElevatedXrayProcess, program_files_helper_path
from apnawin.storage.profile_store import load_profiles, save_profiles
from apnawin.storage.xray_config_store import XrayConfigStore


def profile_file_path() -> Path:
    """Return the per-user, application-specific profile file path."""
    app_data = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppDataLocation)
    if not app_data:
        raise RuntimeError("Windows did not provide an application data directory")
    return Path(app_data) / "profiles.json"


class ProfileDialog(QDialog):
    """Small editor for non-secret connection endpoint metadata."""

    def __init__(self, parent=None, profile: ConnectionProfile | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Edit profile" if profile else "Add profile")
        self.setMinimumWidth(360)

        self.name_edit = QLineEdit(profile.name if profile else "")
        self.host_edit = QLineEdit(profile.endpoint_host if profile else "")
        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(profile.endpoint_port if profile else 443)
        self.transport_combo = QComboBox()
        for transport in Transport:
            self.transport_combo.addItem(transport.value.upper(), transport.value)
        if profile:
            self.transport_combo.setCurrentIndex(
                self.transport_combo.findData(profile.transport.value)
            )

        form = QFormLayout()
        form.addRow("Profile name", self.name_edit)
        form.addRow("Transport", self.transport_combo)
        form.addRow("Server / host", self.host_edit)
        form.addRow("Port", self.port_spin)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._accept_if_valid)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(buttons)

    def _accept_if_valid(self) -> None:
        try:
            self.to_profile()
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid profile", str(exc))
            return
        self.accept()

    def to_profile(self) -> ConnectionProfile:
        return ConnectionProfile(
            name=self.name_edit.text().strip(),
            transport=Transport(self.transport_combo.currentData()),
            endpoint_host=self.host_edit.text().strip(),
            endpoint_port=self.port_spin.value(),
        )



class SSHCredentialsDialog(QDialog):
    """Collect SSH login details for this session without saving them to profiles."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("SSH credentials")
        self.setMinimumWidth(420)
        self.username_edit = QLineEdit()
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_edit = QLineEdit()
        self.key_passphrase_edit = QLineEdit()
        self.key_passphrase_edit.setEchoMode(QLineEdit.EchoMode.Password)

        choose_key = QPushButton("Browse…")
        choose_key.clicked.connect(self._choose_key)
        key_row = QHBoxLayout()
        key_row.addWidget(self.key_edit)
        key_row.addWidget(choose_key)

        form = QFormLayout()
        form.addRow("Username", self.username_edit)
        form.addRow("Password (optional)", self.password_edit)
        form.addRow("Private key file (optional)", key_row)
        form.addRow("Key passphrase (optional)", self.key_passphrase_edit)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._accept_if_valid)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        layout.addWidget(buttons)

    def _choose_key(self) -> None:
        filename, _selected_filter = QFileDialog.getOpenFileName(
            self, "Select SSH private key", "", "All files (*)"
        )
        if filename:
            self.key_edit.setText(filename)

    def _accept_if_valid(self) -> None:
        if not self.username_edit.text().strip():
            QMessageBox.warning(self, "SSH credentials", "Enter an SSH username.")
            return
        self.accept()

    def credentials(self) -> dict[str, str | None]:
        return {
            "username": self.username_edit.text().strip(),
            "password": self.password_edit.text() or None,
            "key_filename": self.key_edit.text().strip() or None,
            "key_passphrase": self.key_passphrase_edit.text() or None,
        }


class SSHConnectWorker(QThread):
    connected = Signal(object)
    failed = Signal(str)

    def __init__(self, engine: SSHForwardEngine, profile: ConnectionProfile, parent=None) -> None:
        super().__init__(parent)
        self.engine = engine
        self.profile = profile

    def run(self) -> None:
        try:
            self.engine.connect(self.profile)
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.connected.emit(self.engine)



class XrayConnectWorker(QThread):
    connected = Signal(object)
    failed = Signal(str)

    def __init__(self, config_store_path: Path, profile_name: str, parent=None) -> None:
        super().__init__(parent)
        self.config_store_path = config_store_path
        self.profile_name = profile_name
        self.process: ElevatedXrayProcess | None = None

    def run(self) -> None:
        try:
            self.process = ElevatedXrayProcess.launch(
                program_files_helper_path(),
                self.config_store_path,
                self.profile_name,
                readiness_timeout=45.0,
            )
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.connected.emit(self.process)


class MainWindow(QMainWindow):
    def __init__(
        self,
        profiles_path: Path | None = None,
        xray_config_store: XrayConfigStore | None = None,
    ) -> None:
        super().__init__()
        self.setWindowTitle("ApnaWin")
        self.resize(760, 520)
        self.profiles_path = profiles_path or profile_file_path()
        self.xray_config_store = xray_config_store or XrayConfigStore(
            self.profiles_path.with_name("xray-configs.json")
        )
        self.profiles: list[ConnectionProfile] = []
        self.profile_storage_writable = True
        self.ssh_engine: SSHForwardEngine | None = None
        self.ssh_worker: SSHConnectWorker | None = None
        self.xray_process: ElevatedXrayProcess | None = None
        self.xray_worker: XrayConnectWorker | None = None

        heading = QLabel("ApnaWin")
        heading.setObjectName("heading")
        self.status_label = QLabel("Disconnected.")
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)

        self.profile_list = QListWidget()
        self.profile_list.currentRowChanged.connect(self._show_selected_profile)

        self.profile_details = QLabel("No profile selected.")
        self.profile_details.setTextFormat(Qt.TextFormat.PlainText)
        self.profile_details.setWordWrap(True)

        self.add_button = QPushButton("Add")
        self.add_button.clicked.connect(self._add_profile)
        self.edit_button = QPushButton("Edit")
        self.edit_button.clicked.connect(self._edit_profile)
        self.remove_button = QPushButton("Remove")
        self.remove_button.clicked.connect(self._remove_profile)
        self.import_button = QPushButton("Import…")
        self.import_button.clicked.connect(self._import_profiles)
        self.export_button = QPushButton("Export…")
        self.export_button.clicked.connect(self._export_profiles)
        self.import_xray_config_button = QPushButton("Import Xray config…")
        self.import_xray_config_button.clicked.connect(self._import_xray_config)
        self.import_xray_config_button.setEnabled(False)
        self.import_share_link_button = QPushButton("Import share link…")
        self.import_share_link_button.clicked.connect(self._import_share_link)
        self.edit_button.setEnabled(False)
        self.remove_button.setEnabled(False)

        profile_actions = QHBoxLayout()
        profile_actions.addWidget(self.add_button)
        profile_actions.addWidget(self.edit_button)
        profile_actions.addWidget(self.remove_button)
        profile_actions.addWidget(self.import_button)
        profile_actions.addWidget(self.export_button)
        profile_actions.addWidget(self.import_xray_config_button)
        profile_actions.addWidget(self.import_share_link_button)
        profile_actions.addStretch(1)

        self.connect_button = QPushButton("Connect")
        self.connect_button.setEnabled(False)
        self.connect_button.setToolTip("Select an SSH profile to start an SSH SOCKS5 proxy.")
        self.connect_button.clicked.connect(self._toggle_connection)

        layout = QVBoxLayout()
        layout.addWidget(heading)
        layout.addWidget(self.status_label)
        layout.addWidget(QLabel("Connection profiles"))
        layout.addWidget(self.profile_list)
        layout.addLayout(profile_actions)
        layout.addWidget(self.profile_details)
        layout.addWidget(self.connect_button)
        layout.addStretch(1)

        root = QWidget()
        root.setLayout(layout)
        self.setCentralWidget(root)
        self._load_profiles()

    def _load_profiles(self) -> None:
        try:
            self.profiles = load_profiles(self.profiles_path)
        except FileNotFoundError:
            # A first launch has no profile file yet; creating it is safe.
            self.profiles = []
        except (OSError, ValueError) as exc:
            self.profile_storage_writable = False
            self.add_button.setEnabled(False)
            self.import_button.setEnabled(False)
            self.import_xray_config_button.setEnabled(False)
            self.status_label.setText(
                "Profile storage is unavailable — editing is disabled to protect existing data."
            )
            QMessageBox.warning(
                self,
                "Could not load profiles",
                "Profiles were not loaded. The file was left unchanged. "
                "Profile editing is disabled until the file is recovered.\n\n"
                f"{exc}",
            )
        self._refresh_profiles()

    def _save_profiles(self, updated: list[ConnectionProfile]) -> bool:
        if not self.profile_storage_writable:
            return False
        try:
            save_profiles(self.profiles_path, updated)
        except (OSError, TypeError, ValueError) as exc:
            QMessageBox.critical(self, "Could not save profiles", str(exc))
            return False
        self.profiles = updated
        return True

    def _refresh_profiles(self, selected_row: int = -1) -> None:
        self.profile_list.blockSignals(True)
        self.profile_list.clear()
        for profile in self.profiles:
            self.profile_list.addItem(profile.name)
        if self.profiles:
            row = selected_row if 0 <= selected_row < len(self.profiles) else 0
            self.profile_list.setCurrentRow(row)
        self.profile_list.blockSignals(False)
        self._show_selected_profile(self.profile_list.currentRow())
        self.export_button.setEnabled(bool(self.profiles))

    def _show_selected_profile(self, row: int) -> None:
        selected = 0 <= row < len(self.profiles)
        editable = selected and self.profile_storage_writable
        self.edit_button.setEnabled(editable)
        self.remove_button.setEnabled(editable)
        if not selected:
            self.import_xray_config_button.setEnabled(False)
            self.import_share_link_button.setEnabled(self.profile_storage_writable)
            connected = self.ssh_engine is not None or self.xray_process is not None
            self.connect_button.setEnabled(connected)
            self.connect_button.setText("Disconnect" if connected else "Connect")
            self.profile_details.setText("No profile selected.")
            return
        profile = self.profiles[row]
        has_xray_config = False
        config_store_ok = True
        try:
            has_xray_config = self.xray_config_store.has_config(profile.name)
        except (OSError, ValueError) as exc:
            config_store_ok = False
            self.status_label.setText(
                "Encrypted Xray config storage is unavailable; config import is disabled. "
                f"({type(exc).__name__})"
            )
        self.import_xray_config_button.setEnabled(
            self.profile_storage_writable
            and config_store_ok
            and profile.transport == Transport.XRAY
        )
        self.import_share_link_button.setEnabled(self.profile_storage_writable and config_store_ok)
        connected = self.ssh_engine is not None or self.xray_process is not None
        connecting = self.ssh_worker is not None or self.xray_worker is not None
        can_connect = (
            profile.transport == Transport.SSH
            or (profile.transport == Transport.XRAY and has_xray_config)
        )
        self.connect_button.setEnabled(connected or (not connecting and can_connect))
        self.connect_button.setText("Disconnect" if connected else "Connect")
        if profile.transport == Transport.SSH:
            tooltip = "Start an authenticated SSH dynamic SOCKS5 proxy."
        elif profile.transport == Transport.XRAY and has_xray_config:
            tooltip = "Start the imported full-tunnel Xray configuration (UAC required)."
        else:
            tooltip = "Import a valid Xray TUN config or select an SSH profile to connect."
        self.connect_button.setToolTip(tooltip)
        details = (
            f"{profile.transport.value.upper()}  •  "
            f"{profile.endpoint_host}:{profile.endpoint_port}"
        )
        if has_xray_config:
            details += "\nXray TUN config: imported and encrypted for this Windows user"
        self.profile_details.setText(details)


    def _toggle_connection(self) -> None:
        if self.ssh_engine is not None:
            try:
                self.ssh_engine.disconnect()
            except Exception as exc:
                self.status_label.setText(
                    f"SSH disconnect failed: {type(exc).__name__}: {exc}"
                )
                QMessageBox.warning(self, "SSH disconnect", self.status_label.text())
                return
            self.ssh_engine = None
            self.profile_list.setEnabled(True)
            self.status_label.setText("Disconnected.")
            self._show_selected_profile(self.profile_list.currentRow())
            return

        if self.xray_process is not None:
            try:
                self.xray_process.close()
            except Exception as exc:
                self.status_label.setText(
                    f"Xray disconnect failed: {type(exc).__name__}: {exc}"
                )
                QMessageBox.warning(self, "Xray disconnect", self.status_label.text())
                return
            self.xray_process = None
            self.profile_list.setEnabled(True)
            self.status_label.setText("Disconnected.")
            self._show_selected_profile(self.profile_list.currentRow())
            return

        row = self.profile_list.currentRow()
        if not 0 <= row < len(self.profiles):
            return
        profile = self.profiles[row]

        if profile.transport == Transport.SSH:
            dialog = SSHCredentialsDialog(self)
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            engine = SSHForwardEngine(
                **dialog.credentials(),
                known_hosts_path=self.profiles_path.with_name("ssh_known_hosts"),
            )
            worker = SSHConnectWorker(engine, profile, self)
            self.ssh_worker = worker
            worker.connected.connect(self._ssh_connected)
            worker.failed.connect(self._ssh_connect_failed)
            worker.finished.connect(self._ssh_worker_finished)
            self.connect_button.setEnabled(False)
            self.profile_list.setEnabled(False)
            self.status_label.setText(
                f"Connecting to {profile.endpoint_host}:{profile.endpoint_port}…"
            )
            worker.start()
            return

        if profile.transport == Transport.XRAY:
            try:
                if not self.xray_config_store.has_config(profile.name):
                    raise ValueError("Import an Xray TUN configuration before connecting.")
            except (OSError, ValueError, KeyError) as exc:
                QMessageBox.warning(self, "Xray configuration", str(exc))
                return
            worker = XrayConnectWorker(
                self.xray_config_store.path,
                profile.name,
                self,
            )
            self.xray_worker = worker
            worker.connected.connect(self._xray_connected)
            worker.failed.connect(self._xray_connect_failed)
            worker.finished.connect(self._xray_worker_finished)
            self.connect_button.setEnabled(False)
            self.profile_list.setEnabled(False)
            self.status_label.setText("Starting Xray full-tunnel connection (UAC may appear)…")
            worker.start()

    def _xray_connected(self, process: ElevatedXrayProcess) -> None:
        self.xray_process = process
        self.connect_button.setText("Disconnect")
        self.connect_button.setEnabled(True)
        self.status_label.setText(
            "VPN connected. Xray TUN, IPv4/IPv6 routes and configured DNS are ready."
        )

    def _xray_connect_failed(self, message: str) -> None:
        self.profile_list.setEnabled(True)
        self.status_label.setText(f"Xray connection failed: {message}")
        self.connect_button.setText("Connect")
        row = self.profile_list.currentRow()
        enabled = False
        if 0 <= row < len(self.profiles):
            profile = self.profiles[row]
            enabled = profile.transport == Transport.SSH
            if profile.transport == Transport.XRAY:
                try:
                    enabled = self.xray_config_store.has_config(profile.name)
                except (OSError, ValueError):
                    enabled = False
        self.connect_button.setEnabled(enabled)

    def _xray_worker_finished(self) -> None:
        self.xray_worker = None

    def _ssh_connected(self, engine: SSHForwardEngine) -> None:
        self.ssh_engine = engine
        address = engine.local_proxy_address
        if address is None:
            try:
                engine.disconnect()
            except Exception:
                pass
            self.ssh_engine = None
            self._ssh_connect_failed("local SOCKS5 listener could not be started")
            return
        self.connect_button.setText("Disconnect")
        self.connect_button.setEnabled(True)
        self.status_label.setText(
            f"SSH connected. SOCKS5 proxy: {address[0]}:{address[1]} "
            "(configure applications to use this proxy; this is not a system-wide VPN)."
        )

    def _ssh_connect_failed(self, message: str) -> None:
        self.profile_list.setEnabled(True)
        self.status_label.setText(f"SSH connection failed: {message}")
        self.connect_button.setText("Connect")
        row = self.profile_list.currentRow()
        self.connect_button.setEnabled(
            0 <= row < len(self.profiles) and self.profiles[row].transport == Transport.SSH
        )

    def _ssh_worker_finished(self) -> None:
        self.ssh_worker = None

    def closeEvent(self, event) -> None:
        if self.ssh_engine is not None:
            try:
                self.ssh_engine.disconnect()
            except Exception:
                pass
            self.ssh_engine = None
        if self.xray_process is not None:
            try:
                self.xray_process.close()
            except Exception:
                pass
            self.xray_process = None
        if self.ssh_worker is not None:
            if self.ssh_worker.isRunning():
                self.ssh_worker.wait()
            try:
                self.ssh_worker.engine.disconnect()
            except Exception:
                pass
        if self.xray_worker is not None:
            if self.xray_worker.isRunning():
                self.xray_worker.wait()
            if self.xray_worker.process is not None:
                try:
                    self.xray_worker.process.close()
                except Exception:
                    pass
        super().closeEvent(event)

    def _add_profile(self) -> None:
        if not self.profile_storage_writable:
            return
        dialog = ProfileDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        profile = dialog.to_profile()
        if any(item.name.casefold() == profile.name.casefold() for item in self.profiles):
            QMessageBox.warning(self, "Duplicate profile", "A profile with this name already exists.")
            return
        updated = [*self.profiles, profile]
        if self._save_profiles(updated):
            self._refresh_profiles(len(updated) - 1)

    def _edit_profile(self) -> None:
        if not self.profile_storage_writable:
            return
        row = self.profile_list.currentRow()
        if not 0 <= row < len(self.profiles):
            return
        dialog = ProfileDialog(self, self.profiles[row])
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        profile = dialog.to_profile()
        if any(
            index != row and item.name.casefold() == profile.name.casefold()
            for index, item in enumerate(self.profiles)
        ):
            QMessageBox.warning(self, "Duplicate profile", "A profile with this name already exists.")
            return
        original = self.profiles[row]
        updated = list(self.profiles)
        updated[row] = profile
        renamed_config = original.name.casefold() != profile.name.casefold()
        if renamed_config:
            try:
                self.xray_config_store.rename(original.name, profile.name)
            except (OSError, ValueError) as exc:
                QMessageBox.warning(
                    self,
                    "Could not rename encrypted config",
                    "The profile was not changed because its encrypted Xray config "
                    f"could not be moved. ({type(exc).__name__})",
                )
                return
        if self._save_profiles(updated):
            if profile.transport != Transport.XRAY:
                try:
                    self.xray_config_store.remove(profile.name)
                except (OSError, ValueError) as exc:
                    QMessageBox.warning(
                        self,
                        "Encrypted config cleanup",
                        f"The profile was saved, but its unused Xray config remains stored. ({type(exc).__name__})",
                    )
            self._refresh_profiles(row)
        elif renamed_config:
            try:
                self.xray_config_store.rename(profile.name, original.name)
            except (OSError, ValueError):
                self.status_label.setText(
                    "Profile save failed and encrypted config rename-back also failed; "
                    "check the encrypted config store."
                )

    def _import_profiles(self) -> None:
        """Import validated metadata profiles, rejecting name collisions as a batch."""
        if not self.profile_storage_writable:
            return
        filename, _selected_filter = QFileDialog.getOpenFileName(
            self,
            "Import profiles",
            "",
            "ApnaWin profile files (*.json);;JSON files (*.json);;All files (*)",
        )
        if not filename:
            return
        try:
            imported = load_profiles(filename)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Import failed", f"Profiles were not imported.\n\n{exc}")
            return

        existing_names = {profile.name.casefold() for profile in self.profiles}
        collisions = [
            profile.name for profile in imported if profile.name.casefold() in existing_names
        ]
        if collisions:
            preview = ", ".join(collisions[:5])
            if len(collisions) > 5:
                preview += f", and {len(collisions) - 5} more"
            QMessageBox.warning(
                self,
                "Import conflict",
                "Import was cancelled because these profile names already exist: " + preview,
            )
            return

        if not imported:
            QMessageBox.information(self, "Import profiles", "The selected file contains no profiles.")
            return
        updated = [*self.profiles, *imported]
        if self._save_profiles(updated):
            self._refresh_profiles(len(updated) - 1)
            self.status_label.setText(f"Imported {len(imported)} profile(s).")

    def _import_share_link(self) -> None:
        if not self.profile_storage_writable:
            return
        raw, accepted = QInputDialog.getMultiLineText(
            self,
            "Import proxy share link",
            "Paste one VLESS, VMess, Trojan or Shadowsocks share link:",
        )
        if not accepted:
            return
        try:
            link = parse_share_link(raw)
            config = build_xray_tun_config(link)
            base_name = link.name
            name = base_name
            suffix = 2
            existing_names = {profile.name.casefold() for profile in self.profiles}
            while name.casefold() in existing_names:
                name = f"{base_name} ({suffix})"
                suffix += 1
            profile = ConnectionProfile(
                name=name,
                transport=Transport.XRAY,
                endpoint_host=link.server,
                endpoint_port=link.port,
            )
            config_bytes = (
                json.dumps(config, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode("utf-8")
            self.xray_config_store.save(name, config_bytes)
            updated = [*self.profiles, profile]
            if not self._save_profiles(updated):
                self.xray_config_store.remove(name)
                return
        except (OSError, ValueError, TypeError, KeyError) as exc:
            QMessageBox.warning(self, "Could not import share link", str(exc))
            return
        self._refresh_profiles(len(self.profiles) - 1)
        self.status_label.setText(
            f"Imported {link.protocol.upper()} profile. Press Connect to start the Xray TUN."
        )

    def _import_xray_config(self) -> None:
        """Import a full-tunnel Xray JSON config and encrypt it with current-user DPAPI."""
        if not self.profile_storage_writable:
            return
        row = self.profile_list.currentRow()
        if not 0 <= row < len(self.profiles):
            return
        profile = self.profiles[row]
        if profile.transport != Transport.XRAY:
            QMessageBox.warning(
                self,
                "Xray config",
                "Select an Xray profile before importing a TUN configuration.",
            )
            return
        filename, _selected_filter = QFileDialog.getOpenFileName(
            self,
            "Import Xray TUN configuration",
            "",
            "Xray JSON configuration (*.json);;JSON files (*.json);;All files (*)",
        )
        if not filename:
            return
        try:
            with Path(filename).open("rb") as stream:
                config_bytes = stream.read(MAX_XRAY_CONFIG_BYTES + 1)
            if len(config_bytes) > MAX_XRAY_CONFIG_BYTES:
                raise ValueError("Xray config exceeds the configured size limit")
            self.xray_config_store.save(profile.name, config_bytes)
        except (OSError, TypeError, ValueError) as exc:
            QMessageBox.warning(
                self,
                "Xray config import failed",
                "The configuration was not stored. No plaintext copy was created by ApnaWin. "
                f"({type(exc).__name__})",
            )
            return
        self.status_label.setText(
            f"Xray TUN config imported and encrypted for {profile.name}. "
            "Connect remains disabled until route/DNS rollback, leak-protection and end-to-end VPN acceptance tests pass."
        )
        self._show_selected_profile(row)

    def _export_profiles(self) -> None:
        """Export all currently loaded non-secret profile metadata."""
        if not self.profiles:
            return
        filename, _selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export profiles",
            "apnawin-profiles.json",
            "ApnaWin profile files (*.json);;JSON files (*.json)",
        )
        if not filename:
            return
        try:
            save_profiles(filename, self.profiles)
        except (OSError, TypeError, ValueError) as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self.status_label.setText(
            f"Exported {len(self.profiles)} profile(s). Xray credentials/configs are not included."
        )

    def _remove_profile(self) -> None:
        if not self.profile_storage_writable:
            return
        row = self.profile_list.currentRow()
        if not 0 <= row < len(self.profiles):
            return
        profile = self.profiles[row]
        answer = QMessageBox.question(
            self,
            "Remove profile",
            f"Remove the profile “{escape(profile.name, quote=True)}”?",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        updated = list(self.profiles)
        updated.pop(row)
        if self._save_profiles(updated):
            try:
                self.xray_config_store.remove(profile.name)
            except (OSError, ValueError) as exc:
                QMessageBox.warning(
                    self,
                    "Encrypted config cleanup",
                    f"The profile was removed, but its encrypted Xray config remains stored. ({type(exc).__name__})",
                )
            self._refresh_profiles(min(row, len(updated) - 1))


def main() -> int:
    """Start the GUI; --smoke-test initializes and closes it for CI packaging checks."""
    smoke_test = "--smoke-test" in sys.argv
    qt_args = [argument for argument in sys.argv if argument != "--smoke-test"]
    app = QApplication(qt_args)
    app.setOrganizationName("ApnaWin")
    app.setApplicationName("ApnaWin")
    window = MainWindow()
    window.show()
    if smoke_test:
        app.processEvents()
        window.close()
        return 0
    return app.exec()
