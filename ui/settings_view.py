# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 bharathkr1991
#
# Bodhi Studio is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Bodhi Studio is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

import boto3
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDoubleSpinBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from core.agent import (
    DEFAULT_MAX_TOOL_STEPS,
    DEFAULT_MAX_TURN_TOKENS,
    MAX_ALLOWED_TOOL_STEPS,
    MAX_ALLOWED_TURN_TOKENS,
    redact_secrets,
)
from core.config import (
    CONFIG_FILE,
    build_boto3_session,
    build_gemini_client,
    build_openai_compatible_client,
    get_secret_storage_status,
    save_settings,
    validate_endpoint_url,
)


class SettingsView(QScrollArea):
    settingsSaved = Signal(dict)

    GEMINI_PRESETS = [
        "gemini-4-hydrogen",
        "gemini-4-neon",
        "gemini-4-carbon",
        "gemini-3.8-flash",
        "gemini-3.5-flash-lite",
    ]

    OAI_PRESETS: dict[str, tuple[str, str]] = {
        "OpenAI (api.openai.com)": ("https://api.openai.com/v1", "gpt-4.1"),
        "Azure AI Foundry / Azure OpenAI v1": ("https://<resource-name>.openai.azure.com/openai/v1", "gpt-4.1"),
        "OpenRouter (openrouter.ai)": ("https://openrouter.ai/api/v1", "anthropic/claude-sonnet-4"),
        "Groq (api.groq.com)": ("https://api.groq.com/openai/v1", "llama-3.3-70b-versatile"),
        "DeepSeek (api.deepseek.com)": ("https://api.deepseek.com", "deepseek-chat"),
        "Mistral AI (api.mistral.ai)": ("https://api.mistral.ai/v1", "mistral-large-latest"),
        "Ollama Local (localhost:11434)": ("http://localhost:11434/v1", "qwen2.5-coder:14b"),
        "LM Studio Local (localhost:1234)": ("http://localhost:1234/v1", "local-model"),
        "Custom Endpoint": ("", ""),
    }

    def __init__(self, settings: dict, parent=None):
        super().__init__(parent)
        self.settings = settings
        self.setWidgetResizable(True)
        self.setStyleSheet("QScrollArea { background-color: #1e1e1e; border: none; }")

        container = QWidget()
        container.setStyleSheet("background-color: #1e1e1e; color: #cccccc;")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(28, 20, 28, 28)
        layout.setSpacing(16)

        header = QLabel("Settings — AI Provider, Credentials && Model Configuration")
        header.setStyleSheet("font-size: 18px; font-weight: bold; color: #ffffff;")
        sub = QLabel(
            f"Preferences stored at: {CONFIG_FILE}\n"
            f"API keys & tokens stored in: {get_secret_storage_status()}"
        )
        sub.setTextFormat(Qt.PlainText)
        sub.setWordWrap(True)
        sub.setStyleSheet("font-size: 11px; color: #858585;")
        layout.addWidget(header)
        layout.addWidget(sub)

        # --- Group 0: Provider Selection ---
        prov_group = QGroupBox("AI Backend Provider")
        prov_group.setStyleSheet(
            "QGroupBox { border: 1px solid #3c3c3c; border-radius: 4px; margin-top: 10px; "
            "padding-top: 14px; font-weight: bold; color: #9cdcfe; }"
        )
        prov_form = QFormLayout(prov_group)
        self.provider_combo = QComboBox()
        self.provider_combo.addItems([
            "Google Gemini / Vertex AI",
            "OpenAI-Compatible Endpoint",
            "AWS Bedrock (boto3)",
        ])
        saved_prov = settings.get("provider", "Google Gemini / Vertex AI")
        if saved_prov == "Google Gemini API":
            saved_prov = "Google Gemini / Vertex AI"
        self.provider_combo.setCurrentText(saved_prov)
        self.provider_combo.currentTextChanged.connect(self._on_provider_changed)
        prov_form.addRow("Active Provider:", self.provider_combo)
        layout.addWidget(prov_group)

        # --- Group 1A: Google Gemini / Vertex AI Configuration ---
        self.gemini_group = QGroupBox("Google Gemini / Vertex AI Configuration")
        self.gemini_group.setStyleSheet(
            "QGroupBox { border: 1px solid #3c3c3c; border-radius: 4px; margin-top: 10px; "
            "padding-top: 14px; font-weight: bold; color: #9cdcfe; }"
        )
        self.gem_form = QFormLayout(self.gemini_group)
        self.gem_form.setSpacing(10)

        self.gemini_auth_combo = QComboBox()
        self.gemini_auth_combo.addItems([
            "Gemini Developer API (API Key)",
            "Google Cloud Vertex AI (Project + Location)",
        ])
        self.gemini_auth_combo.setCurrentText(
            settings.get("gemini_auth_mode", "Gemini Developer API (API Key)")
        )
        self.gemini_auth_combo.currentTextChanged.connect(self._on_gemini_auth_changed)

        self.gemini_key_input = QLineEdit(settings.get("gemini_api_key", ""))
        self.gemini_key_input.setEchoMode(QLineEdit.Password)
        self.gemini_key_input.setPlaceholderText("AIzaSy... (from Google AI Studio)")

        self.gcp_project_input = QLineEdit(settings.get("gcp_project_id", ""))
        self.gcp_project_input.setPlaceholderText("Not required for API Key — enter GCP Project ID for Vertex AI")

        self.gcp_location_input = QLineEdit(settings.get("gcp_location", "global"))
        self.gcp_location_input.setPlaceholderText("Not required for API Key — e.g., global, us-central1")

        gem_btn_row = QHBoxLayout()
        self.fetch_gemini_btn = QPushButton("Verify & Fetch Available Gemini Models")
        self.fetch_gemini_btn.clicked.connect(self._fetch_gemini_models)

        self.gemini_status_lbl = QLabel("")
        self.gemini_status_lbl.setTextFormat(Qt.PlainText)
        self.gemini_status_lbl.setWordWrap(True)
        self.gemini_status_lbl.setStyleSheet("color: #858585; font-size: 12px;")

        gem_btn_row.addWidget(self.fetch_gemini_btn)
        gem_btn_row.addStretch()

        self.gem_form.addRow("Authentication Mode:", self.gemini_auth_combo)
        self.gem_form.addRow("Gemini API Key:", self.gemini_key_input)
        self.gem_form.addRow("GCP Project ID (Optional):", self.gcp_project_input)
        self.gem_form.addRow("Vertex Location (Optional):", self.gcp_location_input)
        self.gem_form.addRow("", gem_btn_row)
        self.gem_form.addRow("", self.gemini_status_lbl)
        layout.addWidget(self.gemini_group)

        # --- Group 1B: Universal OpenAI-Compatible Endpoint ---
        self.oai_group = QGroupBox("OpenAI-Compatible Endpoint (Cloud Gateways, Azure Foundry && Local)")
        self.oai_group.setStyleSheet(
            "QGroupBox { border: 1px solid #3c3c3c; border-radius: 4px; margin-top: 10px; "
            "padding-top: 14px; font-weight: bold; color: #9cdcfe; }"
        )
        oai_form = QFormLayout(self.oai_group)
        oai_form.setSpacing(10)

        self.oai_preset_combo = QComboBox()
        self.oai_preset_combo.addItems(list(self.OAI_PRESETS.keys()))
        self.oai_preset_combo.setCurrentText(settings.get("oai_preset", "OpenAI (api.openai.com)"))
        self.oai_preset_combo.currentTextChanged.connect(self._on_oai_preset_changed)

        self.oai_base_url_input = QLineEdit(settings.get("oai_base_url", "https://api.openai.com/v1"))
        self.oai_base_url_input.setPlaceholderText("https://api.openai.com/v1 (http:// allowed only for localhost)")

        self.oai_key_input = QLineEdit(settings.get("oai_api_key", ""))
        self.oai_key_input.setEchoMode(QLineEdit.Password)
        self.oai_key_input.setPlaceholderText("sk-... / Bearer token (leave blank for local Ollama / LM Studio)")

        oai_btn_row = QHBoxLayout()
        self.fetch_oai_btn = QPushButton("Verify Endpoint & List Available Models")
        self.fetch_oai_btn.clicked.connect(self._fetch_oai_models)

        self.oai_status_lbl = QLabel("")
        self.oai_status_lbl.setTextFormat(Qt.PlainText)
        self.oai_status_lbl.setWordWrap(True)
        self.oai_status_lbl.setStyleSheet("color: #858585; font-size: 12px;")

        oai_btn_row.addWidget(self.fetch_oai_btn)
        oai_btn_row.addStretch()

        oai_form.addRow("Endpoint Preset:", self.oai_preset_combo)
        oai_form.addRow("Base URL (HTTPS remote):", self.oai_base_url_input)
        oai_form.addRow("API Key / Token:", self.oai_key_input)
        oai_form.addRow("", oai_btn_row)
        oai_form.addRow("", self.oai_status_lbl)
        layout.addWidget(self.oai_group)

        # --- Group 1C: AWS Bedrock Credentials ---
        self.aws_group = QGroupBox("AWS Bedrock Authentication & Region")
        self.aws_group.setStyleSheet(
            "QGroupBox { border: 1px solid #3c3c3c; border-radius: 4px; margin-top: 10px; "
            "padding-top: 14px; font-weight: bold; color: #9cdcfe; }"
        )
        self.aws_form = QFormLayout(self.aws_group)
        self.aws_form.setSpacing(10)

        self.auth_mode_combo = QComboBox()
        self.auth_mode_combo.addItems([
            "Bedrock API Key (Bearer Token)",
            "Default Credential Chain (~/.aws or Env)",
            "Named AWS Profile",
            "Explicit Access Keys",
        ])
        self.auth_mode_combo.setCurrentText(settings.get("auth_mode", "Default Credential Chain (~/.aws or Env)"))
        self.auth_mode_combo.currentTextChanged.connect(self._on_auth_mode_changed)

        self.aws_bearer_input = QLineEdit(settings.get("aws_bearer_token", ""))
        self.aws_bearer_input.setEchoMode(QLineEdit.Password)
        self.aws_bearer_input.setPlaceholderText("ABSK... (Amazon Bedrock API Key for the selected region)")

        self.profile_combo = QComboBox()
        self.profile_combo.setEditable(True)
        self.profile_combo.addItems(boto3.Session().available_profiles or ["default"])
        self.profile_combo.setCurrentText(settings.get("aws_profile", "default"))

        self.access_key_input = QLineEdit(settings.get("aws_access_key_id", ""))
        self.access_key_input.setPlaceholderText("AKIA...")

        self.secret_key_input = QLineEdit(settings.get("aws_secret_access_key", ""))
        self.secret_key_input.setEchoMode(QLineEdit.Password)
        self.secret_key_input.setPlaceholderText("Enter AWS Secret Access Key")

        self.session_token_input = QLineEdit(settings.get("aws_session_token", ""))
        self.session_token_input.setEchoMode(QLineEdit.Password)
        self.session_token_input.setPlaceholderText("Optional (for temporary STS / SSO credentials)")

        self.region_input = QLineEdit(settings.get("aws_region", "ap-southeast-2"))
        self.region_input.setPlaceholderText("e.g., ap-southeast-2, us-east-1, us-west-2")

        self.aws_form.addRow("Authentication Method:", self.auth_mode_combo)
        self.aws_form.addRow("Bedrock API Key:", self.aws_bearer_input)
        self.aws_form.addRow("AWS Profile Name:", self.profile_combo)
        self.aws_form.addRow("AWS Access Key ID:", self.access_key_input)
        self.aws_form.addRow("AWS Secret Access Key:", self.secret_key_input)
        self.aws_form.addRow("AWS Session Token:", self.session_token_input)
        self.aws_form.addRow("AWS Bedrock Region:", self.region_input)

        test_row = QHBoxLayout()
        self.test_btn = QPushButton("Verify AWS / Bedrock Connection")
        self.test_btn.clicked.connect(self._test_aws_connection)

        self.fetch_models_btn = QPushButton("Fetch Active Bedrock Models in Region")
        self.fetch_models_btn.clicked.connect(self._fetch_bedrock_profiles)

        self.test_status_lbl = QLabel("")
        self.test_status_lbl.setTextFormat(Qt.PlainText)
        self.test_status_lbl.setWordWrap(True)
        self.test_status_lbl.setStyleSheet("color: #858585; font-size: 12px;")

        test_row.addWidget(self.test_btn)
        test_row.addWidget(self.fetch_models_btn)
        self.aws_form.addRow("", test_row)
        self.aws_form.addRow("", self.test_status_lbl)
        layout.addWidget(self.aws_group)

        # --- Group 2: Model, Inference & Safety Limits ---
        llm_group = QGroupBox("Active Model, Inference && Safety Limits")
        llm_group.setStyleSheet(
            "QGroupBox { border: 1px solid #3c3c3c; border-radius: 4px; margin-top: 10px; "
            "padding-top: 14px; font-weight: bold; color: #9cdcfe; }"
        )
        llm_form = QFormLayout(llm_group)
        llm_form.setSpacing(10)

        self.default_model_combo = QComboBox()
        self.default_model_combo.setEditable(True)
        self.default_model_combo.lineEdit().setPlaceholderText(
            "Fetch models above or enter any Model / Deployment / Inference Profile ID..."
        )
        saved_model = settings.get("default_model", "").strip()
        if saved_model:
            self.default_model_combo.addItem(saved_model)
            self.default_model_combo.setCurrentText(saved_model)

        self.max_tokens_spin = QSpinBox()
        self.max_tokens_spin.setRange(256, 65536)
        self.max_tokens_spin.setSingleStep(512)
        self.max_tokens_spin.setValue(int(settings.get("max_tokens", 32768)))

        self.temp_spin = QDoubleSpinBox()
        self.temp_spin.setRange(0.0, 2.0)
        self.temp_spin.setSingleStep(0.05)
        self.temp_spin.setValue(float(settings.get("temperature", 0.2)))

        self.max_steps_spin = QSpinBox()
        self.max_steps_spin.setRange(1, MAX_ALLOWED_TOOL_STEPS)
        self.max_steps_spin.setValue(int(settings.get("max_tool_steps", DEFAULT_MAX_TOOL_STEPS)))

        self.max_turn_tokens_spin = QSpinBox()
        self.max_turn_tokens_spin.setRange(10_000, MAX_ALLOWED_TURN_TOKENS)
        self.max_turn_tokens_spin.setSingleStep(25_000)
        self.max_turn_tokens_spin.setValue(int(settings.get("max_turn_tokens", DEFAULT_MAX_TURN_TOKENS)))

        self.searxng_input = QLineEdit(settings.get("searxng_url", ""))
        self.searxng_input.setPlaceholderText("Optional: https://searx.example.com or http://localhost:8080")

        llm_form.addRow("Active Model ID:", self.default_model_combo)
        llm_form.addRow("Max Output Tokens:", self.max_tokens_spin)
        llm_form.addRow("Temperature:", self.temp_spin)
        llm_form.addRow("Max Tool Steps / Turn:", self.max_steps_spin)
        llm_form.addRow("Max Token Budget / Turn:", self.max_turn_tokens_spin)
        llm_form.addRow("SearXNG Instance URL:", self.searxng_input)
        layout.addWidget(llm_group)

        save_row = QHBoxLayout()
        save_btn = QPushButton("Save Configuration")
        save_btn.setProperty("variant", "primary")
        save_btn.clicked.connect(self._save_clicked)

        self.save_status_lbl = QLabel("")
        self.save_status_lbl.setTextFormat(Qt.PlainText)
        self.save_status_lbl.setWordWrap(True)
        self.save_status_lbl.setStyleSheet("color: #858585; font-size: 12px;")

        save_row.addWidget(save_btn)
        save_row.addWidget(self.save_status_lbl, 1)
        layout.addLayout(save_row)
        layout.addStretch()

        self.setWidget(container)
        self._on_gemini_auth_changed(self.gemini_auth_combo.currentText())
        self._on_auth_mode_changed(self.auth_mode_combo.currentText())
        self._on_provider_changed(self.provider_combo.currentText(), initial=True)

    def _on_provider_changed(self, provider: str, initial: bool = False):
        is_gemini = provider == "Google Gemini / Vertex AI"
        is_oai = provider == "OpenAI-Compatible Endpoint"
        is_aws = provider == "AWS Bedrock (boto3)"

        self.gemini_group.setVisible(is_gemini)
        self.oai_group.setVisible(is_oai)
        self.aws_group.setVisible(is_aws)

        if not initial:
            self.default_model_combo.clear()
            if is_gemini:
                self.default_model_combo.addItems(self.GEMINI_PRESETS)
                self.default_model_combo.setCurrentText(self.GEMINI_PRESETS[0])
            elif is_oai:
                _, sample_model = self.OAI_PRESETS.get(self.oai_preset_combo.currentText(), ("", ""))
                if sample_model:
                    self.default_model_combo.addItem(sample_model)
                    self.default_model_combo.setCurrentText(sample_model)

    def _on_gemini_auth_changed(self, mode: str):
        is_vertex = mode == "Google Cloud Vertex AI (Project + Location)"
        self.gem_form.setRowVisible(self.gemini_key_input, not is_vertex)
        self.gem_form.setRowVisible(self.gcp_project_input, is_vertex)
        self.gem_form.setRowVisible(self.gcp_location_input, is_vertex)

    def _on_oai_preset_changed(self, preset_name: str):
        base_url, sample_model = self.OAI_PRESETS.get(preset_name, ("", ""))
        if base_url:
            self.oai_base_url_input.setText(base_url)
        if sample_model:
            self.default_model_combo.clear()
            self.default_model_combo.addItem(sample_model)
            self.default_model_combo.setCurrentText(sample_model)

    def _on_auth_mode_changed(self, mode: str):
        is_bearer = mode == "Bedrock API Key (Bearer Token)"
        is_profile = mode == "Named AWS Profile"
        is_keys = mode == "Explicit Access Keys"

        self.aws_form.setRowVisible(self.aws_bearer_input, is_bearer)
        self.aws_form.setRowVisible(self.profile_combo, is_profile)
        self.aws_form.setRowVisible(self.access_key_input, is_keys)
        self.aws_form.setRowVisible(self.secret_key_input, is_keys)
        self.aws_form.setRowVisible(self.session_token_input, is_keys)

    def _collect_form_data(self) -> dict:
        return {
            "provider": self.provider_combo.currentText(),
            "gemini_auth_mode": self.gemini_auth_combo.currentText(),
            "gemini_api_key": self.gemini_key_input.text().strip(),
            "gcp_project_id": self.gcp_project_input.text().strip(),
            "gcp_location": self.gcp_location_input.text().strip() or "global",
            "oai_preset": self.oai_preset_combo.currentText(),
            "oai_base_url": self.oai_base_url_input.text().strip(),
            "oai_api_key": self.oai_key_input.text().strip(),
            "auth_mode": self.auth_mode_combo.currentText(),
            "aws_bearer_token": self.aws_bearer_input.text().strip(),
            "aws_profile": self.profile_combo.currentText().strip(),
            "aws_access_key_id": self.access_key_input.text().strip(),
            "aws_secret_access_key": self.secret_key_input.text().strip(),
            "aws_session_token": self.session_token_input.text().strip(),
            "aws_region": self.region_input.text().strip() or "ap-southeast-2",
            "default_model": self.default_model_combo.currentText().strip(),
            "max_tokens": self.max_tokens_spin.value(),
            "temperature": round(self.temp_spin.value(), 2),
            "max_tool_steps": self.max_steps_spin.value(),
            "max_turn_tokens": self.max_turn_tokens_spin.value(),
            "searxng_url": self.searxng_input.text().strip(),
            "editor_font_size": int(self.settings.get("editor_font_size", 14)),
            "chat_font_size": int(self.settings.get("chat_font_size", 13)),
            "trusted_workspaces": list(self.settings.get("trusted_workspaces") or []),
        }

    def _fetch_gemini_models(self):
        cfg = self._collect_form_data()
        self.fetch_gemini_btn.setEnabled(False)
        self.gemini_status_lbl.setStyleSheet("color: #9cdcfe;")
        self.gemini_status_lbl.setText("Connecting & listing compatible Gemini models...")
        QApplication.processEvents()
        try:
            excluded_markers = ("-live", "live-", "embedding", "imagen", "veo", "tts", "aqa", "bisect")
            client = build_gemini_client(cfg, timeout_ms=30_000)
            try:
                models = []
                for m in client.models.list():
                    name = getattr(m, "name", "")
                    if "/" in name:
                        name = name.rsplit("/", 1)[-1]
                    lower_name = name.lower()
                    if "gemini" not in lower_name:
                        continue
                    if any(bad in lower_name for bad in excluded_markers):
                        continue

                    actions = getattr(m, "supported_actions", None) or getattr(m, "supported_generation_methods", None) or []
                    if actions and not any("generatecontent" in str(a).lower() and "bidi" not in str(a).lower() for a in actions):
                        continue

                    models.append(name)
            finally:
                client.close()

            if not models:
                models = self.GEMINI_PRESETS

            prev = self.default_model_combo.currentText().strip()
            self.default_model_combo.clear()
            self.default_model_combo.addItems(models)
            if prev in models:
                self.default_model_combo.setCurrentText(prev)
            elif "gemini-4-hydrogen" in models:
                self.default_model_combo.setCurrentText("gemini-4-hydrogen")

            self.gemini_status_lbl.setStyleSheet("color: #4ec9b0;")
            self.gemini_status_lbl.setText(f"Connected! Loaded {len(models)} compatible Gemini models.")
        except Exception as exc:
            self.gemini_status_lbl.setStyleSheet("color: #f44747;")
            self.gemini_status_lbl.setText(f"Failed: {redact_secrets(str(exc), cfg)}")
        finally:
            self.fetch_gemini_btn.setEnabled(True)

    def _fetch_oai_models(self):
        cfg = self._collect_form_data()
        self.fetch_oai_btn.setEnabled(False)
        self.oai_status_lbl.setStyleSheet("color: #9cdcfe;")
        try:
            validated_url = validate_endpoint_url(cfg["oai_base_url"], allow_local_http=True)
            cfg["oai_base_url"] = validated_url
            self.oai_status_lbl.setText(f"Querying {validated_url}/models ...")
            QApplication.processEvents()

            client = build_openai_compatible_client(cfg)
            try:
                resp = client.models.list()
                models = sorted(
                    m.id for m in getattr(resp, "data", [])
                    if getattr(m, "id", None)
                    and not any(x in m.id.lower() for x in ("embedding", "whisper", "tts", "dall-e", "moderation"))
                )
            finally:
                client.close()

            if not models:
                self.oai_status_lbl.setStyleSheet("color: #ce9178;")
                self.oai_status_lbl.setText(
                    "Connected, but endpoint returned no model list (common for Azure deployments). "
                    "Type your Deployment / Model ID directly into 'Active Model ID' below."
                )
                return

            prev = self.default_model_combo.currentText().strip()
            self.default_model_combo.clear()
            self.default_model_combo.addItems(models)
            if prev in models:
                self.default_model_combo.setCurrentText(prev)

            self.oai_status_lbl.setStyleSheet("color: #4ec9b0;")
            self.oai_status_lbl.setText(f"Connected! Loaded {len(models)} models from endpoint.")
        except Exception as exc:
            self.oai_status_lbl.setStyleSheet("color: #f44747;")
            self.oai_status_lbl.setText(f"Failed: {redact_secrets(str(exc), cfg)}")
        finally:
            self.fetch_oai_btn.setEnabled(True)

    def _test_aws_connection(self):
        cfg = self._collect_form_data()
        self.test_btn.setEnabled(False)
        self.fetch_models_btn.setEnabled(False)
        self.test_status_lbl.setStyleSheet("color: #9cdcfe;")
        self.test_status_lbl.setText("Verifying AWS / Bedrock credentials...")
        QApplication.processEvents()
        try:
            sess = build_boto3_session(cfg)
            if cfg.get("auth_mode") == "Bedrock API Key (Bearer Token)":
                resp = sess.client("bedrock").list_foundation_models(byOutputModality="TEXT")
                count = len(resp.get("modelSummaries", []))
                self.test_status_lbl.setStyleSheet("color: #4ec9b0;")
                self.test_status_lbl.setText(
                    f"Connected with Bedrock API Key in {cfg['aws_region']} ({count} text models accessible)."
                )
            else:
                ident = sess.client("sts").get_caller_identity()
                self.test_status_lbl.setStyleSheet("color: #4ec9b0;")
                self.test_status_lbl.setText(f"Connected: {ident['Arn']} (Account {ident['Account']})")
        except Exception as exc:
            self.test_status_lbl.setStyleSheet("color: #f44747;")
            self.test_status_lbl.setText(f"Failed: {redact_secrets(str(exc), cfg)}")
        finally:
            self.test_btn.setEnabled(True)
            self.fetch_models_btn.setEnabled(True)

    def _fetch_bedrock_profiles(self):
        cfg = self._collect_form_data()
        self.test_btn.setEnabled(False)
        self.fetch_models_btn.setEnabled(False)
        self.test_status_lbl.setStyleSheet("color: #9cdcfe;")
        self.test_status_lbl.setText(f"Querying Bedrock models & inference profiles in {cfg['aws_region']}...")
        QApplication.processEvents()
        try:
            sess = build_boto3_session(cfg)
            bedrock_mgmt = sess.client("bedrock")
            models: list[str] = []
            try:
                resp = bedrock_mgmt.list_inference_profiles(maxResults=50)
                models.extend(
                    p["inferenceProfileId"]
                    for p in resp.get("inferenceProfileSummaries", [])
                    if p.get("status") == "ACTIVE"
                )
            except Exception:
                pass

            if not models:
                fm_resp = bedrock_mgmt.list_foundation_models(byOutputModality="TEXT")
                models = sorted(
                    m["modelId"]
                    for m in fm_resp.get("modelSummaries", [])
                    if m.get("modelLifecycle", {}).get("status") == "ACTIVE"
                )

            if not models:
                self.test_status_lbl.setStyleSheet("color: #ce9178;")
                self.test_status_lbl.setText("No active Bedrock models/profiles returned in this region.")
                return

            prev = self.default_model_combo.currentText().strip()
            self.default_model_combo.clear()
            self.default_model_combo.addItems(models)
            if prev in models:
                self.default_model_combo.setCurrentText(prev)

            self.test_status_lbl.setStyleSheet("color: #4ec9b0;")
            self.test_status_lbl.setText(f"Loaded {len(models)} active Bedrock models/profiles for {cfg['aws_region']}.")
        except Exception as exc:
            self.test_status_lbl.setStyleSheet("color: #f44747;")
            self.test_status_lbl.setText(f"Failed to list models: {redact_secrets(str(exc), cfg)}")
        finally:
            self.test_btn.setEnabled(True)
            self.fetch_models_btn.setEnabled(True)

    def _save_clicked(self):
        cfg = self._collect_form_data()
        try:
            if cfg["provider"] == "OpenAI-Compatible Endpoint" and cfg["oai_base_url"]:
                cfg["oai_base_url"] = validate_endpoint_url(cfg["oai_base_url"], allow_local_http=True)
            if cfg["searxng_url"]:
                cfg["searxng_url"] = validate_endpoint_url(cfg["searxng_url"], allow_local_http=True)
            save_settings(cfg)
        except Exception as exc:
            self.save_status_lbl.setStyleSheet("color: #f44747; font-size: 12px;")
            self.save_status_lbl.setText(f"Could not save: {redact_secrets(str(exc), cfg)}")
            return

        self.settings = cfg
        self.save_status_lbl.setStyleSheet("color: #4ec9b0; font-size: 12px;")
        self.save_status_lbl.setText("Configuration saved securely.")
        self.settingsSaved.emit(cfg)
