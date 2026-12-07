"""SOC Analyst Dashboard — Network Flow Threat Detection & Public Cloud Demonstration."""
from __future__ import annotations

import os
from pathlib import Path
import platform
import sys
from typing import Any
import uuid

import altair as alt
import joblib
import numpy as np
import pandas as pd
import sklearn
import streamlit as st

from threat_detection.alerts import (
    STATIC_ANALYST_CHECKLIST,
    validate_source_namespace,
)
from threat_detection.cloud_demo import (
    PUBLIC_DEMO_INPUT_SOURCES,
    ensure_cloud_demo_model,
    is_public_demo_mode,
    verify_cloud_demo_artifact_intact,
)
from threat_detection.dashboard import (
    DASHBOARD_SECTIONS,
    MAX_UPLOAD_BYTES,
    MAX_UPLOAD_ROWS,
    SAFE_DOWNLOAD_FILENAMES,
    build_alert_detail_payload,
    build_export_payloads,
    compute_analysis_context_key,
    compute_hypothetical_burden_projection,
    compute_monitoring_chart_frames,
    filter_alerts_dataframe,
    list_saved_detection_batches,
    load_and_validate_input_source,
    load_verified_historical_evaluation_bundle,
    reopen_saved_batch,
    run_dashboard_analysis,
    save_dashboard_batch,
    submit_dashboard_triage_decision,
)
from threat_detection.model_registry import (
    EVALUATED_V2_PROFILE,
    LEGACY_V1_PROFILE,
    load_operational_model,
    resolve_model_profile,
)
from threat_detection.schema import FEATURES
from threat_detection.triage import ALLOWED_TRIAGE_TRANSITIONS, MAX_ANALYST_NOTE_LENGTH

PROJECT_ROOT = Path('.').resolve()


def _sanitize_ui_error(exc: Exception | str) -> str:
    """Strip local workstation/project root paths from user-facing error text."""
    msg = str(exc)
    root_win = str(PROJECT_ROOT)
    root_posix = PROJECT_ROOT.as_posix()
    for prefix in (root_win + '\\', root_win + '/', root_win, root_posix + '/', root_posix):
        msg = msg.replace(prefix, '')
    return msg.replace('\\', '/')

# Static-only dark cybersecurity CSS (never interpolate dynamic or untrusted values here)
_SOC_DARK_CSS = """
<style>
:root {
    --soc-bg-main: #0B1120;
    --soc-bg-sidebar: #111827;
    --soc-bg-surface: #1E293B;
    --soc-bg-card: #111C33;
    --soc-border: #334155;
    --soc-text-primary: #F1F5F9;
    --soc-text-secondary: #CBD5E1;
    --soc-text-muted: #94A3B8;
    --soc-accent: #38BDF8;
}

.stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
    background-color: var(--soc-bg-main);
    color: var(--soc-text-primary);
}
[data-testid="stHeader"] {
    background-color: var(--soc-bg-main);
    border-bottom: 1px solid var(--soc-border);
}
[data-testid="stSidebar"] {
    background-color: var(--soc-bg-sidebar);
    border-right: 1px solid var(--soc-border);
}
[data-testid="stSidebar"] h1,
[data-testid="stSidebar"] h2,
[data-testid="stSidebar"] h3,
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p,
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] span,
[data-testid="stSidebar"] [data-testid="stWidgetLabel"] p,
[data-testid="stSidebar"] [data-testid="stWidgetLabel"] span,
[data-testid="stSidebar"] [data-testid="stRadio"] label p,
[data-testid="stSidebar"] [data-testid="stRadio"] label span {
    color: var(--soc-text-primary);
}
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] p {
    color: var(--soc-text-muted);
}

/* Selected sidebar navigation pill highlight */
[data-testid="stSidebar"] [role="radiogroup"] label {
    border-radius: 6px;
    padding: 0.28rem 0.5rem;
    margin-bottom: 0.15rem;
    border: 1px solid transparent;
    transition: background-color 0.15s ease, border-color 0.15s ease;
}
[data-testid="stSidebar"] [role="radiogroup"] label:hover {
    background-color: #1E293B;
}
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) {
    background-color: #1E293B;
    border-color: var(--soc-accent);
}
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) p {
    color: #FFFFFF !important;
    font-weight: 600;
}

/* Headings, labels, markdown, and captions */
[data-testid="stWidgetLabel"] p,
[data-testid="stWidgetLabel"] span,
[data-testid="stMain"] .stMarkdown p,
[data-testid="stMain"] .stMarkdown li,
[data-testid="stMain"] .stMarkdown strong,
[data-testid="stCheckbox"] label p,
h1, h2, h3, h4 {
    color: var(--soc-text-primary);
}
[data-testid="stCaptionContainer"],
[data-testid="stCaptionContainer"] p,
[data-testid="stCaptionContainer"] span {
    color: var(--soc-text-muted);
}

/* High-contrast alert / notification containers (WCAG AA dark surfaces + light text) */
[data-testid="stAlert"] {
    background-color: transparent;
}
[data-testid="stAlertContainer"] {
    background-color: #172554 !important;
    border: 1px solid #1D4ED8 !important;
    border-left: 4px solid #38BDF8 !important;
    border-radius: 8px !important;
    color: #BAE6FD !important;
}
[data-testid="stAlertContainer"] p,
[data-testid="stAlertContainer"] li,
[data-testid="stAlertContainer"] span,
[data-testid="stAlertContainer"] strong,
[data-testid="stAlertContainer"] div,
[data-testid="stAlertContainer"] svg {
    color: #BAE6FD !important;
}
[data-testid="stAlertContainer"] code {
    background-color: #1E3A8A !important;
    color: #E0F2FE !important;
}

/* Success alerts */
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]),
[data-testid="stAlertContainer"].stAlertSuccess {
    background-color: #052E16 !important;
    border: 1px solid #166534 !important;
    border-left: 4px solid #22C55E !important;
    color: #86EFAC !important;
}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]) p,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]) li,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]) span,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]) strong,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]) div,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]) svg {
    color: #86EFAC !important;
}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentSuccess"]) code {
    background-color: #14532D !important;
    color: #DCFCE7 !important;
}

/* Error alerts */
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]),
[data-testid="stAlertContainer"].stAlertError {
    background-color: #450A0A !important;
    border: 1px solid #991B1B !important;
    border-left: 4px solid #EF4444 !important;
    color: #FCA5A5 !important;
}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]) p,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]) li,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]) span,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]) strong,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]) div,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]) svg {
    color: #FCA5A5 !important;
}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentError"]) code {
    background-color: #7F1D1D !important;
    color: #FEE2E2 !important;
}

/* Warning alerts */
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]),
[data-testid="stAlertContainer"].stAlertWarning {
    background-color: #422006 !important;
    border: 1px solid #854D0E !important;
    border-left: 4px solid #F59E0B !important;
    color: #FCD34D !important;
}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]) p,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]) li,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]) span,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]) strong,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]) div,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]) svg {
    color: #FCD34D !important;
}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentWarning"]) code {
    background-color: #78350F !important;
    color: #FEF3C7 !important;
}

/* Info alerts */
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]),
[data-testid="stAlertContainer"].stAlertInfo {
    background-color: #172554 !important;
    border: 1px solid #1D4ED8 !important;
    border-left: 4px solid #38BDF8 !important;
    color: #BAE6FD !important;
}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]) p,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]) li,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]) span,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]) strong,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]) div,
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]) svg {
    color: #BAE6FD !important;
}
[data-testid="stAlertContainer"]:has([data-testid="stAlertContentInfo"]) code {
    background-color: #1E3A8A !important;
    color: #E0F2FE !important;
}

/* Inline code, code blocks, and JSON panels */
.stApp code {
    background-color: var(--soc-bg-surface);
    color: var(--soc-accent);
    border-radius: 4px;
    padding: 0.1rem 0.35rem;
}
[data-testid="stCode"] pre {
    background-color: #0F172A !important;
    border: 1px solid var(--soc-border) !important;
    border-radius: 8px !important;
    color: var(--soc-text-primary) !important;
}
[data-testid="stJson"] {
    background-color: #0F172A !important;
    border: 1px solid var(--soc-border) !important;
    border-radius: 8px !important;
    padding: 0.45rem 0.65rem !important;
}
[data-testid="stJson"] .react-json-view {
    background-color: #0F172A !important;
    color: #E2E8F0 !important;
}
[data-testid="stJson"] .brace-row,
[data-testid="stJson"] .brace-row span,
[data-testid="stJson"] .array-group-brace,
[data-testid="stJson"] .object-meta-data,
[data-testid="stJson"] .object-size {
    color: #94A3B8 !important;
}
[data-testid="stJson"] .object-key,
[data-testid="stJson"] .object-key span,
[data-testid="stJson"] .array-key,
[data-testid="stJson"] .array-key span {
    color: #38BDF8 !important;
}
[data-testid="stJson"] .variable-value,
[data-testid="stJson"] .variable-value span,
[data-testid="stJson"] .object-value,
[data-testid="stJson"] .object-value span {
    color: #86EFAC !important;
}
[data-testid="stJson"] .string-value,
[data-testid="stJson"] .string-value span,
[data-testid="stJson"] .object-value .string-value,
[data-testid="stJson"] .object-value .string-value span {
    color: #FDBA74 !important;
}
[data-testid="stJson"] svg {
    fill: #94A3B8 !important;
    color: #94A3B8 !important;
}

/* Metric cards */
[data-testid="stMetric"] {
    background-color: var(--soc-bg-card);
    border: 1px solid var(--soc-border);
    border-radius: 8px;
    padding: 0.75rem 0.9rem;
}
[data-testid="stMetricLabel"],
[data-testid="stMetricLabel"] p {
    color: var(--soc-text-muted);
    font-size: 0.85rem;
}
[data-testid="stMetricValue"] {
    color: #F8FAFC;
    font-size: 1.4rem;
}

/* Form controls: inputs, selects, dropdown popovers, uploaders, file chips, expanders */
[data-baseweb="select"] > div,
[data-baseweb="base-input"],
[data-baseweb="base-input"] > div,
[data-baseweb="input"] > div,
[data-baseweb="textarea"] > div,
[data-testid="stNumberInputContainer"] {
    background-color: var(--soc-bg-surface) !important;
    border-color: var(--soc-border) !important;
    color: var(--soc-text-primary) !important;
}
[data-baseweb="select"] span,
[data-baseweb="select"] div,
[data-baseweb="select"] input,
[data-baseweb="base-input"] input,
[data-baseweb="input"] input,
[data-baseweb="textarea"] textarea {
    color: var(--soc-text-primary) !important;
    -webkit-text-fill-color: var(--soc-text-primary) !important;
}
[data-baseweb="select"] svg,
[data-baseweb="base-input"] svg {
    fill: var(--soc-text-secondary) !important;
    color: var(--soc-text-secondary) !important;
}
[data-baseweb="tag"] {
    background-color: #0369A1 !important;
    border: 1px solid #38BDF8 !important;
    color: #F8FAFC !important;
}
[data-baseweb="tag"] span,
[data-baseweb="tag"] svg {
    color: #F8FAFC !important;
    fill: #F8FAFC !important;
}
[data-baseweb="popover"],
[data-baseweb="popover"] ul,
[role="listbox"] {
    background-color: var(--soc-bg-surface) !important;
    border: 1px solid var(--soc-border) !important;
}
[role="option"] {
    background-color: var(--soc-bg-surface) !important;
    color: var(--soc-text-primary) !important;
}
[role="option"]:hover,
[role="option"][aria-selected="true"] {
    background-color: #263554 !important;
    color: #FFFFFF !important;
}
[data-testid="stFileUploaderDropzone"] {
    background-color: var(--soc-bg-surface) !important;
    border: 1px dashed var(--soc-border) !important;
    color: var(--soc-text-primary) !important;
}
[data-testid="stFileUploaderDropzone"] span,
[data-testid="stFileUploaderDropzone"] small {
    color: var(--soc-text-secondary) !important;
}
[data-testid="stFileUploaderFile"],
[data-testid="stUploadedFile"] {
    background-color: var(--soc-bg-surface) !important;
    border: 1px solid var(--soc-border) !important;
    border-radius: 6px !important;
    color: var(--soc-text-primary) !important;
}
[data-testid="stFileUploaderFileName"],
[data-testid="stFileUploaderFile"] span,
[data-testid="stFileUploaderFile"] small,
[data-testid="stFileUploaderFile"] div,
[data-testid="stUploadedFile"] span,
[data-testid="stUploadedFile"] small,
[data-testid="stUploadedFile"] div {
    color: var(--soc-text-primary) !important;
}
[data-testid="stFileUploaderFile"] svg,
[data-testid="stUploadedFile"] svg {
    fill: var(--soc-text-secondary) !important;
    color: var(--soc-text-secondary) !important;
}
[data-testid="stExpander"] {
    background-color: var(--soc-bg-card) !important;
    border: 1px solid var(--soc-border) !important;
    border-radius: 8px !important;
}
[data-testid="stExpander"] details {
    background-color: var(--soc-bg-card) !important;
}
[data-testid="stExpander"] summary,
[data-testid="stExpander"] summary:hover,
[data-testid="stExpander"] summary:focus,
[data-testid="stExpander"] summary:focus-visible,
[data-testid="stExpander"] summary:active,
[data-testid="stExpander"] details[open] > summary {
    background-color: var(--soc-bg-surface) !important;
    color: var(--soc-text-primary) !important;
    border-radius: 8px !important;
}
[data-testid="stExpander"] summary p,
[data-testid="stExpander"] summary span,
[data-testid="stExpander"] summary div {
    color: var(--soc-text-primary) !important;
}
[data-testid="stExpander"] summary svg {
    fill: var(--soc-accent) !important;
    color: var(--soc-accent) !important;
}
[data-testid="stExpanderDetails"] {
    background-color: var(--soc-bg-card) !important;
    color: var(--soc-text-primary) !important;
}

/* Buttons (primary, secondary, download, disabled) */
button[data-testid="stBaseButton-primary"] {
    background-color: #0284C7 !important;
    color: #FFFFFF !important;
    border: 1px solid #38BDF8 !important;
}
button[data-testid="stBaseButton-primary"]:hover {
    background-color: #0369A1 !important;
}
button[data-testid="stBaseButton-secondary"],
[data-testid="stDownloadButton"] button {
    background-color: var(--soc-bg-surface) !important;
    color: #F8FAFC !important;
    border: 1px solid var(--soc-accent) !important;
}
button[data-testid="stBaseButton-secondary"]:hover,
[data-testid="stDownloadButton"] button:hover {
    background-color: #263554 !important;
    color: #FFFFFF !important;
}
button[data-testid="stBaseButton-primary"]:disabled,
button[data-testid="stBaseButton-secondary"]:disabled,
[data-testid="stDownloadButton"] button:disabled {
    background-color: #1E293B !important;
    color: #94A3B8 !important;
    border-color: #334155 !important;
    opacity: 0.85 !important;
}

/* Tabs, forms, tables, and analyst inspector cards */
[data-testid="stTabs"] button p {
    color: var(--soc-text-secondary);
}
[data-testid="stTabs"] button[aria-selected="true"] p {
    color: var(--soc-accent) !important;
    font-weight: 600;
}
[data-testid="stForm"] {
    background-color: #0F172A;
    border: 1px solid var(--soc-border);
    border-radius: 8px;
    padding: 1rem;
}
[data-testid="stDataFrame"] {
    border: 1px solid var(--soc-border);
    border-radius: 8px;
}
.soc-banner {
    background: linear-gradient(90deg, #0F172A 0%, #16223B 100%);
    border: 1px solid #263554;
    border-left: 4px solid var(--soc-accent);
    border-radius: 10px;
    padding: 1rem 1.25rem;
    margin-bottom: 1rem;
    text-align: center;
}
.soc-banner-title {
    color: #F8FAFC;
    font-size: 1.32rem;
    font-weight: 700;
    letter-spacing: 0.01em;
    margin-bottom: 0.25rem;
}
.soc-banner-sub {
    color: var(--soc-text-secondary);
    font-size: 0.95rem;
    font-weight: 500;
    margin-bottom: 0;
}
[data-testid="stElementContainer"]:has(.kpi-tag) {
    display: none !important;
}
[data-testid="stColumn"]:has(.kpi-blue) [data-testid="stMetric"] {
    border-top: 3px solid #38BDF8 !important;
    background: linear-gradient(180deg, rgba(56, 189, 248, 0.10) 0%, #111C33 55%) !important;
}
[data-testid="stColumn"]:has(.kpi-red) [data-testid="stMetric"],
[data-testid="stColumn"]:has(.kpi-crimson) [data-testid="stMetric"] {
    border-top: 3px solid #EF4444 !important;
    background: linear-gradient(180deg, rgba(239, 68, 68, 0.10) 0%, #111C33 55%) !important;
}
[data-testid="stColumn"]:has(.kpi-amber) [data-testid="stMetric"],
[data-testid="stColumn"]:has(.kpi-orange) [data-testid="stMetric"] {
    border-top: 3px solid #F59E0B !important;
    background: linear-gradient(180deg, rgba(245, 158, 11, 0.10) 0%, #111C33 55%) !important;
}
[data-testid="stColumn"]:has(.kpi-green) [data-testid="stMetric"] {
    border-top: 3px solid #22C55E !important;
    background: linear-gradient(180deg, rgba(34, 197, 94, 0.10) 0%, #111C33 55%) !important;
}
[data-testid="stColumn"]:has(.kpi-tag) [data-testid="stMetric"] {
    padding: 0.9rem 1.05rem !important;
    border-radius: 10px !important;
}
[data-testid="stColumn"]:has(.kpi-tag) [data-testid="stMetricLabel"] p {
    font-size: 0.88rem !important;
    font-weight: 600 !important;
    color: var(--soc-text-secondary) !important;
}
[data-testid="stColumn"]:has(.kpi-blue) [data-testid="stMetricLabel"] p::before {
    content: "● ";
    color: #38BDF8;
}
[data-testid="stColumn"]:has(.kpi-red) [data-testid="stMetricLabel"] p::before,
[data-testid="stColumn"]:has(.kpi-crimson) [data-testid="stMetricLabel"] p::before {
    content: "▲ ";
    color: #EF4444;
}
[data-testid="stColumn"]:has(.kpi-amber) [data-testid="stMetricLabel"] p::before,
[data-testid="stColumn"]:has(.kpi-orange) [data-testid="stMetricLabel"] p::before {
    content: "◆ ";
    color: #F59E0B;
}
[data-testid="stColumn"]:has(.kpi-green) [data-testid="stMetricLabel"] p::before {
    content: "✔ ";
    color: #22C55E;
}
[data-testid="stColumn"]:has(.kpi-tag) [data-testid="stMetricValue"] {
    font-size: 1.85rem !important;
    font-weight: 700 !important;
    color: #F8FAFC !important;
}
[data-testid="stVegaLiteChart"] {
    background-color: #0F172A !important;
    border: 1px solid var(--soc-border) !important;
    border-radius: 10px !important;
    padding: 0.5rem 0.5rem 0.25rem 0.5rem !important;
    overflow: hidden !important;
}
.soc-gauge-card {
    background-color: var(--soc-bg-card);
    border: 1px solid var(--soc-border);
    border-radius: 8px;
    padding: 0.85rem 1rem;
    margin: 0.5rem 0 0.75rem 0;
}
.soc-gauge-title {
    color: var(--soc-text-primary);
    font-size: 0.86rem;
    font-weight: 600;
    margin-bottom: 0.55rem;
}
.soc-gauge-track {
    position: relative;
    display: flex;
    width: 100%;
    height: 18px;
    border-radius: 6px;
    overflow: hidden;
    border: 1px solid var(--soc-border);
    background-color: #0F172A;
}
.soc-gauge-marker {
    position: absolute;
    top: -4px;
    bottom: -4px;
    width: 4px;
    background-color: #F8FAFC;
    border: 1px solid #0B1120;
    box-shadow: 0 0 6px rgba(56, 189, 248, 0.9);
    transform: translateX(-50%);
}
.soc-gauge-legend {
    display: flex;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 0.5rem;
    margin-top: 0.5rem;
    font-size: 0.78rem;
    color: var(--soc-text-secondary);
}
.soc-prop-track {
    display: flex;
    width: 100%;
    height: 12px;
    border-radius: 6px;
    overflow: hidden;
    border: 1px solid var(--soc-border);
    background-color: #0F172A;
    margin: 0.25rem 0 0.55rem 0;
}
.soc-sidebar-footer {
    border-top: 1px solid var(--soc-border);
    margin-top: 0.75rem;
    padding-top: 1rem;
    padding-bottom: 0.25rem;
    text-align: center;
    font-size: 0.82rem;
    line-height: 1.5;
    color: var(--soc-text-muted) !important;
}
.soc-sidebar-footer strong {
    color: var(--soc-text-secondary) !important;
    font-weight: 600;
}
</style>
"""


def _fmt_opt_float(val: Any, *, digits: int = 4, fallback: str = 'Loaded on run') -> str:
    if val is None or isinstance(val, bool):
        return fallback
    return f'{float(val):.{digits}f}'


PUBLIC_REPO_DOCS_URL = 'https://github.com/iamayushsaxena/AI-Cybersecurity-Threat-Detection#readme'
PUBLIC_EVAL_DOCS_URL = 'https://github.com/iamayushsaxena/AI-Cybersecurity-Threat-Detection/blob/main/docs/MODEL_EVALUATION.md'


def _resolve_domain_profile_availability(
    domain: str,
    *,
    public_demo: bool = False,
    cloud_descriptor: dict[str, Any] | None = None,
    cloud_error: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Inspect active model registry readiness without invoking local loaders for cloud demo baselines."""
    availability: dict[str, dict[str, Any]] = {}
    for prof in (EVALUATED_V2_PROFILE, LEGACY_V1_PROFILE):
        if public_demo and (domain != 'synthetic' or prof != LEGACY_V1_PROFILE):
            availability[prof] = {
                'ready': False,
                'descriptor': None,
                'model_dir': 'models',
                'error_type': 'ExcludedInPublicDemo',
                'excluded_in_public_demo': True,
                'technical_error': (
                    'Validated full-research models (Evaluated V2 and UNSW-NB15 benchmark artifacts) '
                    'are intentionally excluded from public demonstration hosting.'
                ),
            }
            continue
        if public_demo and domain == 'synthetic' and prof == LEGACY_V1_PROFILE:
            if cloud_descriptor is not None and cloud_error is None:
                desc = dict(cloud_descriptor)
                desc['is_cloud_demo_baseline'] = True
                availability[prof] = {
                    'ready': True,
                    'descriptor': desc,
                    'model_dir': str(Path(desc['resolved_artifact_path']).parent)
                    if desc.get('resolved_artifact_path')
                    else 'models',
                    'error_type': None,
                    'technical_error': None,
                }
            else:
                availability[prof] = {
                    'ready': False,
                    'descriptor': None,
                    'model_dir': 'models',
                    'error_type': 'RuntimeError',
                    'technical_error': cloud_error or 'Cloud demonstration baseline unavailable.',
                }
            continue
        try:
            desc = resolve_model_profile(domain, prof, project_root=PROJECT_ROOT)
            availability[prof] = {
                'ready': True,
                'descriptor': desc,
                'model_dir': 'models',
                'error_type': None,
                'technical_error': None,
            }
        except Exception as exc:
            availability[prof] = {
                'ready': False,
                'descriptor': None,
                'model_dir': 'models',
                'error_type': type(exc).__name__,
                'technical_error': _sanitize_ui_error(exc),
            }
    return availability


def _format_profile_label(
    profile_key: str,
    *,
    ready: bool | None = None,
    public_demo: bool = False,
) -> str:
    """Return user-friendly model profile label while keeping internal profile keys unchanged."""
    if profile_key == EVALUATED_V2_PROFILE:
        if ready is False:
            return 'Evaluated V2 — Excluded in Cloud Demo' if public_demo else 'Evaluated V2 — Unavailable'
        return 'Evaluated V2 — Recommended'
    if profile_key == LEGACY_V1_PROFILE:
        if ready:
            return 'Legacy V1 — Cloud Demo Baseline (Available)' if public_demo else 'Legacy V1 — Available'
        return 'Legacy V1 — Unavailable'
    return str(profile_key)


def _classify_unavailable_reason(technical_error: str | None, error_type: str | None) -> tuple[str, str]:
    """Classify unavailable model diagnostic into user-readable status badge and reason category."""
    if error_type == 'ExcludedInPublicDemo':
        return 'ℹ️ EXCLUDED (Full Research Only)', 'excluded'
    tech = (technical_error or '').lower()
    if any(tok in tech for tok in ('missing', 'not installed', 'no such file', 'absent')) or error_type == 'FileNotFoundError':
        return '🟡 UNAVAILABLE (Artifact Not Installed)', 'missing'
    if any(tok in tech for tok in ('sha', 'hash', 'integrity', 'manifest', 'tamper', 'corrupt', 'mismatch')):
        return '🔴 INTEGRITY CHECK FAILED', 'integrity'
    return '🟡 UNAVAILABLE', 'other'


def _friendly_unavailable_message(
    domain: str,
    profile: str,
    entry: dict[str, Any] | None,
    *,
    public_demo: bool = False,
) -> str:
    """Return concise user-facing guidance when a selected model profile is unavailable."""
    tech = (entry or {}).get('technical_error')
    err_type = (entry or {}).get('error_type')
    _, kind = _classify_unavailable_reason(tech, err_type)
    label = 'Legacy V1' if profile == LEGACY_V1_PROFILE else 'Evaluated V2'
    if public_demo:
        if kind == 'excluded' or profile == EVALUATED_V2_PROFILE or domain == 'unsw':
            return (
                f'`{label}` for the `{domain}` domain is intentionally excluded from public cloud hosting. '
                'The original trained research models (`Evaluated V2`) and raw UNSW-NB15 datasets are maintained separately '
                'in the local research environment and are not distributed through the public repository or cloud deployment; '
                'the research implementation, methodology, and documented evaluation results are available in the GitHub repository. '
                'Select Domain `synthetic` with `Legacy V1 — Cloud Demo Baseline` for live interactive scoring.'
            )
        return (
            'The synthetic Legacy V1 demonstration baseline is currently unavailable because its isolated artifact '
            'failed verification or could not be initialized. No silent fallback to Evaluated V2 is permitted.'
        )
    if kind == 'integrity':
        return (
            f'{label} is currently unavailable for the {domain} domain because its model artifact '
            'failed integrity verification. Please select Evaluated V2 to analyze network traffic.'
        )
    if profile == LEGACY_V1_PROFILE:
        return (
            f'{label} is currently unavailable because its historical model artifact is not installed. '
            'Please select Evaluated V2 to analyze network traffic.'
        )
    return (
        f'{label} is currently unavailable for the {domain} domain because its model artifact '
        'is not installed. Review Model Registry status in System Information.'
    )


def _render_model_unavailable_notice(
    *,
    domain: str,
    profile: str,
    entry: dict[str, Any] | None,
    public_demo: bool,
    in_sidebar: bool = False,
    include_expander: bool = True,
) -> None:
    """Render calm info guidance for intentional public-demo exclusions and st.error for real integrity/runtime errors."""
    tech = (entry or {}).get('technical_error')
    err_type = (entry or {}).get('error_type')
    _, kind = _classify_unavailable_reason(tech, err_type)
    friendly_msg = _friendly_unavailable_message(domain, profile, entry, public_demo=public_demo)

    if public_demo and kind == 'excluded':
        if in_sidebar:
            st.info(
                f'**Model Not Available in Public Demonstration**\n\n{friendly_msg}\n\n'
                f'[View Repository Documentation]({PUBLIC_REPO_DOCS_URL})',
                icon='ℹ️',
            )
        else:
            st.info(
                f'{friendly_msg}\n\n[View Repository Documentation]({PUBLIC_REPO_DOCS_URL})',
                title='Model Not Available in Public Demonstration',
                icon='ℹ️',
            )
    else:
        prefix = 'Model Unavailable (No Silent Fallback): ' if in_sidebar else 'Model Unavailable: '
        st.error(f'{prefix}{friendly_msg}')

    if include_expander and tech and kind != 'excluded':
        with st.expander('Technical Details', expanded=False):
            st.code(tech, language=None)


@st.cache_resource(max_entries=2)
def _bootstrap_cloud_demo_cached(project_root_str: str) -> dict[str, Any]:
    """Initialize and verify the isolated synthetic cloud demo model once per container process."""
    return ensure_cloud_demo_model(project_root=project_root_str)


@st.cache_resource(max_entries=4)
def _load_verified_model_cached(
    domain: str,
    profile: str,
    manifest_sha256: str,
    artifact_sha256: str,
    project_root_str: str,
    model_dir_str: str = 'models',
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Cache verified model bundle and descriptor keyed by live manifest and artifact SHA-256."""
    _ = (manifest_sha256, artifact_sha256)
    return load_operational_model(domain, profile, project_root=project_root_str, model_dir=model_dir_str)


def _init_session_state(*, public_demo: bool = False) -> None:
    if 'pending_profile_sync' in st.session_state:
        st.session_state['selected_profile'] = st.session_state.pop('pending_profile_sync')
    if 'selected_domain' not in st.session_state:
        st.session_state['selected_domain'] = 'synthetic'
    if 'selected_profile' not in st.session_state:
        st.session_state['selected_profile'] = LEGACY_V1_PROFILE if public_demo else EVALUATED_V2_PROFILE
    if 'selected_section' not in st.session_state:
        st.session_state['selected_section'] = DASHBOARD_SECTIONS[0]
    if 'input_source_mode' not in st.session_state:
        st.session_state['input_source_mode'] = 'Bundled Sample'
    elif public_demo and st.session_state['input_source_mode'] not in PUBLIC_DEMO_INPUT_SOURCES:
        st.session_state['input_source_mode'] = 'Bundled Sample'
    if 'source_namespace' not in st.session_state:
        st.session_state['source_namespace'] = 'demo_session' if public_demo else 'ui_session'
    if 'active_analysis' not in st.session_state:
        st.session_state['active_analysis'] = None
    if 'triage_tokens' not in st.session_state:
        st.session_state['triage_tokens'] = {}
    if 'last_triage_notice' not in st.session_state:
        st.session_state['last_triage_notice'] = ''


def _get_triage_token(batch_id: str, alert_id: str, current_state: str) -> str:
    tokens: dict[str, str] = st.session_state.setdefault('triage_tokens', {})
    tkey = f'{batch_id}|{alert_id}|{current_state}'
    if tkey not in tokens:
        tokens[tkey] = uuid.uuid4().hex
    return tokens[tkey]


def _get_verified_model_for_analysis(
    *,
    domain: str,
    profile: str,
    live_descriptor: dict[str, Any],
    model_dir_str: str,
    public_demo: bool,
    cloud_bundle: dict[str, Any] | None,
    cloud_descriptor: dict[str, Any] | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the verified in-memory cloud bootstrap model (after non-deserializing integrity check) or load local model."""
    if public_demo:
        if domain != 'synthetic' or profile != LEGACY_V1_PROFILE or not live_descriptor.get('is_cloud_demo_baseline'):
            raise ValueError('Requested model profile is disabled in Public Demonstration Mode.')
        if cloud_bundle is None or cloud_descriptor is None:
            raise RuntimeError('Verified cloud demonstration baseline is not available in memory.')
        if (
            cloud_bundle.get('artifact_sha256') != live_descriptor.get('artifact_sha256')
            or cloud_bundle.get('run_id') != live_descriptor.get('run_id')
            or cloud_descriptor.get('artifact_sha256') != live_descriptor.get('artifact_sha256')
        ):
            raise ValueError('Verified cloud model bundle disagrees with active demonstration descriptor.')
        verify_cloud_demo_artifact_intact(cloud_descriptor, project_root=PROJECT_ROOT)
        return cloud_bundle, dict(cloud_descriptor)

    return _load_verified_model_cached(
        domain,
        profile,
        str(live_descriptor.get('manifest_sha256', '')),
        str(live_descriptor.get('artifact_sha256', '')),
        str(PROJECT_ROOT),
        model_dir_str,
    )


def _render_sidebar(
    *,
    public_demo: bool = False,
    cloud_descriptor: dict[str, Any] | None = None,
    cloud_error: str | None = None,
) -> tuple[str, str, str, str, str, Any, dict[str, dict[str, Any]]]:
    with st.sidebar:
        st.header('SOC Console Controls')
        section = st.radio(
            'Navigation',
            options=list(DASHBOARD_SECTIONS),
            key='selected_section',
        )
        st.divider()

        domain = st.selectbox(
            'Traffic Domain',
            options=['synthetic', 'unsw'],
            key='selected_domain',
            help='Select the evaluated traffic domain matching your input features and evaluation context.',
        )
        profile_availability = _resolve_domain_profile_availability(
            domain,
            public_demo=public_demo,
            cloud_descriptor=cloud_descriptor,
            cloud_error=cloud_error,
        )
        profile_options = [LEGACY_V1_PROFILE, EVALUATED_V2_PROFILE] if public_demo else [EVALUATED_V2_PROFILE, LEGACY_V1_PROFILE]
        profile = st.selectbox(
            'Model Profile',
            options=profile_options,
            format_func=lambda p: _format_profile_label(
                p,
                ready=profile_availability.get(p, {}).get('ready'),
                public_demo=public_demo,
            ),
            key='selected_profile',
            help=(
                'Legacy V1 Cloud Demo Baseline runs an isolated synthetic model; full-research Evaluated V2 binaries are excluded from public hosting.'
                if public_demo
                else 'Evaluated V2 uses the validated Random Forest champion; Legacy V1 requires historical schema-v1 artifacts.'
            ),
        )

        st.divider()
        input_options = list(PUBLIC_DEMO_INPUT_SOURCES.keys()) if public_demo else ['Bundled Sample', 'Upload CSV']
        source_choice = st.radio(
            'Input Data Source',
            options=input_options,
            key='input_source_mode',
        )
        uploaded_file = None
        if public_demo:
            st.caption(
                'Public Demonstration Mode restricts inputs to offline synthetic & bundled sample datasets only. '
                'External telemetry upload is disabled.'
            )
        elif source_choice == 'Upload CSV':
            uploaded_file = st.file_uploader(
                'Upload Network Flow CSV (<= 10 MB, <= 50,000 rows)',
                type=['csv'],
                key='uploaded_csv_widget',
            )

        ns_raw = st.text_input(
            'Source Namespace',
            key='source_namespace',
            help='Alphanumeric namespace identifying this isolated browser monitoring session.',
        )
    return section, domain, profile, source_choice, ns_raw, uploaded_file, profile_availability


def _render_top_status_bar(
    *,
    domain: str,
    profile: str,
    live_descriptor: dict[str, Any] | None,
    input_meta: dict[str, Any] | None,
    active_analysis: dict[str, Any] | None,
    is_stale: bool,
    public_demo: bool = False,
) -> None:
    subtitle = (
        'Public Cloud Demonstration — Synthetic Network Flow Monitoring and Threat Review'
        if public_demo
        else 'Local SOC Analyst Dashboard for Network Flow Monitoring and Threat Review'
    )
    st.markdown(
        '<div class="soc-banner">'
        '<div class="soc-banner-title">AI-Powered Cybersecurity Threat Detection System</div>'
        f'<div class="soc-banner-sub">{subtitle}</div>'
        '</div>',
        unsafe_allow_html=True,
    )

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.caption(f'Selected Model: **{domain}** / **{profile}**')
    with c2:
        if live_descriptor is not None:
            st.caption(f"Run ID: `{live_descriptor.get('run_id', 'n/a')}`")
        else:
            st.caption('Run ID: `UNAVAILABLE`')
    with c3:
        if active_analysis is not None:
            if active_analysis.get('from_reopen'):
                ver_status = active_analysis.get('descriptor', {}).get('model_verification_status', 'VERIFIED_ACTIVE')
                mode_txt = (
                    'Reopened Batch — Metadata Only (Artifact Unavailable)'
                    if ver_status == 'SAVED_METADATA_ONLY_ARTIFACT_UNAVAILABLE'
                    else 'Reopened Saved Batch'
                )
            else:
                mode_txt = 'Saved Batch' if active_analysis.get('persisted') else 'In-Memory Session'
            st.caption(f"Active Batch: `{active_analysis['batch_id']}` ({mode_txt})")
        elif input_meta is not None:
            st.caption(f"Staged Source: `{input_meta['source_label']}` ({input_meta['rows']} rows)")
        else:
            st.caption('Active Batch: `None`')
    with c4:
        if active_analysis is None:
            st.caption('Analysis Status: **Not Run Yet**')
        elif is_stale:
            st.caption('Analysis Status: **STALE — Re-run Required**')
        elif active_analysis.get('descriptor', {}).get('model_verification_status') == 'SAVED_METADATA_ONLY_ARTIFACT_UNAVAILABLE':
            st.caption('Analysis Status: **Historical Saved Batch Only (Artifact Unavailable)**')
        else:
            st.caption('Analysis Status: **Current & Verified**')

    if public_demo:
        st.info(
            'Running with session-isolated in-memory state and bundled artificial network-flow samples using a '
            'reproducible synthetic baseline (`legacy_v1`, 8-feature schema). The original trained research models '
            '(`Evaluated V2`) and raw UNSW-NB15 datasets are maintained separately in the local research environment and '
            'are not distributed through the public repository or cloud deployment; the research implementation, '
            'methodology, and documented evaluation results are available in the GitHub repository. Never submit '
            'confidential or production network telemetry to public demos.',
            title='Public Demonstration Mode',
        )


def _show_stale_or_empty_notice(
    *,
    active_analysis: dict[str, Any] | None,
    is_stale: bool,
    domain: str,
    profile: str,
    input_meta: dict[str, Any] | None,
    public_demo: bool = False,
) -> bool:
    """Return True if fresh verified results exist and can be safely rendered."""
    if active_analysis is None:
        if public_demo:
            st.info(
                'No traffic analysis has been executed in this session yet. '
                'Open **Analyze Traffic** in the sidebar and click **Analyze Traffic** '
                'to score the staged synthetic demonstration input in your isolated session.'
            )
        else:
            st.info(
                'No traffic analysis has been executed in this session yet. '
                'Open **Analyze Traffic** and click **Analyze Traffic** (or reopen a verified saved batch) '
                'to run explicit scoring on the staged input.'
            )
        return False

    if is_stale:
        desc = active_analysis.get('descriptor', {})
        staged_label = input_meta['source_label'] if input_meta else 'current input'
        st.warning(
            'Stale Analysis Invalidated: The selected model domain, profile, input source, or namespace changed '
            f"after batch `{active_analysis['batch_id']}` was scored "
            f"({desc.get('domain')}/{desc.get('model_profile')} on `{active_analysis.get('input_label')}`). "
            f'Current selection is `{domain}/{profile}` on `{staged_label}`. '
            'Previous metrics and queues are hidden so stale predictions cannot be misattributed. '
            'Re-run **Analyze Traffic** in the **Analyze Traffic** section or clear the stale batch.'
        )
        if st.button('Clear Stale Results', key='clear_stale_results_btn'):
            st.session_state['active_analysis'] = None
            st.rerun()
        return False

    if active_analysis.get('descriptor', {}).get('model_verification_status') == 'SAVED_METADATA_ONLY_ARTIFACT_UNAVAILABLE':
        b_desc = active_analysis['descriptor']
        st.warning(
            'Historical Saved-Batch Metadata Only: The original model artifact '
            f"(`{b_desc.get('domain')}` / `{b_desc.get('model_profile')}`, run `{b_desc.get('run_id')}`) "
            'is currently unavailable in the local workspace. Displayed results reflect the verified saved batch '
            'snapshot rather than an active workspace model.'
        )

    return True


def _style_soc_chart(chart: alt.Chart, *, height: int = 285) -> alt.Chart:
    """Apply consistent dark SOC chart theme with readable typography and subtle gridlines."""
    return (
        chart.properties(height=height, background='#0F172A')
        .configure(background='#0F172A', padding={'top': 12, 'bottom': 10, 'left': 10, 'right': 24})
        .configure_view(strokeWidth=0, fill='#0F172A')
        .configure_axis(
            grid=True,
            gridColor='#1E293B',
            gridOpacity=0.9,
            domainColor='#334155',
            tickColor='#64748B',
            labelColor='#CBD5E1',
            titleColor='#94A3B8',
            labelFontSize=11,
            titleFontSize=12,
            labelLimit=180,
        )
        .configure_legend(
            labelColor='#CBD5E1',
            titleColor='#94A3B8',
            labelFontSize=11,
            titleFontSize=11,
            orient='bottom',
            symbolSize=120,
        )
    )


def _build_donut_chart(
    df: pd.DataFrame,
    *,
    category_col: str,
    value_col: str,
    color_domain: list[str],
    color_range: list[str],
    center_value: str,
    center_sub: str,
    count_label: str,
) -> alt.Chart:
    """Render an interactive dark-themed donut chart with centered summary total."""
    plot_df = df.copy()
    total = float(plot_df[value_col].sum())
    plot_df['share_pct'] = (plot_df[value_col] / total * 100.0) if total > 0 else 0.0
    plot_df['share_label'] = plot_df['share_pct'].map(lambda v: f'{v:.1f}%')

    base = alt.Chart(plot_df)
    arc = base.mark_arc(innerRadius=56, outerRadius=94, stroke='#0F172A', strokeWidth=2.5).encode(
        theta=alt.Theta(f'{value_col}:Q', stack=True),
        color=alt.Color(
            f'{category_col}:N',
            scale=alt.Scale(domain=color_domain, range=color_range),
            legend=alt.Legend(title=None),
        ),
        tooltip=[
            alt.Tooltip(f'{category_col}:N', title='Category'),
            alt.Tooltip(f'{value_col}:Q', title=count_label, format=','),
            alt.Tooltip('share_pct:Q', title='Share (%)', format='.2f'),
        ],
    )
    center_df = pd.DataFrame([{'val': center_value, 'sub': center_sub}])
    c_val = alt.Chart(center_df).mark_text(fontSize=22, fontWeight='bold', color='#F8FAFC', dy=-7).encode(text='val:N')
    c_sub = alt.Chart(center_df).mark_text(fontSize=11, color='#94A3B8', dy=12).encode(text='sub:N')
    return _style_soc_chart(arc + c_val + c_sub, height=265)


def _build_horizontal_bar_chart(
    df: pd.DataFrame,
    *,
    category_col: str,
    value_col: str,
    palette: list[str],
    x_title: str,
    y_title: str,
) -> alt.Chart:
    """Render a descending sorted horizontal bar chart with right-aligned count labels."""
    plot_df = df.sort_values(value_col, ascending=False).reset_index(drop=True)
    max_v = max(1, int(plot_df[value_col].max())) if len(plot_df) > 0 else 1
    bar_colors = [palette[i % len(palette)] for i in range(len(plot_df))]
    cats = plot_df[category_col].astype(str).tolist()

    base = alt.Chart(plot_df)
    bars = base.mark_bar(cornerRadiusTopRight=5, cornerRadiusBottomRight=5, size=22).encode(
        y=alt.Y(f'{category_col}:N', sort=cats, title=y_title),
        x=alt.X(f'{value_col}:Q', title=x_title, scale=alt.Scale(domain=[0, max_v * 1.18])),
        color=alt.Color(
            f'{category_col}:N',
            scale=alt.Scale(domain=cats, range=bar_colors),
            legend=None,
        ),
        tooltip=[
            alt.Tooltip(f'{category_col}:N', title=y_title),
            alt.Tooltip(f'{value_col}:Q', title=x_title, format=','),
        ],
    )
    labels = base.mark_text(align='left', dx=6, color='#F1F5F9', fontSize=11, fontWeight='bold').encode(
        y=alt.Y(f'{category_col}:N', sort=cats),
        x=alt.X(f'{value_col}:Q'),
        text=alt.Text(f'{value_col}:Q', format=','),
    )
    return _style_soc_chart(bars + labels, height=max(240, min(360, 44 * max(3, len(plot_df)) + 60)))


def _build_state_lollipop_chart(
    df: pd.DataFrame,
    *,
    category_col: str = 'state',
    value_col: str = 'alerts',
) -> alt.Chart:
    """Render an analytical horizontal lollipop chart sorted descending by alert count."""
    plot_df = df.sort_values(value_col, ascending=False).reset_index(drop=True)
    cats = plot_df[category_col].astype(str).tolist()
    max_v = max(1, int(plot_df[value_col].max())) if len(plot_df) > 0 else 1
    base = alt.Chart(plot_df)
    stems = base.mark_rule(strokeWidth=3.5, color='#14B8A6').encode(
        y=alt.Y(f'{category_col}:N', sort=cats, title='Connection State'),
        x=alt.X(f'{value_col}:Q', title='Suspicious Alerts', scale=alt.Scale(domain=[0, max_v * 1.2])),
        x2=alt.value(0),
    )
    dots = base.mark_circle(size=155, color='#38BDF8', opacity=1.0).encode(
        y=alt.Y(f'{category_col}:N', sort=cats),
        x=alt.X(f'{value_col}:Q'),
        tooltip=[
            alt.Tooltip(f'{category_col}:N', title='Connection State'),
            alt.Tooltip(f'{value_col}:Q', title='Suspicious Alerts', format=','),
        ],
    )
    labels = base.mark_text(align='left', dx=9, color='#F1F5F9', fontSize=11, fontWeight='bold').encode(
        y=alt.Y(f'{category_col}:N', sort=cats),
        x=alt.X(f'{value_col}:Q'),
        text=alt.Text(f'{value_col}:Q', format=','),
    )
    return _style_soc_chart(stems + dots + labels, height=280)


def _build_score_distribution_chart(
    scored_df: pd.DataFrame,
    *,
    threshold: float,
    high_cut: float,
) -> alt.Chart:
    """Render predicted score distribution with colored regions and frozen boundary lines."""
    scores = scored_df['score'].astype(float).to_numpy() if len(scored_df) > 0 else np.asarray([], dtype=float)
    edges = np.linspace(0.0, 1.0, 21)
    counts, _ = np.histogram(scores, bins=edges) if len(scores) > 0 else (np.zeros(20, dtype=int), edges)

    rows: list[dict[str, Any]] = []
    for i in range(20):
        b_start = float(edges[i])
        b_end = float(edges[i + 1])
        mid = 0.5 * (b_start + b_end)
        if mid >= high_cut:
            region = 'High Priority (>= High Cut)'
        elif mid >= threshold:
            region = 'Medium Priority [Threshold, High Cut)'
        else:
            region = 'Benign (< Threshold)'
        rows.append({
            'bin_start': b_start,
            'bin_end': b_end,
            'bin_range': f'{b_start:.2f} - {b_end:.2f}',
            'flows': int(counts[i]),
            'y0': 0,
            'region': region,
        })
    hist_df = pd.DataFrame(rows)
    bar_df = hist_df.loc[hist_df['flows'] > 0].copy()
    max_y = max(1, int(hist_df['flows'].max())) if len(hist_df) > 0 else 1
    y_top = max_y * 1.18

    zone_df = pd.DataFrame([
        {'z_start': 0.0, 'z_end': float(threshold), 'zone_color': '#22C55E'},
        {'z_start': float(threshold), 'z_end': float(high_cut), 'zone_color': '#F59E0B'},
        {'z_start': float(high_cut), 'z_end': 1.0, 'zone_color': '#DC2626'},
    ])
    region_domain = ['Benign (< Threshold)', 'Medium Priority [Threshold, High Cut)', 'High Priority (>= High Cut)']
    region_range = ['#22C55E', '#F59E0B', '#DC2626']

    zones = alt.Chart(zone_df).mark_rect(opacity=0.10).encode(
        x=alt.X('z_start:Q', scale=alt.Scale(domain=[0.0, 1.0]), title='Predicted Threat Score (0.0 to 1.0)'),
        x2='z_end:Q',
        color=alt.Color('zone_color:N', scale=None),
    )
    bars = alt.Chart(bar_df).mark_rect(
        cornerRadiusTopLeft=2,
        cornerRadiusTopRight=2,
        opacity=0.92,
        stroke='#0F172A',
        strokeWidth=1,
    ).encode(
        x=alt.X('bin_start:Q', scale=alt.Scale(domain=[0.0, 1.0])),
        x2='bin_end:Q',
        y=alt.Y('flows:Q', title='Flow Count', scale=alt.Scale(domain=[0, y_top])),
        y2='y0:Q',
        color=alt.Color(
            'region:N',
            scale=alt.Scale(domain=region_domain, range=region_range),
            legend=alt.Legend(title=None),
        ),
        tooltip=[
            alt.Tooltip('bin_range:N', title='Score Bin'),
            alt.Tooltip('region:N', title='Review Region'),
            alt.Tooltip('flows:Q', title='Flow Count', format=','),
        ],
    )
    rules_df = pd.DataFrame([
        {'x': float(threshold), 'label': f'Threshold ({threshold:.3f})', 'y_lbl': y_top * 0.96, 'col': '#F59E0B'},
        {'x': float(high_cut), 'label': f'High Priority ({high_cut:.3f})', 'y_lbl': y_top * 0.87, 'col': '#EF4444'},
    ])
    thresh_rule = alt.Chart(rules_df.iloc[[0]]).mark_rule(strokeDash=[5, 4], strokeWidth=2, color='#F59E0B').encode(
        x=alt.X('x:Q'),
    )
    high_rule = alt.Chart(rules_df.iloc[[1]]).mark_rule(strokeDash=[5, 4], strokeWidth=2, color='#EF4444').encode(
        x=alt.X('x:Q'),
    )
    thresh_txt = alt.Chart(rules_df.iloc[[0]]).mark_text(align='left', dx=5, fontSize=11, fontWeight='bold', color='#FCD34D').encode(
        x=alt.X('x:Q'),
        y=alt.Y('y_lbl:Q'),
        text='label:N',
    )
    high_txt = alt.Chart(rules_df.iloc[[1]]).mark_text(align='left', dx=5, fontSize=11, fontWeight='bold', color='#FCA5A5').encode(
        x=alt.X('x:Q'),
        y=alt.Y('y_lbl:Q'),
        text='label:N',
    )
    return _style_soc_chart(zones + bars + thresh_rule + high_rule + thresh_txt + high_txt, height=280)


def _build_time_series_chart(ts_df: pd.DataFrame) -> alt.Chart:
    """Render an area-and-line chart with markers for recorded UTC alert timestamps."""
    plot_df = ts_df.copy()
    plot_df['timestamp_utc'] = pd.to_datetime(
        plot_df['recorded_time'].astype(str).str.replace(' UTC', '', regex=False),
        utc=True,
        errors='coerce',
    )
    plot_df = plot_df.dropna(subset=['timestamp_utc']).sort_values('timestamp_utc')
    max_y = max(1, int(plot_df['alerts'].max())) if len(plot_df) > 0 else 1

    base = alt.Chart(plot_df)
    area = base.mark_area(
        color='#38BDF8',
        opacity=0.20,
        line={'color': '#38BDF8', 'width': 2.5},
    ).encode(
        x=alt.X('timestamp_utc:T', title='Recorded Flow Time (UTC)'),
        y=alt.Y('alerts:Q', title='Suspicious Alerts', scale=alt.Scale(domain=[0, max_y * 1.18])),
        tooltip=[
            alt.Tooltip('recorded_time:N', title='Timestamp (UTC)'),
            alt.Tooltip('alerts:Q', title='Suspicious Alerts', format=','),
        ],
    )
    pts = base.mark_point(filled=True, size=65, color='#38BDF8', stroke='#0F172A', strokeWidth=1.5).encode(
        x=alt.X('timestamp_utc:T'),
        y=alt.Y('alerts:Q'),
        tooltip=[
            alt.Tooltip('recorded_time:N', title='Timestamp (UTC)'),
            alt.Tooltip('alerts:Q', title='Suspicious Alerts', format=','),
        ],
    )
    return _style_soc_chart(area + pts, height=270)


def _render_security_overview(
    *,
    active_analysis: dict[str, Any] | None,
    is_stale: bool,
    domain: str,
    profile: str,
    input_meta: dict[str, Any] | None,
    public_demo: bool = False,
) -> None:
    st.subheader('Security Overview')
    if not _show_stale_or_empty_notice(
        active_analysis=active_analysis,
        is_stale=is_stale,
        domain=domain,
        profile=profile,
        input_meta=input_meta,
        public_demo=public_demo,
    ):
        if public_demo:
            st.caption(
                'Session-isolated cloud demonstration: saved disk batches from other sessions are never shared here.'
            )
        else:
            saved_list = list_saved_detection_batches(domain, project_root=PROJECT_ROOT)
            st.caption(f'Verified saved batches currently available on disk for `{domain}`: **{len(saved_list)}**')
        return

    assert active_analysis is not None
    summary = active_analysis['summary']
    scored_df = active_analysis['scored_df']
    alerts_df = active_analysis['alerts_df']
    desc = active_analysis['descriptor']

    total_flows = int(summary['total_records'])
    benign_flows = int(summary['benign_predictions'])
    suspicious_alerts = int(summary['suspicious_predictions'])
    high_priority = int(summary['high_priority_alerts'])
    medium_priority = int(summary['medium_priority_alerts'])
    alert_rate_pct = float(summary['alert_rate']) * 100.0

    # 2x3 KPI Grid with exact requested order & subtle semantic accents
    k1_c1, k1_c2, k1_c3 = st.columns(3)
    with k1_c1:
        st.markdown('<div class="kpi-tag kpi-blue"></div>', unsafe_allow_html=True)
        st.metric('Total Flows', f'{total_flows:,}')
    with k1_c2:
        st.markdown('<div class="kpi-tag kpi-red"></div>', unsafe_allow_html=True)
        st.metric('Suspicious Alerts', f'{suspicious_alerts:,}')
    with k1_c3:
        st.markdown('<div class="kpi-tag kpi-amber"></div>', unsafe_allow_html=True)
        st.metric('Alert Rate', f'{alert_rate_pct:.2f}%')

    k2_c1, k2_c2, k2_c3 = st.columns(3)
    with k2_c1:
        st.markdown('<div class="kpi-tag kpi-green"></div>', unsafe_allow_html=True)
        st.metric('Benign Flows', f'{benign_flows:,}')
    with k2_c2:
        st.markdown('<div class="kpi-tag kpi-crimson"></div>', unsafe_allow_html=True)
        st.metric('High Priority', f'{high_priority:,}')
    with k2_c3:
        st.markdown('<div class="kpi-tag kpi-orange"></div>', unsafe_allow_html=True)
        st.metric('Medium Priority', f'{medium_priority:,}')

    st.caption(
        f"Domain / Profile: `{desc['domain']}` / `{desc['model_profile']}` (`{desc.get('feature_version', 'n/a')}`) | "
        f"{'Cloud Demo Threshold' if desc.get('is_cloud_demo_baseline') else 'Frozen Threshold'}: `{float(desc['threshold']):.6f}` | "
        f"High-Priority Cut: `{float(desc['high_priority_threshold']):.6f}` | "
        'Priorities set review order only, not calibrated probabilities.'
    )

    charts = compute_monitoring_chart_frames(scored_df, alerts_df)

    # Row 1: Prediction Breakdown (Donut) & Alert Priority Distribution (Donut)
    c_left, c_right = st.columns(2)
    with c_left:
        st.markdown('**Prediction Breakdown (Benign vs Suspicious)**')
        pred_plot_df = charts['prediction_counts'].copy()
        pred_plot_df['label'] = pred_plot_df['prediction'].map({'benign': 'Benign', 'suspicious': 'Suspicious'}).fillna(
            pred_plot_df['prediction']
        )
        st.altair_chart(
            _build_donut_chart(
                pred_plot_df,
                category_col='label',
                value_col='flows',
                color_domain=['Benign', 'Suspicious'],
                color_range=['#22C55E', '#EF4444'],
                center_value=f'{total_flows:,}',
                center_sub='Total Flows',
                count_label='Flows',
            ),
            use_container_width=True,
        )
    with c_right:
        st.markdown('**Alert Priority Distribution (High vs Medium)**')
        if suspicious_alerts > 0:
            prio_plot_df = charts['priority_counts'].copy()
            prio_plot_df['label'] = prio_plot_df['priority'].map(
                {'high': 'High Priority', 'medium': 'Medium Priority'}
            ).fillna(prio_plot_df['priority'])
            st.altair_chart(
                _build_donut_chart(
                    prio_plot_df,
                    category_col='label',
                    value_col='alerts',
                    color_domain=['High Priority', 'Medium Priority'],
                    color_range=['#DC2626', '#F59E0B'],
                    center_value=f'{suspicious_alerts:,}',
                    center_sub='Total Alerts',
                    count_label='Alerts',
                ),
                use_container_width=True,
            )
        else:
            st.info('No suspicious alerts generated for this traffic batch.')

    # Row 2: Alerts by Protocol (Horizontal Bar) & Alerts by Service (Horizontal Bar)
    c_proto, c_svc = st.columns(2)
    with c_proto:
        st.markdown('**Alerts by Protocol**')
        proto_df = charts['alerts_by_protocol']
        if len(proto_df) > 0:
            st.altair_chart(
                _build_horizontal_bar_chart(
                    proto_df,
                    category_col='proto',
                    value_col='alerts',
                    palette=['#38BDF8', '#06B6D4', '#14B8A6', '#0EA5E9'],
                    x_title='Suspicious Alerts',
                    y_title='Protocol',
                ),
                use_container_width=True,
            )
        else:
            st.caption('No suspicious alerts to group by protocol.')
    with c_svc:
        st.markdown('**Alerts by Service**')
        svc_df = charts['alerts_by_service'].copy()
        if len(svc_df) > 0:
            svc_df['service_label'] = svc_df['service'].astype(str).replace({'-': 'unspecified (-)'})
            st.altair_chart(
                _build_horizontal_bar_chart(
                    svc_df,
                    category_col='service_label',
                    value_col='alerts',
                    palette=['#06B6D4', '#14B8A6', '#38BDF8', '#2DD4BF'],
                    x_title='Suspicious Alerts',
                    y_title='Service',
                ),
                use_container_width=True,
            )
        else:
            st.caption('No suspicious alerts to group by service.')

    # Row 3: Alerts by Connection State (Lollipop) & Predicted Score Distribution (Threshold + Zones)
    c_state, c_hist = st.columns(2)
    with c_state:
        st.markdown('**Alerts by Connection State**')
        st_df = charts['alerts_by_state']
        if len(st_df) > 0:
            st.altair_chart(
                _build_state_lollipop_chart(st_df, category_col='state', value_col='alerts'),
                use_container_width=True,
            )
        else:
            st.caption('No suspicious alerts to group by connection state.')
    with c_hist:
        st.markdown('**Predicted Score Distribution (0.0 to 1.0)**')
        st.altair_chart(
            _build_score_distribution_chart(
                scored_df,
                threshold=float(desc['threshold']),
                high_cut=float(desc['high_priority_threshold']),
            ),
            use_container_width=True,
        )

    # Row 4: Alerts by Recorded Flow Timestamp (Full Width Area + Markers)
    if charts['timestamp_status'] == 'AVAILABLE' and len(charts['recorded_time_alerts']) > 0:
        st.markdown('**Alerts by Recorded Flow Timestamp (UTC)**')
        st.altair_chart(_build_time_series_chart(charts['recorded_time_alerts']), use_container_width=True)
    else:
        st.info(
            'Time-Series Omitted: The active dataset does not contain valid flow timestamps. '
            'Per verification policy, no synthetic timestamps are invented.'
        )


def _render_analyze_traffic(
    *,
    domain: str,
    profile: str,
    live_descriptor: dict[str, Any] | None,
    model_error: str | None,
    model_entry: dict[str, Any] | None = None,
    staged_df: pd.DataFrame | None,
    input_meta: dict[str, Any] | None,
    input_error: str | None,
    source_namespace: str,
    ns_error: str | None,
    active_analysis: dict[str, Any] | None,
    is_stale: bool,
    public_demo: bool = False,
    model_dir_str: str = 'models',
    cloud_bundle: dict[str, Any] | None = None,
    cloud_descriptor: dict[str, Any] | None = None,
) -> None:
    st.subheader('Analyze Traffic')

    col_staged, col_model = st.columns(2)
    with col_staged:
        st.markdown('**1. Staged Input Summary**')
        if input_error is not None:
            st.error(f'Input rejected before inference: {input_error}')
        elif input_meta is not None:
            st.success(f"Validated `{input_meta['source_label']}`")
            st.write(
                f"- Rows: **{input_meta['rows']:,}**\n"
                f"- Size: **{input_meta['size_bytes']:,} bytes**\n"
                f"- SHA-256: `{input_meta['input_sha256']}`"
            )
            st.caption(
                'Inputs remain strictly in your private browser session memory.'
                if public_demo
                else 'Uploaded CSVs remain strictly in memory unless you explicitly save a detection batch.'
            )
        else:
            st.info('Select the bundled demonstration CSV or upload a valid CSV file in the sidebar.')

    with col_model:
        st.markdown('**2. Verified Model & Threshold Configuration**')
        if model_error is not None or live_descriptor is None:
            _render_model_unavailable_notice(
                domain=domain,
                profile=profile,
                entry=model_entry,
                public_demo=public_demo,
                in_sidebar=False,
                include_expander=True,
            )
        else:
            demo_tag = ' — Synthetic Cloud Demo Baseline' if live_descriptor.get('is_cloud_demo_baseline') else ''
            st.success(
                f"Verified `{live_descriptor.get('model_family') or profile}` "
                f"(`{live_descriptor['model_profile']}` / `{live_descriptor['feature_version']}`){demo_tag}"
            )
            st.write(
                f"- Run ID: `{live_descriptor.get('run_id') or 'resolved on load'}`\n"
                f"- Decision Threshold: `{_fmt_opt_float(live_descriptor.get('threshold'), digits=6)}`\n"
                f"- High-Priority Cut: `{_fmt_opt_float(live_descriptor.get('high_priority_threshold'), digits=6)}`\n"
                f"- Artifact SHA-256: `{str(live_descriptor.get('artifact_sha256', ''))[:16]}...`"
            )
            if live_descriptor.get('is_cloud_demo_baseline'):
                st.caption(
                    'Prepared strictly from offline synthetic telemetry (`legacy_v1`, `baseline_v1` 8 features); '
                    'separate from excluded validated `evaluated_v2` research models.'
                )

    if ns_error is not None:
        st.error(f'Invalid source namespace: {ns_error}')

    can_run = (
        staged_df is not None
        and input_meta is not None
        and live_descriptor is not None
        and model_error is None
        and ns_error is None
    )

    if st.button('Analyze Traffic', type='primary', disabled=not can_run, key='run_analyze_traffic_btn'):
        try:
            loaded_bundle, loaded_desc = _get_verified_model_for_analysis(
                domain=domain,
                profile=profile,
                live_descriptor=live_descriptor,
                model_dir_str=model_dir_str,
                public_demo=public_demo,
                cloud_bundle=cloud_bundle,
                cloud_descriptor=cloud_descriptor,
            )
            analysis_res = run_dashboard_analysis(
                staged_df,
                loaded_bundle,
                loaded_desc,
                input_meta=input_meta,
                source_namespace=source_namespace,
            )
            st.session_state['active_analysis'] = analysis_res
            st.session_state['triage_tokens'] = {}
            st.session_state['last_triage_notice'] = ''
            st.success(
                f"Analysis complete for batch `{analysis_res['batch_id']}`: "
                f"{analysis_res['summary']['total_records']} flows scored, "
                f"{analysis_res['summary']['suspicious_predictions']} suspicious alerts generated."
            )
            st.rerun()
        except Exception as exc:
            st.error(f'Traffic analysis failed safely: {_sanitize_ui_error(exc)}')

    st.divider()
    st.markdown('**3. Export Active Batch**' if public_demo else '**3. Save & Export Active Batch**')
    if active_analysis is not None and not is_stale:
        b_summary = active_analysis['summary']
        st.write(
            f"Active Batch: `{active_analysis['batch_id']}` | "
            f"Total: **{b_summary['total_records']}** | "
            f"Benign: **{b_summary['benign_predictions']}** | "
            f"Suspicious: **{b_summary['suspicious_predictions']}**"
        )
        if public_demo:
            st.info(
                'Session-Isolated Export Only: Saving detection batches to shared server storage is disabled '
                'in Public Demonstration Mode to isolate visitor sessions. Use the download buttons below to export '
                'formula-safe CSV or strict JSON reports directly to your device.'
            )
        elif active_analysis.get('persisted'):
            st.info(f"Batch already saved on disk under `outputs/detection/{active_analysis['descriptor']['domain']}/{active_analysis['batch_id']}`.")
        else:
            if st.button('Save Detection Batch to Disk', key='save_batch_to_disk_btn'):
                try:
                    saved_res = save_dashboard_batch(active_analysis, project_root=PROJECT_ROOT)
                    st.session_state['active_analysis'] = saved_res
                    st.success(f"Saved detection batch `{saved_res['batch_id']}` cleanly with verified checksums.")
                    st.rerun()
                except Exception as exc:
                    st.error(f'Failed to save batch: {exc}')

        payloads = build_export_payloads(active_analysis)
        dl1, dl2, dl3 = st.columns(3)
        with dl1:
            st.download_button(
                'Download Predictions CSV',
                data=payloads['predictions_csv'],
                file_name=SAFE_DOWNLOAD_FILENAMES['predictions_csv'],
                mime='text/csv',
                key='dl_predictions_csv',
            )
        with dl2:
            st.download_button(
                'Download Alerts CSV',
                data=payloads['alerts_csv'],
                file_name=SAFE_DOWNLOAD_FILENAMES['alerts_csv'],
                mime='text/csv',
                key='dl_analyze_alerts_csv',
            )
        with dl3:
            st.download_button(
                'Download Batch Summary JSON',
                data=payloads['batch_summary_json'],
                file_name=SAFE_DOWNLOAD_FILENAMES['batch_summary_json'],
                mime='application/json',
                key='dl_batch_summary_json',
            )
    else:
        st.caption(
            'Run **Analyze Traffic** above to enable formula-safe report downloads.'
            if public_demo
            else 'Run **Analyze Traffic** (or reopen a saved batch below) to enable batch saving and downloads.'
        )

    if not public_demo:
        st.divider()
        st.markdown('**4. Reopen Verified Saved Detection Batch**')
        saved_batches = list_saved_detection_batches(domain, project_root=PROJECT_ROOT)
        if not saved_batches:
            st.caption(f'No verified completed saved batches exist yet for `{domain}`.')
        else:
            chosen_batch = st.selectbox(
                f'Saved `{domain}` Detection Batches',
                options=saved_batches,
                key='reopen_batch_selector',
            )
            if st.button('Reopen Saved Batch', key='reopen_saved_batch_btn'):
                try:
                    reopened = reopen_saved_batch(domain, chosen_batch, project_root=PROJECT_ROOT)
                    target_profile = str(reopened['descriptor'].get('model_profile', EVALUATED_V2_PROFILE))
                    reopened['from_reopen'] = True
                    reopened['reopened_ui_snapshot'] = {
                        'domain': domain,
                        'profile': target_profile,
                        'source_choice': st.session_state.get('input_source_mode'),
                        'input_sha256': input_meta['input_sha256'] if input_meta else None,
                        'namespace': source_namespace,
                    }
                    st.session_state['active_analysis'] = reopened
                    st.session_state['triage_tokens'] = {}
                    if target_profile != profile:
                        st.session_state['pending_profile_sync'] = target_profile
                    st.success(
                        f"Reopened verified saved batch `{reopened['batch_id']}` "
                        f"({len(reopened.get('triage_history', []))} triage events restored)."
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(f'Could not verify saved batch `{chosen_batch}`: {exc}')


def _fmt_bytes_value(val: float) -> str:
    """Format byte counts cleanly with KB/MB context while keeping exact integer bytes."""
    n = int(round(float(val)))
    if n >= 1024 * 1024:
        return f'{n:,} B ({n / (1024 * 1024):.2f} MB)'
    if n >= 1024:
        return f'{n:,} B ({n / 1024:.1f} KB)'
    return f'{n:,} B'


def _render_alert_detail_inspector(alert_row: pd.Series, descriptor: dict[str, Any]) -> None:
    """Render structured, analyst-readable alert inspection sections with raw JSON kept optional."""
    detail = build_alert_detail_payload(alert_row, descriptor)
    ident = detail['identifiers']
    m_ident = detail['model_identity']
    sp = detail['scoring_and_priority']
    raw_flow = detail['raw_flow_measurements']
    ctx_wrap = detail['descriptive_engineered_context']
    ctx_vals = ctx_wrap.get('values', {})

    # A. Alert & Model Identity
    st.markdown('**Alert & Model Identity**')
    id_c1, id_c2, id_c3, id_c4 = st.columns(4)
    id_c1.metric('Review Priority', str(sp.get('priority', '-')).upper())
    id_c2.metric('Triage Status', str(sp.get('triage_status', 'new')).replace('_', ' ').title())
    id_c3.metric('Traffic Domain', str(m_ident.get('domain') or '-'))
    id_c4.metric('Model Profile', _format_profile_label(str(m_ident.get('model_profile') or '-'), ready=True).split(' — ')[0])

    code_c1, code_c2, code_c3 = st.columns(3)
    with code_c1:
        st.caption('Alert ID')
        st.code(str(ident.get('alert_id') or '-'), language=None)
    with code_c2:
        st.caption('Observation ID')
        st.code(str(ident.get('observation_id') or '-'), language=None)
    with code_c3:
        st.caption('Model Run ID')
        st.code(str(m_ident.get('run_id') or '-'), language=None)

    meta_rows = [
        {'Attribute': 'Observed Timestamp', 'Value': str(ident.get('observed_timestamp') or 'Not recorded in input')},
        {'Attribute': 'Model Family', 'Value': str(m_ident.get('model_family') or '-')},
        {'Attribute': 'Feature Representation', 'Value': str(m_ident.get('feature_version') or '-')},
        {'Attribute': 'Source Namespace', 'Value': str(ident.get('source_namespace') or '-')},
    ]
    st.dataframe(pd.DataFrame(meta_rows), use_container_width=True, hide_index=True)

    with st.expander('Technical Details', expanded=False):
        tech_rows = [
            {'Field': 'source_event_id', 'Value': str(ident.get('source_event_id') or '-')},
            {'Field': 'occurrence_index', 'Value': str(ident.get('occurrence_index', 1))},
            {'Field': 'model_profile_key', 'Value': str(m_ident.get('model_profile') or '-')},
            {'Field': 'feature_version', 'Value': str(m_ident.get('feature_version') or '-')},
        ]
        st.dataframe(pd.DataFrame(tech_rows), use_container_width=True, hide_index=True)

    # B. Raw 8 Flow Measurements
    st.markdown('**Raw 8 Flow Measurements**')
    r1a, r1b, r1c, r1d = st.columns(4)
    r1a.metric('Network Protocol', str(raw_flow.get('proto', '-')).upper(), help='Original field: proto')
    r1b.metric('Network Service', str(raw_flow.get('service', '-')), help='Original field: service')
    r1c.metric('Connection State', str(raw_flow.get('state', '-')), help='Original field: state')
    r1d.metric(
        'Connection Duration (s)',
        f"{float(raw_flow.get('dur', 0.0)):.6f} s",
        help='Original field: dur (connection duration in seconds)',
    )

    r2a, r2b, r2c, r2d = st.columns(4)
    r2a.metric('Source Packets', f"{int(round(float(raw_flow.get('spkts', 0.0)))):,} pkts", help='Original field: spkts')
    r2b.metric('Destination Packets', f"{int(round(float(raw_flow.get('dpkts', 0.0)))):,} pkts", help='Original field: dpkts')
    r2c.metric('Source Bytes', _fmt_bytes_value(float(raw_flow.get('sbytes', 0.0))), help='Original field: sbytes')
    r2d.metric('Destination Bytes', _fmt_bytes_value(float(raw_flow.get('dbytes', 0.0))), help='Original field: dbytes')

    # C. Scoring & Priority Review Justification
    st.markdown('**Scoring & Priority Review Justification**')
    score_val = float(sp['score'])
    thresh_val = float(sp['frozen_threshold'])
    high_val = float(sp['high_priority_threshold'])
    margin_val = float(sp['score_margin_above_threshold'])

    sc1, sc2, sc3, sc4 = st.columns(4)
    sc1.metric('Classifier Score', f'{score_val:.4f}')
    sc2.metric('Decision Threshold', f'{thresh_val:.4f}')
    sc3.metric('High-Priority Cut', f'{high_val:.4f}')
    sc4.metric('Margin Above Threshold', f'+{margin_val:.4f}' if margin_val >= 0 else f'{margin_val:.4f}')

    # Visual Score Gauge constructed purely from validated bounded float percentages
    score_pct = max(0.0, min(100.0, score_val * 100.0))
    thresh_pct = max(0.0, min(100.0, thresh_val * 100.0))
    high_pct = max(thresh_pct, min(100.0, high_val * 100.0))
    med_pct = max(0.0, high_pct - thresh_pct)
    high_zone_pct = max(0.0, 100.0 - high_pct)

    st.markdown(
        '<div class="soc-gauge-card">'
        f'<div class="soc-gauge-title">Classifier Score Position ({score_val:.4f}) Relative to Frozen Review Bands</div>'
        '<div class="soc-gauge-track">'
        f'<div style="width:{thresh_pct:.2f}%;background:#065F46;" title="Benign (&lt; {thresh_val:.4f})"></div>'
        f'<div style="width:{med_pct:.2f}%;background:#92400E;" title="Medium Priority [{thresh_val:.4f}, {high_val:.4f})"></div>'
        f'<div style="width:{high_zone_pct:.2f}%;background:#991B1B;" title="High Priority (&gt;= {high_val:.4f})"></div>'
        f'<div class="soc-gauge-marker" style="left:{score_pct:.2f}%;" title="Alert Score: {score_val:.4f}"></div>'
        '</div>'
        '<div class="soc-gauge-legend">'
        f'<span>Benign: 0.0000 &ndash; {thresh_val:.4f}</span>'
        f'<span>Medium Priority: {thresh_val:.4f} &ndash; {high_val:.4f}</span>'
        f'<span>High Priority: {high_val:.4f} &ndash; 1.0000</span>'
        '</div>'
        '</div>',
        unsafe_allow_html=True,
    )
    st.info(sp['priority_explanation'])

    # D. Descriptive Engineered Flow Context
    st.markdown('**Descriptive Engineered Flow Context**')
    st.caption(ctx_wrap['disclaimer'])

    pkt_share = max(0.0, min(1.0, float(ctx_vals.get('source_packet_share', 0.0))))
    byte_share = max(0.0, min(1.0, float(ctx_vals.get('source_byte_share', 0.0))))
    pkt_src_pct = pkt_share * 100.0
    pkt_dst_pct = 100.0 - pkt_src_pct
    byte_src_pct = byte_share * 100.0
    byte_dst_pct = 100.0 - byte_src_pct

    pcol1, pcol2 = st.columns(2)
    with pcol1:
        st.caption(f'Packet Asymmetry: Source {pkt_src_pct:.1f}% vs Destination {pkt_dst_pct:.1f}%')
        st.markdown(
            '<div class="soc-prop-track">'
            f'<div style="width:{pkt_src_pct:.2f}%;background:#38BDF8;"></div>'
            f'<div style="width:{pkt_dst_pct:.2f}%;background:#334155;"></div>'
            '</div>',
            unsafe_allow_html=True,
        )
    with pcol2:
        st.caption(f'Byte Asymmetry: Source {byte_src_pct:.1f}% vs Destination {byte_dst_pct:.1f}%')
        st.markdown(
            '<div class="soc-prop-track">'
            f'<div style="width:{byte_src_pct:.2f}%;background:#38BDF8;"></div>'
            f'<div style="width:{byte_dst_pct:.2f}%;background:#334155;"></div>'
            '</div>',
            unsafe_allow_html=True,
        )

    ctx_specs = [
        ('Total Packets', 'total_packets', f"{int(round(float(ctx_vals['total_packets']))):,} pkts" if 'total_packets' in ctx_vals else '-', 'spkts + dpkts'),
        ('Total Bytes', 'total_bytes', _fmt_bytes_value(float(ctx_vals['total_bytes'])) if 'total_bytes' in ctx_vals else '-', 'sbytes + dbytes'),
        ('Source Packet Share', 'source_packet_share', f"{float(ctx_vals['source_packet_share']) * 100:.2f}%" if 'source_packet_share' in ctx_vals else '-', 'Fraction of total packets sent by source'),
        ('Source Byte Share', 'source_byte_share', f"{float(ctx_vals['source_byte_share']) * 100:.2f}%" if 'source_byte_share' in ctx_vals else '-', 'Fraction of total bytes sent by source'),
        ('Source Bytes per Packet', 'source_bytes_per_packet', f"{float(ctx_vals['source_bytes_per_packet']):.2f} B/pkt" if 'source_bytes_per_packet' in ctx_vals else '-', 'Average outbound packet size'),
        ('Destination Bytes per Packet', 'destination_bytes_per_packet', f"{float(ctx_vals['destination_bytes_per_packet']):.2f} B/pkt" if 'destination_bytes_per_packet' in ctx_vals else '-', 'Average inbound packet size'),
        ('Zero-Duration Connection', 'zero_duration', 'Yes (1)' if int(ctx_vals.get('zero_duration', 0)) == 1 else 'No (0)', '1 when dur <= 0 else 0'),
        ('Log Packet Rate', 'log_packet_rate', f"{float(ctx_vals['log_packet_rate']):.4f}" if 'log_packet_rate' in ctx_vals else '-', 'log1p(total_packets / effective duration)'),
        ('Log Byte Rate', 'log_byte_rate', f"{float(ctx_vals['log_byte_rate']):.4f}" if 'log_byte_rate' in ctx_vals else '-', 'log1p(total_bytes / effective duration)'),
    ]
    ctx_table = [
        {'Measurement': label, 'Engineered Field': field, 'Value': val, 'Notes': note}
        for label, field, val, note in ctx_specs
        if field in ctx_vals
    ]
    if ctx_table:
        st.dataframe(pd.DataFrame(ctx_table), use_container_width=True, hide_index=True)

    # E. Analyst Triage Checklist & Raw JSON / Developer Details
    st.markdown('**Analyst Triage Checklist**')
    for idx, item in enumerate(detail.get('analyst_checklist', STATIC_ANALYST_CHECKLIST), start=1):
        st.write(f'{idx}. {item}')

    with st.expander('View Raw JSON / Developer Details', expanded=False):
        st.json(detail)


def _render_alert_queue(
    *,
    active_analysis: dict[str, Any] | None,
    is_stale: bool,
    domain: str,
    profile: str,
    input_meta: dict[str, Any] | None,
) -> None:
    st.subheader('Alert Queue')
    if not _show_stale_or_empty_notice(
        active_analysis=active_analysis,
        is_stale=is_stale,
        domain=domain,
        profile=profile,
        input_meta=input_meta,
    ):
        return

    assert active_analysis is not None
    alerts_df: pd.DataFrame = active_analysis['alerts_df']
    descriptor: dict[str, Any] = active_analysis['descriptor']

    if len(alerts_df) == 0:
        st.info('Zero suspicious flows exceeded the frozen decision threshold in this batch.')
        return

    prio_opts = sorted(alerts_df['priority'].astype(str).unique().tolist())
    proto_opts = sorted(alerts_df['proto'].astype(str).unique().tolist())
    service_opts = sorted(alerts_df['service'].astype(str).unique().tolist())
    state_opts = sorted(alerts_df['state'].astype(str).unique().tolist())
    triage_opts = sorted(alerts_df['triage_status'].astype(str).unique().tolist())

    f1, f2, f3, f4 = st.columns(4)
    with f1:
        sel_prio = st.multiselect('Priority', options=prio_opts, default=prio_opts, key='q_prio')
    with f2:
        sel_proto = st.multiselect('Protocol', options=proto_opts, default=proto_opts, key='q_proto')
    with f3:
        sel_service = st.multiselect('Service', options=service_opts, default=service_opts, key='q_service')
    with f4:
        sel_state = st.multiselect('Connection State', options=state_opts, default=state_opts, key='q_state')

    g1, g2, g3, g4 = st.columns([2, 2, 2, 1])
    with g1:
        sel_triage = st.multiselect('Triage Status', options=triage_opts, default=triage_opts, key='q_triage')
    with g2:
        score_range = st.slider('Score Range', min_value=0.0, max_value=1.0, value=(0.0, 1.0), step=0.01, key='q_score_rng')
    with g3:
        query = st.text_input('Search alert_id / source_event_id', value='', key='q_search')
    with g4:
        sort_by = st.selectbox(
            'Sort By',
            options=['score', 'priority', 'triage_status', 'proto', 'service', 'state', 'alert_id'],
            index=0,
            key='q_sort_col',
        )
        sort_asc = st.checkbox('Ascending', value=False, key='q_sort_asc')

    filtered = filter_alerts_dataframe(
        alerts_df,
        priorities=sel_prio,
        protos=sel_proto,
        services=sel_service,
        states=sel_state,
        triage_states=sel_triage,
        score_range=score_range,
        alert_id_query=query,
        sort_by=sort_by,
        ascending=sort_asc,
    )

    st.caption(f'Displaying **{len(filtered)}** of **{len(alerts_df)}** total suspicious alerts.')

    display_cols = [
        c for c in (
            'alert_id', 'priority', 'triage_status', 'score', 'threshold',
            'proto', 'service', 'state', 'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes',
            'source_event_id', 'occurrence_index',
        )
        if c in filtered.columns
    ]
    st.dataframe(filtered[display_cols], use_container_width=True, hide_index=True)

    payloads = build_export_payloads(active_analysis, filtered_alerts_df=filtered)
    d1, d2, d3 = st.columns(3)
    with d1:
        st.download_button(
            'Download Filtered Alerts CSV',
            data=payloads['filtered_alerts_csv'],
            file_name=SAFE_DOWNLOAD_FILENAMES['filtered_alerts_csv'],
            mime='text/csv',
            key='dl_filtered_alerts_csv',
        )
    with d2:
        st.download_button(
            'Download Full Alerts CSV',
            data=payloads['alerts_csv'],
            file_name=SAFE_DOWNLOAD_FILENAMES['alerts_csv'],
            mime='text/csv',
            key='dl_queue_alerts_csv',
        )
    with d3:
        st.download_button(
            'Download Alerts JSON',
            data=payloads['alerts_json'],
            file_name=SAFE_DOWNLOAD_FILENAMES['alerts_json'],
            mime='application/json',
            key='dl_queue_alerts_json',
        )

    st.divider()
    st.markdown('**Alert Detail Inspector**')
    inspect_source = filtered if len(filtered) > 0 else alerts_df
    inspect_ids = inspect_source['alert_id'].astype(str).tolist()
    selected_alert_id = st.selectbox('Select Alert ID to Inspect', options=inspect_ids, key='inspect_alert_id')
    match_rows = alerts_df.loc[alerts_df['alert_id'].astype(str) == str(selected_alert_id)]
    if len(match_rows) > 0:
        _render_alert_detail_inspector(match_rows.iloc[0], descriptor)


def _render_analyst_triage(
    *,
    active_analysis: dict[str, Any] | None,
    is_stale: bool,
    domain: str,
    profile: str,
    input_meta: dict[str, Any] | None,
    public_demo: bool = False,
) -> None:
    st.subheader('Analyst Triage')
    if not _show_stale_or_empty_notice(
        active_analysis=active_analysis,
        is_stale=is_stale,
        domain=domain,
        profile=profile,
        input_meta=input_meta,
        public_demo=public_demo,
    ):
        return

    assert active_analysis is not None
    alerts_df: pd.DataFrame = active_analysis['alerts_df']
    if len(alerts_df) == 0:
        st.info('Zero suspicious alerts are present in this batch for triage.')
        return

    if public_demo:
        st.info(
            'Session-Isolated Triage Mode (Public Demo): All triage state transitions live strictly in your private '
            'browser session memory and are never written to shared server storage. Download Triage History JSON below if needed.'
        )
    elif active_analysis.get('persisted'):
        st.success(
            f"Persistent Batch Mode (`{active_analysis['batch_id']}`): Valid triage decisions append atomically under "
            'single-user file-lock protection to `triage_events.jsonl` cleanly separate from immutable predictions and survive browser reloads.'
        )
    else:
        st.warning(
            'Session-Only Mode: Triage decisions live in browser session memory only until you save this batch in '
            '**Analyze Traffic** (which persists all validated session events cleanly into `triage_events.jsonl`). '
            'Immutable classifier scores and alerts are never altered.'
        )

    if st.session_state.get('last_triage_notice'):
        st.success(st.session_state['last_triage_notice'])

    alert_ids = alerts_df['alert_id'].astype(str).tolist()
    selected_aid = st.selectbox('Select Alert for Triage', options=alert_ids, key='triage_alert_selector')
    sel_row = alerts_df.loc[alerts_df['alert_id'].astype(str) == str(selected_aid)].iloc[0]
    current_state = str(sel_row['triage_status'])
    allowed_next = sorted(ALLOWED_TRIAGE_TRANSITIONS.get(current_state, set()))

    k1, k2, k3, k4 = st.columns([1.4, 0.7, 0.8, 1.4])
    k1.metric('Current Triage State', current_state)
    k2.metric('Priority', str(sel_row['priority']))
    k3.metric('Score', f"{float(sel_row['score']):.4f}")
    k4.metric('Flow (Proto / Svc / State)', f"{sel_row['proto']} / {sel_row['service']} / {sel_row['state']}")

    if not allowed_next:
        st.info(f'Alert `{selected_aid}` is in terminal state `{current_state}`; no further state transitions are permitted.')
    else:
        with st.form(key=f'triage_form_{active_analysis["batch_id"]}'):
            target_state = st.selectbox('Transition To', options=allowed_next, key='triage_target_state')
            analyst_note = st.text_area(
                f'Analyst Note (max {MAX_ANALYST_NOTE_LENGTH} chars)',
                max_chars=MAX_ANALYST_NOTE_LENGTH,
                key='triage_analyst_note',
            )
            submitted = st.form_submit_button('Submit Triage Decision', type='primary')

        if submitted:
            token = _get_triage_token(str(active_analysis['batch_id']), str(selected_aid), current_state)
            try:
                updated_res, event = submit_dashboard_triage_decision(
                    active_analysis,
                    str(selected_aid),
                    str(target_state),
                    analyst_note=str(analyst_note or ''),
                    expected_previous_state=current_state,
                    submission_token=token,
                )
                st.session_state['active_analysis'] = updated_res
                # Advance token namespace so duplicate submission cannot replay seamlessly
                st.session_state['triage_tokens'].pop(
                    f"{active_analysis['batch_id']}|{selected_aid}|{current_state}", None
                )
                st.session_state['last_triage_notice'] = (
                    f"Recorded triage transition `{event['previous_state']}` -> `{event['new_state']}` "
                    f"for alert `{selected_aid}` (event `{event['triage_event_id']}`)."
                )
                st.rerun()
            except Exception as exc:
                st.error(f'Triage transition rejected: {exc}')

    st.divider()
    st.markdown('**Authoritative Triage Audit History**')
    history = active_analysis.get('triage_history', [])
    if not history:
        st.caption('No triage decisions recorded yet for this batch.')
    else:
        hist_df = pd.DataFrame(history)
        st.dataframe(hist_df, use_container_width=True, hide_index=True)

    payloads = build_export_payloads(active_analysis)
    st.download_button(
        'Download Triage History JSON',
        data=payloads['triage_history_json'],
        file_name=SAFE_DOWNLOAD_FILENAMES['triage_history_json'],
        mime='application/json',
        key='dl_triage_history_json',
    )


_EVALUATION_CHART_CAPTIONS: dict[str, str] = {
    'confusion': 'Held-Out Test Confusion Matrix',
    'roc': 'Held-Out Test ROC Curve',
    'pr': 'Held-Out Test Precision-Recall Curve',
}


def _render_evaluation_metric_grid(metrics: dict[str, Any]) -> None:
    """Render standardized 2x5 evaluation KPI cards shared across Legacy V1 and Evaluated V2."""
    r1c1, r1c2, r1c3, r1c4, r1c5 = st.columns(5)
    r1c1.metric('Average Precision', f"{float(metrics['average_precision']):.4f}")
    r1c2.metric('ROC-AUC', f"{float(metrics['roc_auc']):.4f}")
    r1c3.metric('Precision', f"{float(metrics['precision']):.4f}")
    r1c4.metric('Recall', f"{float(metrics['recall']):.4f}")
    r1c5.metric('False Positive Rate', f"{float(metrics['false_positive_rate']) * 100:.2f}%")

    r2c1, r2c2, r2c3, r2c4, r2c5 = st.columns([0.9, 0.9, 0.9, 1.15, 1.25])
    r2c1.metric('Accuracy', f"{float(metrics['accuracy']):.4f}")
    r2c2.metric('F1 Score', f"{float(metrics['f1']):.4f}")
    r2c3.metric('F2 Score', f"{float(metrics['f2']):.4f}")
    r2c4.metric('TP / FN', f"{int(metrics['tp']):,} / {int(metrics['fn']):,}")
    r2c5.metric('TN / FP', f"{int(metrics['tn']):,} / {int(metrics['fp']):,}")


def _render_evaluation_charts(charts: dict[str, Any], *, prefix: str = '') -> None:
    """Render verified evaluation chart images cleanly in a balanced 2-column grid."""
    if not charts:
        return
    st.divider()
    st.markdown('**Verified Evaluation Charts**')
    chart_items = list(charts.items())
    for idx in range(0, len(chart_items), 2):
        cols = st.columns(2)
        for offset in range(2):
            if idx + offset < len(chart_items):
                cname, cpath = chart_items[idx + offset]
                label = _EVALUATION_CHART_CAPTIONS.get(cname, cname)
                caption = f'{prefix}{label}' if prefix else label
                with cols[offset]:
                    st.image(cpath, caption=caption, width='stretch')


def _render_hypothetical_burden_calculator(*, recall: float, false_positive_rate: float) -> None:
    """Render the interactive hypothetical alert-burden projection tool using active held-out metrics."""
    st.divider()
    st.markdown('**Illustrative Hypothetical Alert-Burden Projection**')
    st.caption(
        'Hypothetical modeling tool under constant Recall/FPR assumptions only — '
        'NOT a verified measurement on real enterprise traffic.'
    )
    hc1, hc2, hc3 = st.columns(3)
    with hc1:
        hyp_vol = st.number_input('Hypothetical Flows per Window', min_value=100, max_value=10_000_000, value=10_000, step=1000, key='hyp_vol')
    with hc2:
        hyp_prev_pct = st.slider('Hypothetical Attack Prevalence (%)', min_value=0.1, max_value=50.0, value=1.0, step=0.1, key='hyp_prev_pct')
    with hc3:
        st.metric('Assumed Recall / FPR', f"{float(recall):.3f} / {float(false_positive_rate) * 100:.2f}%")

    proj = compute_hypothetical_burden_projection(
        float(recall),
        float(false_positive_rate),
        volume=int(hyp_vol),
        prevalence=float(hyp_prev_pct) / 100.0,
    )
    pc1, pc2, pc3, pc4 = st.columns(4)
    pc1.metric('Expected True Alerts', f"{proj['expected_true_alerts']:.1f}")
    pc2.metric('Expected False Alerts', f"{proj['expected_false_alerts']:.1f}")
    pc3.metric('Expected Total Alerts', f"{proj['expected_total_alerts']:.1f}")
    pc4.metric(
        'Hypothetical Alert Precision',
        f"{proj['hypothetical_precision'] * 100:.1f}%" if proj['hypothetical_precision'] is not None else 'n/a',
    )


def _render_model_evaluation(
    *,
    domain: str,
    profile: str,
    public_demo: bool = False,
    cloud_bundle: dict[str, Any] | None = None,
    cloud_descriptor: dict[str, Any] | None = None,
    cloud_report_dir: str | None = None,
) -> None:
    st.subheader('Model Evaluation (Read-Only Verified Benchmarks)')
    st.caption(
        'Displays verified model evaluation metrics matching the active verified model artifact without fabricating missing benchmarks.'
    )

    loaded_bundle = None
    legacy_report_dir: str | None = None
    if profile == LEGACY_V1_PROFILE:
        if public_demo:
            if domain == 'synthetic' and cloud_bundle is not None and cloud_descriptor is not None:
                loaded_bundle = cloud_bundle
                legacy_report_dir = cloud_report_dir
        else:
            try:
                desc = resolve_model_profile(domain, profile, project_root=PROJECT_ROOT, model_dir='models')
                loaded_bundle, _loaded_desc = _load_verified_model_cached(
                    domain,
                    profile,
                    str(desc.get('manifest_sha256', '')),
                    str(desc.get('artifact_sha256', '')),
                    str(PROJECT_ROOT),
                    'models',
                )
            except Exception:
                loaded_bundle = None

    if public_demo and (domain != 'synthetic' or profile == EVALUATED_V2_PROFILE):
        label = 'Legacy V1' if profile == LEGACY_V1_PROFILE else 'Evaluated V2'
        st.info(
            f'`{label}` for the `{domain}` domain is intentionally excluded from public cloud hosting. '
            'The original trained research models (`Evaluated V2`) and raw UNSW-NB15 datasets are maintained separately '
            'in the local research environment and are not distributed through the public repository or cloud deployment.\n\n'
            'Select Domain `synthetic` with `Legacy V1 — Cloud Demo Baseline` to inspect the live held-out '
            'synthetic evaluation metrics and charts, or review the research implementation, methodology, and documented '
            f'evaluation results in [docs/MODEL_EVALUATION.md]({PUBLIC_EVAL_DOCS_URL}).',
            title='Model Not Available in Public Demonstration',
            icon='ℹ️',
        )
        return

    eval_bundle = load_verified_historical_evaluation_bundle(
        domain,
        profile,
        project_root=PROJECT_ROOT,
        loaded_bundle=loaded_bundle,
        legacy_report_dir=legacy_report_dir,
    )
    status = eval_bundle.get('status', 'UNVERIFIED')

    if profile == LEGACY_V1_PROFILE:
        if status == 'VERIFIED_LEGACY':
            rep = eval_bundle['report']
            test_metrics = rep.get('test') if isinstance(rep.get('test'), dict) else {}
            if public_demo and domain == 'synthetic':
                st.info(
                    'Cloud Demonstration Baseline Metrics (`legacy_v1` / `baseline_v1`): These held-out synthetic split '
                    'metrics belong strictly to the active demonstration baseline and are separate from the validated '
                    'full-research `Evaluated V2` Random Forest models.',
                    title='Demonstration Model Scope',
                    icon='ℹ️',
                )
            rows_txt = f" | Rows: `{int(test_metrics['rows']):,}`" if isinstance(test_metrics.get('rows'), (int, float)) else ''
            thresh_txt = (
                f" | Threshold: `{_fmt_opt_float(rep.get('threshold'), digits=6)}`"
                if rep.get('threshold') is not None
                else ''
            )
            st.success(
                f"Verified {'Cloud Demo Baseline' if (public_demo and domain == 'synthetic') else 'legacy baseline'} report "
                f"(`run_id`: `{rep.get('run_id')}` | model: `{rep.get('selected_model', 'baseline')}`{rows_txt}{thresh_txt})"
            )
            required_kpi_keys = (
                'average_precision', 'roc_auc', 'precision', 'recall', 'false_positive_rate',
                'accuracy', 'f1', 'f2', 'tp', 'fn', 'tn', 'fp',
            )
            if all(k in test_metrics for k in required_kpi_keys):
                _render_evaluation_metric_grid(test_metrics)
            charts = eval_bundle.get('charts', {})
            chart_prefix = 'Cloud Demo Baseline — ' if (public_demo and domain == 'synthetic') else 'Legacy Baseline — '
            _render_evaluation_charts(charts, prefix=chart_prefix)
            if charts:
                st.info(
                    'Baseline Evaluation Scope: Confusion matrix and precision-recall plots are verified for this model; '
                    'standalone ROC curve images, UNSW generalization checks, and per-category breakdowns are only '
                    'generated by the full-research Evaluated V2 benchmarks.',
                    icon='ℹ️',
                )
            with st.expander('View Raw JSON / Developer Details', expanded=False):
                st.json(test_metrics)
            if isinstance(test_metrics.get('recall'), (int, float)) and isinstance(
                test_metrics.get('false_positive_rate'), (int, float)
            ):
                _render_hypothetical_burden_calculator(
                    recall=float(test_metrics['recall']),
                    false_positive_rate=float(test_metrics['false_positive_rate']),
                )
        else:
            st.warning(eval_bundle.get('note', 'Legacy evaluation report unavailable.'))
        return

    ctx = eval_bundle.get('context', {})
    if status != 'VERIFIED':
        if public_demo:
            st.info(
                'Full-research `Evaluated V2` benchmark artifacts are excluded from public cloud hosting. '
                f'Review documented results in [docs/MODEL_EVALUATION.md]({PUBLIC_EVAL_DOCS_URL}) or switch to '
                '`synthetic` / `Legacy V1 — Cloud Demo Baseline`.',
                title='Model Not Available in Public Demonstration',
                icon='ℹ️',
            )
        else:
            st.error(
                f"Verified Historical Evaluation Unavailable (`status={status}`): "
                f"{ctx.get('validation_error', 'Evaluation report failed integrity checks.')}"
            )
        return

    st.success(
        f"Verified Canonical Evaluation: `{ctx.get('evaluation_execution_id')}` | "
        f"Dataset: `{ctx.get('dataset_identity')}` | Rows: `{int(ctx.get('records', 0)):,}`"
    )
    for aux_warn in eval_bundle.get('auxiliary_warnings', []):
        st.warning(f'Auxiliary Report Verification Notice: {aux_warn}')

    _render_evaluation_metric_grid(ctx)

    subsets = eval_bundle.get('subsets', {})
    if domain == 'unsw' and subsets:
        st.divider()
        st.markdown('**UNSW-NB15 Generalization: Previously Observed vs Novel Attack Entities**')
        obs = subsets.get('previously_observed_in_dev', {})
        nov = subsets.get('novel_to_dev', {})
        nov_fpr = float(nov.get('false_positive_rate', 0.0))
        st.warning(
            f'Generalization Warning (UNSW Novel Entities): On service/state entities NOT observed during development, '
            f'the held-out false positive rate is **{nov_fpr * 100:.2f}%** '
            f"(Recall: **{float(nov.get('recall', 0.0)):.4f}**, Precision: **{float(nov.get('precision', 0.0)):.4f}**). "
            'Do NOT deploy this model to live production networks without threshold recalibration and live baseline validation.'
        )
        sc1, sc2 = st.columns(2)
        with sc1:
            st.markdown('**Previously Observed in Development**')
            st.json(obs)
        with sc2:
            st.markdown('**Novel to Development**')
            st.json(nov)

    categories = eval_bundle.get('categories', [])
    if categories:
        st.divider()
        st.markdown('**Per-Category / Per-Scenario Held-Out Breakdown**')
        st.dataframe(pd.DataFrame(categories), use_container_width=True, hide_index=True)

    charts = eval_bundle.get('charts', {})
    _render_evaluation_charts(charts)

    _render_hypothetical_burden_calculator(
        recall=float(ctx['recall']),
        false_positive_rate=float(ctx['false_positive_rate']),
    )


def _render_system_information(
    *,
    domain: str,
    profile: str,
    public_demo: bool = False,
    cloud_bootstrap_info: dict[str, Any] | None = None,
    cloud_error: str | None = None,
) -> None:
    st.subheader('System Information & Operational Safeguards')

    st.markdown('**1. Model Registry & Profile Status**')
    rows: list[dict[str, str]] = []
    diagnostics: list[dict[str, str]] = []
    active_feature_version = 'Unavailable'
    active_ready = False
    cloud_descriptor = (cloud_bootstrap_info or {}).get('descriptor')

    for d in ('synthetic', 'unsw'):
        availability = _resolve_domain_profile_availability(
            d,
            public_demo=public_demo,
            cloud_descriptor=cloud_descriptor,
            cloud_error=cloud_error,
        )
        for p in (EVALUATED_V2_PROFILE, LEGACY_V1_PROFILE):
            entry = availability[p]
            if entry['ready'] and entry['descriptor'] is not None:
                desc = entry['descriptor']
                if d == domain and p == profile:
                    active_ready = True
                    active_feature_version = str(desc.get('feature_version') or '-')
                rows.append({
                    'Domain': d,
                    'Profile': _format_profile_label(p, ready=True, public_demo=public_demo),
                    'Status': '🟢 READY',
                    'Model Family': str(desc.get('model_family') or '-'),
                    'Feature Version': str(desc.get('feature_version') or '-'),
                    'Run ID': str(desc.get('run_id') or '-'),
                    'Decision Threshold': _fmt_opt_float(desc.get('threshold'), digits=6, fallback='-'),
                    'Artifact SHA-256 Prefix': str(desc.get('artifact_sha256', ''))[:16],
                })
            else:
                badge, _ = _classify_unavailable_reason(entry.get('technical_error'), entry.get('error_type'))
                rows.append({
                    'Domain': d,
                    'Profile': _format_profile_label(p, ready=False, public_demo=public_demo),
                    'Status': badge,
                    'Model Family': '-',
                    'Feature Version': '-',
                    'Run ID': '-',
                    'Decision Threshold': '-',
                    'Artifact SHA-256 Prefix': '-',
                })
                if entry.get('technical_error') and not entry.get('excluded_in_public_demo'):
                    diagnostics.append({
                        'Domain': d,
                        'Profile': p,
                        'Diagnostic': str(entry['technical_error']),
                    })

    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    if public_demo:
        init_status = str((cloud_bootstrap_info or {}).get('status', 'UNKNOWN'))
        storage_kind = str((cloud_bootstrap_info or {}).get('storage_kind', 'isolated'))
        st.info(
            'Cloud Demonstration Model Policy: `synthetic` / `Legacy V1` runs an isolated baseline (`baseline_v1`) '
            f'trained once per container from artificial synthetic flows (`bootstrap={init_status}`, `storage={storage_kind}`). '
            'The original trained research models (`Evaluated V2`) and raw UNSW-NB15 datasets are maintained separately in the '
            'local research environment and are not distributed through the public repository or cloud deployment; the research '
            f'implementation, methodology, and documented evaluation results are available in the GitHub repository ([README]({PUBLIC_REPO_DOCS_URL})).'
        )
    else:
        st.info(
            'Legacy Artifact Note: Historical `models/synthetic.joblib` is not installed in this workspace '
            'and has intentionally NOT been regenerated; selecting `synthetic` with Legacy V1 cleanly blocks '
            'inference without silent fallback to Evaluated V2.'
        )
    if diagnostics:
        with st.expander('Technical Details', expanded=False):
            st.dataframe(pd.DataFrame(diagnostics), use_container_width=True, hide_index=True)

    runtime_env_raw = {
        'deployment_mode': 'public_cloud_demo' if public_demo else 'local_console',
        'active_domain': domain,
        'active_profile': profile,
        'feature_version': active_feature_version,
        'python': platform.python_version(),
        'numpy': np.__version__,
        'pandas': pd.__version__,
        'scikit_learn': sklearn.__version__,
        'joblib': joblib.__version__,
        'streamlit': st.__version__,
        'required_input_features': list(FEATURES),
    }

    c1, c2 = st.columns(2)
    with c1:
        st.markdown('**2. Runtime Environment & ML Stack**')
        r_m1, r_m2, r_m3 = st.columns(3)
        r_m1.metric('Python', platform.python_version())
        r_m2.metric('Streamlit', st.__version__)
        r_m3.metric('Feature Schema', active_feature_version)

        runtime_rows = [
            {'Category': 'Runtime Environment', 'Component': 'Active Traffic Domain', 'Version / Setting': domain},
            {
                'Category': 'Runtime Environment',
                'Component': 'Active Model Profile',
                'Version / Setting': _format_profile_label(profile, ready=active_ready, public_demo=public_demo).split(' — ')[0],
            },
            {'Category': 'Runtime Environment', 'Component': 'Python Interpreter', 'Version / Setting': platform.python_version()},
            {'Category': 'Runtime Environment', 'Component': 'Streamlit UI Framework', 'Version / Setting': st.__version__},
            {'Category': 'Machine Learning Dependencies', 'Component': 'NumPy', 'Version / Setting': np.__version__},
            {'Category': 'Machine Learning Dependencies', 'Component': 'Pandas', 'Version / Setting': pd.__version__},
            {'Category': 'Machine Learning Dependencies', 'Component': 'Scikit-learn', 'Version / Setting': sklearn.__version__},
            {'Category': 'Machine Learning Dependencies', 'Component': 'Joblib', 'Version / Setting': joblib.__version__},
        ]
        st.dataframe(pd.DataFrame(runtime_rows), use_container_width=True, hide_index=True)

        st.markdown('**Required Input Features (8-Column Schema)**')
        feature_roles = {
            'proto': 'Categorical — Network Protocol',
            'service': 'Categorical — Network Service',
            'state': 'Categorical — Connection State',
            'dur': 'Numeric — Connection Duration (seconds)',
            'spkts': 'Numeric — Source Packets',
            'dpkts': 'Numeric — Destination Packets',
            'sbytes': 'Numeric — Source Bytes',
            'dbytes': 'Numeric — Destination Bytes',
        }
        feat_rows = [{'Column': col, 'Role & Unit': feature_roles.get(col, 'Input feature')} for col in FEATURES]
        st.dataframe(pd.DataFrame(feat_rows), use_container_width=True, hide_index=True)

        with st.expander('View Raw JSON / Developer Details', expanded=False):
            st.json(runtime_env_raw)
    with c2:
        st.markdown('**3. Security & Guardrail Enforcement**')
        if public_demo:
            st.write(
                f'- **Multi-Visitor Session Isolation**: All staged samples, scored results, and triage events reside strictly inside `st.session_state`; shared disk batch persistence is disabled.\n'
                f'- **Synthetic-Only Public Inputs**: External telemetry uploads are disabled on the public demo; inputs are validated against the 8-feature schema (`{MAX_UPLOAD_BYTES // (1024 * 1024)} MB` / `{MAX_UPLOAD_ROWS:,}` row caps) and exported safely (`safe_csv`, `allow_nan=False`).\n'
                '- **Controlled Model Bootstrap**: Synthetic demonstration baseline (`legacy_v1`, `baseline_v1`) initializes once in isolated storage with SHA-256 verification and no silent fallback to `evaluated_v2`.\n'
                '- **Streamlit Config & Privacy**: Usage telemetry disabled (`gatherUsageStats = false`), headless container serving enabled, zero external API calls or packet capture.\n'
                '- **Explicit Operational Scope**: Offline synthetic cloud demonstration prototype only — not certified for production SOC alerting.'
            )
        else:
            st.write(
                f'- **Loopback Localhost Binding**: `.streamlit/config.toml` binds `127.0.0.1`, disables usage telemetry (`gatherUsageStats = false`), and caps upload size at `10 MB`.\n'
                f'- **Upload Guardrails**: In-memory CSV size cap `{MAX_UPLOAD_BYTES // (1024 * 1024)} MB` and `{MAX_UPLOAD_ROWS:,}` rows; rejects formula prefixes cleanly on CSV export (`safe_csv`) and rejects NaN/Inf in JSON.\n'
                '- **Directory & Symlink Hardening**: Output writes require verified relative paths inside `outputs/detection/` with symlink/reparse checks.\n'
                '- **Persistent Triage Integrity**: Saved batches persist sequential `triage_events.jsonl` with authoritative state enforcement and replay protection.\n'
                '- **Explicit Operational Scope**: Research and demonstration prototype only — not certified for unattended production SOC alerting.'
            )


def main() -> None:
    public_demo = is_public_demo_mode()
    page_title = (
        'Public SOC Demonstration — AI Network Flow Threat Detection'
        if public_demo
        else 'Local SOC Analyst Console — Network Flow Threat Detection'
    )
    st.set_page_config(
        page_title=page_title,
        page_icon='🛡️',
        layout='wide',
        initial_sidebar_state='expanded',
    )
    st.markdown(_SOC_DARK_CSS, unsafe_allow_html=True)
    _init_session_state(public_demo=public_demo)

    cloud_bootstrap_info: dict[str, Any] | None = None
    cloud_bootstrap_error: str | None = None
    cloud_bundle: dict[str, Any] | None = None
    cloud_descriptor: dict[str, Any] | None = None
    cloud_report_dir: str | None = None
    if public_demo:
        with st.spinner('Preparing isolated synthetic demonstration baseline...'):
            try:
                cloud_bootstrap_info = _bootstrap_cloud_demo_cached(str(PROJECT_ROOT))
                cloud_bundle = cloud_bootstrap_info.get('bundle')
                cloud_descriptor = cloud_bootstrap_info.get('descriptor')
                cloud_report_dir = str(cloud_bootstrap_info['report_dir'])
            except Exception as exc:
                cloud_bootstrap_error = _sanitize_ui_error(exc)

    section, domain, profile, source_choice, ns_raw, uploaded_file, profile_availability = _render_sidebar(
        public_demo=public_demo,
        cloud_descriptor=cloud_descriptor,
        cloud_error=cloud_bootstrap_error,
    )

    # Resolve model profile live after reading current sidebar controls
    selected_entry = profile_availability.get(profile, {})
    live_descriptor: dict[str, Any] | None = selected_entry.get('descriptor')
    model_error: str | None = selected_entry.get('technical_error')
    model_dir_str = str(selected_entry.get('model_dir') or 'models')
    model_entry: dict[str, Any] = dict(selected_entry)
    if public_demo and cloud_bootstrap_error is not None and domain == 'synthetic' and profile == LEGACY_V1_PROFILE:
        live_descriptor = None
        model_error = cloud_bootstrap_error
        model_entry = {
            'ready': False,
            'descriptor': None,
            'error_type': 'RuntimeError',
            'excluded_in_public_demo': False,
            'technical_error': cloud_bootstrap_error,
        }

    staged_df: pd.DataFrame | None = None
    input_meta: dict[str, Any] | None = None
    input_error: str | None = None

    ns_error: str | None = None
    validated_ns = 'demo_session' if public_demo else 'ui_session'
    try:
        validated_ns = validate_source_namespace(ns_raw)
    except Exception as exc:
        ns_error = _sanitize_ui_error(exc)

    try:
        if public_demo:
            source_spec = PUBLIC_DEMO_INPUT_SOURCES.get(source_choice)
            if source_spec is None:
                input_error = 'Selected input source is restricted in Public Demonstration Mode.'
            else:
                staged_df, input_meta = load_and_validate_input_source(
                    source_spec['source_mode'],
                    project_root=PROJECT_ROOT,
                )
        elif source_choice == 'Bundled Sample':
            staged_df, input_meta = load_and_validate_input_source('bundled_demo', project_root=PROJECT_ROOT)
        else:
            if uploaded_file is not None:
                staged_df, input_meta = load_and_validate_input_source(
                    'uploaded_csv',
                    project_root=PROJECT_ROOT,
                    uploaded_bytes=uploaded_file.getvalue(),
                    source_label=uploaded_file.name,
                )
            else:
                input_error = 'Please upload a CSV file.'
    except Exception as exc:
        input_error = _sanitize_ui_error(exc)

    # Render live model readiness & staged input status inside sidebar cleanly
    with st.sidebar:
        st.divider()
        if live_descriptor is not None:
            st.success(
                f"Model Ready: {live_descriptor['domain']} / "
                f"{_format_profile_label(live_descriptor['model_profile'], ready=True, public_demo=public_demo).split(' — ')[0]} | "
                f"Run ID: {live_descriptor.get('run_id') or 'on-load'} | "
                f"Threshold: {_fmt_opt_float(live_descriptor.get('threshold'), digits=4)}"
            )
        else:
            _render_model_unavailable_notice(
                domain=domain,
                profile=profile,
                entry=model_entry,
                public_demo=public_demo,
                in_sidebar=True,
                include_expander=True,
            )
        if input_error is not None:
            st.error(f'Staged Input Error: {input_error}')
        elif input_meta is not None:
            st.success(
                f"Staged Input OK: {input_meta['source_label']} "
                f"({input_meta['rows']} rows, SHA-256 {input_meta['input_sha256'][:12]}...)"
            )
        if ns_error is not None:
            st.error(f'Namespace Error: {ns_error}')
        st.caption(
            'Public cloud SOC demo | Session-isolated state | Synthetic demo data only'
            if public_demo
            else 'Offline localhost SOC prototype | Zero external telemetry | Zero automatic model training'
        )
        st.markdown(
            '<div class="soc-sidebar-footer">'
            '&copy; 2026 <strong>Ayush Saxena.</strong><br/>'
            'All rights reserved.'
            '</div>',
            unsafe_allow_html=True,
        )

    active_analysis: dict[str, Any] | None = st.session_state.get('active_analysis')
    expected_context_key: str | None = None
    if live_descriptor is not None and input_meta is not None and ns_error is None:
        expected_context_key = compute_analysis_context_key(
            input_sha256=str(input_meta['input_sha256']),
            domain=domain,
            profile=profile,
            artifact_sha256=str(live_descriptor.get('artifact_sha256', '')),
            source_namespace=validated_ns,
        )

    is_stale = False
    if active_analysis is not None:
        if active_analysis.get('from_reopen') and active_analysis.get('persisted') and active_analysis.get('batch_dir') and not public_demo:
            desc = active_analysis.get('descriptor', {})
            snap = active_analysis.get('reopened_ui_snapshot', {})
            cur_input_sha = input_meta['input_sha256'] if input_meta is not None else None
            is_stale = (
                desc.get('domain') != domain
                or desc.get('model_profile') != profile
                or (bool(snap) and (
                    st.session_state.get('input_source_mode') != snap.get('source_choice')
                    or cur_input_sha != snap.get('input_sha256')
                    or validated_ns != snap.get('namespace')
                ))
            )
        elif expected_context_key is None or active_analysis.get('context_key') != expected_context_key:
            is_stale = True

    _render_top_status_bar(
        domain=domain,
        profile=profile,
        live_descriptor=live_descriptor,
        input_meta=input_meta,
        active_analysis=active_analysis,
        is_stale=is_stale,
        public_demo=public_demo,
    )

    if section == 'Security Overview':
        _render_security_overview(
            active_analysis=active_analysis,
            is_stale=is_stale,
            domain=domain,
            profile=profile,
            input_meta=input_meta,
            public_demo=public_demo,
        )
    elif section == 'Analyze Traffic':
        _render_analyze_traffic(
            domain=domain,
            profile=profile,
            live_descriptor=live_descriptor,
            model_error=model_error,
            model_entry=model_entry,
            staged_df=staged_df,
            input_meta=input_meta,
            input_error=input_error,
            source_namespace=validated_ns,
            ns_error=ns_error,
            active_analysis=active_analysis,
            is_stale=is_stale,
            public_demo=public_demo,
            model_dir_str=model_dir_str,
            cloud_bundle=cloud_bundle,
            cloud_descriptor=cloud_descriptor,
        )
    elif section == 'Alert Queue':
        _render_alert_queue(
            active_analysis=active_analysis,
            is_stale=is_stale,
            domain=domain,
            profile=profile,
            input_meta=input_meta,
        )
    elif section == 'Analyst Triage':
        _render_analyst_triage(
            active_analysis=active_analysis,
            is_stale=is_stale,
            domain=domain,
            profile=profile,
            input_meta=input_meta,
            public_demo=public_demo,
        )
    elif section == 'Model Evaluation':
        _render_model_evaluation(
            domain=domain,
            profile=profile,
            public_demo=public_demo,
            cloud_bundle=cloud_bundle,
            cloud_descriptor=cloud_descriptor,
            cloud_report_dir=cloud_report_dir,
        )
    else:
        _render_system_information(
            domain=domain,
            profile=profile,
            public_demo=public_demo,
            cloud_bootstrap_info=cloud_bootstrap_info,
            cloud_error=cloud_bootstrap_error,
        )


if __name__ == '__main__':
    main()
