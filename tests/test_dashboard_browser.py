"""Real headless Chrome (CDP) + live Streamlit end-to-end browser tests for TASK 008 (REV-006)."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
from typing import Any

import pytest
import requests
from websockets.sync.client import connect as ws_connect

REPO_ROOT = Path(__file__).resolve().parents[1]

CHROME_CANDIDATES = (
    Path(r'C:\Program Files\Google\Chrome\Application\chrome.exe'),
    Path(r'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe'),
    Path(r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'),
)


def _find_browser_executable() -> Path | None:
    for env_key in ('CHROME_BIN', 'BROWSER_BIN'):
        val = os.environ.get(env_key, '').strip()
        if val and Path(val).is_file():
            return Path(val)
    for cand in CHROME_CANDIDATES:
        if cand.is_file():
            return cand
    for name in ('google-chrome', 'chromium', 'chromium-browser', 'chrome', 'msedge'):
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])


class _CDPClient:
    """Minimal synchronous Chrome DevTools Protocol client over WebSocket."""

    def __init__(self, ws_url: str) -> None:
        self._cm = ws_connect(ws_url, max_size=64 * 1024 * 1024)
        self.ws = self._cm.__enter__()
        self._msg_id = 0
        self.console_errors: list[str] = []
        self.runtime_exceptions: list[str] = []

    def close(self) -> None:
        try:
            self._cm.__exit__(None, None, None)
        except Exception:
            pass

    def call(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 20.0) -> dict[str, Any]:
        self._msg_id += 1
        cid = self._msg_id
        payload = {'id': cid, 'method': method, 'params': params or {}}
        self.ws.send(json.dumps(payload))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            raw = self.ws.recv(timeout=max(0.1, deadline - time.monotonic()))
            msg = json.loads(raw)
            if 'method' in msg:
                mname = msg['method']
                if mname == 'Runtime.exceptionThrown':
                    self.runtime_exceptions.append(json.dumps(msg.get('params', {}))[:400])
                elif mname == 'Runtime.consoleAPICalled':
                    p = msg.get('params', {})
                    if p.get('type') == 'error':
                        self.console_errors.append(json.dumps(p.get('args', []))[:400])
                continue
            if msg.get('id') == cid:
                if 'error' in msg:
                    raise RuntimeError(f'CDP {method} failed: {msg["error"]}')
                return msg.get('result', {})
        raise TimeoutError(f'Timed out waiting for CDP response to {method}')

    def eval_js(self, expr: str) -> Any:
        res = self.call(
            'Runtime.evaluate',
            {
                'expression': expr,
                'returnByValue': True,
                'awaitPromise': True,
            },
        )
        exc = res.get('exceptionDetails')
        if exc:
            raise RuntimeError(f'JS evaluation exception: {exc}')
        return res.get('result', {}).get('value')

    def wait_idle(self, timeout: float = 30.0) -> None:
        deadline = time.monotonic() + timeout
        time.sleep(0.35)
        while time.monotonic() < deadline:
            busy = self.eval_js(
                """
                (() => {
                    const sw = document.querySelector('[data-testid="stStatusWidget"]');
                    if (sw) {
                        const txt = (sw.innerText || '').toLowerCase();
                        if (txt.includes('running') || txt.includes('connecting') || txt.includes('stop')) return true;
                    }
                    const app = document.querySelector('[data-testid="stAppViewContainer"]');
                    if (app && app.getAttribute('data-test-script-state') === 'running') return true;
                    return false;
                })()
                """
            )
            if not busy:
                time.sleep(0.3)
                return
            time.sleep(0.2)
        raise TimeoutError('Timed out waiting for Streamlit app to become idle')

    def wait_for_text(self, needle: str, timeout: float = 25.0) -> str:
        deadline = time.monotonic() + timeout
        last_text = ''
        while time.monotonic() < deadline:
            self.wait_idle(timeout=timeout)
            last_text = self.eval_js('document.body ? document.body.innerText : ""') or ''
            if needle in last_text:
                return last_text
            time.sleep(0.25)
        raise AssertionError(f'Expected text {needle!r} not found in rendered page.\nSnippet:\n{last_text[:1500]}')

    def body_text(self) -> str:
        return self.eval_js('document.body ? document.body.innerText : ""') or ''

    def click_sidebar_radio(self, option_label: str, timeout: float = 12.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ok = self.eval_js(
                f"""
                (() => {{
                    const labels = Array.from(document.querySelectorAll('[data-testid="stSidebar"] [data-testid="stRadio"] label'));
                    for (const lbl of labels) {{
                        if ((lbl.innerText || '').trim() === {json.dumps(option_label)}) {{
                            lbl.click();
                            return true;
                        }}
                    }}
                    return false;
                }})()
                """
            )
            if ok:
                self.wait_idle()
                return
            time.sleep(0.25)
        raise AssertionError(f'Sidebar radio option {option_label!r} not found within {timeout}s')

    def select_option(self, label_substr: str, option_text: str, timeout: float = 12.0) -> None:
        deadline = time.monotonic() + timeout
        coords: dict[str, float] | None = None
        last_diag = ''
        while time.monotonic() < deadline:
            res = self.eval_js(
                f"""
                (() => {{
                    const labels = Array.from(document.querySelectorAll('label, [data-testid="stWidgetLabel"]'));
                    const seen = [];
                    for (const lbl of labels) {{
                        const txt = (lbl.innerText || '').trim();
                        if (!txt) continue;
                        seen.push(txt);
                        if (txt.includes({json.dumps(label_substr)})) {{
                            let box = lbl.closest('[data-testid="stSelectbox"]') || lbl.parentElement;
                            for (let i = 0; i < 4 && box; i++) {{
                                const trigger = box.querySelector('[data-baseweb="select"] > div') || box.querySelector('[data-baseweb="select"]') || box.querySelector('[role="combobox"]');
                                if (trigger) {{
                                    trigger.scrollIntoView({{block: 'center'}});
                                    const r = trigger.getBoundingClientRect();
                                    return {{opened: true, x: r.left + r.width / 2, y: r.top + r.height / 2}};
                                }}
                                box = box.parentElement;
                            }}
                        }}
                    }}
                    return {{opened: false, diag: 'Labels seen: ' + seen.join(' | ')}};
                }})()
                """
            )
            if isinstance(res, dict) and res.get('opened'):
                coords = res
                break
            last_diag = str(res)
            time.sleep(0.25)
        assert coords is not None, f'Selectbox containing {label_substr!r} not found ({last_diag})'
        time.sleep(0.15)
        x, y = float(coords['x']), float(coords['y'])
        self.call('Input.dispatchMouseEvent', {'type': 'mousePressed', 'x': x, 'y': y, 'button': 'left', 'clickCount': 1})
        self.call('Input.dispatchMouseEvent', {'type': 'mouseReleased', 'x': x, 'y': y, 'button': 'left', 'clickCount': 1})

        pick_deadline = time.monotonic() + 8.0
        picked = False
        last_opts: Any = []
        while time.monotonic() < pick_deadline:
            time.sleep(0.25)
            opt_res = self.eval_js(
                f"""
                (() => {{
                    const opts = Array.from(document.querySelectorAll('[role="listbox"] [role="option"], [data-baseweb="menu"] li, ul[role="listbox"] li, [role="option"]'));
                    const seen = opts.map(o => (o.innerText || '').trim());
                    for (const opt of opts) {{
                        if ((opt.innerText || '').trim() === {json.dumps(option_text)}) {{
                            opt.scrollIntoView({{block: 'center'}});
                            const r = opt.getBoundingClientRect();
                            return {{found: true, x: r.left + r.width / 2, y: r.top + r.height / 2, seen}};
                        }}
                    }}
                    return {{found: false, seen}};
                }})()
                """
            )
            if isinstance(opt_res, dict) and opt_res.get('found'):
                ox, oy = float(opt_res['x']), float(opt_res['y'])
                self.call('Input.dispatchMouseEvent', {'type': 'mousePressed', 'x': ox, 'y': oy, 'button': 'left', 'clickCount': 1})
                self.call('Input.dispatchMouseEvent', {'type': 'mouseReleased', 'x': ox, 'y': oy, 'button': 'left', 'clickCount': 1})
                picked = True
                break
            last_opts = opt_res
        assert picked, f'Selectbox option {option_text!r} not found under {label_substr!r} (seen={last_opts})'
        self.wait_idle()

    def click_button(self, label_text: str, timeout: float = 12.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ok = self.eval_js(
                f"""
                (() => {{
                    const btns = Array.from(document.querySelectorAll('button'));
                    for (const b of btns) {{
                        if ((b.innerText || '').trim() === {json.dumps(label_text)} && !b.disabled) {{
                            b.scrollIntoView({{block: 'center'}});
                            b.click();
                            return true;
                        }}
                    }}
                    return false;
                }})()
                """
            )
            if ok:
                self.wait_idle()
                return
            time.sleep(0.25)
        raise AssertionError(f'Button {label_text!r} not found or remained disabled within {timeout}s')

    def upload_csv_file(self, csv_path: Path) -> None:
        doc = self.call('DOM.getDocument', {'depth': -1, 'pierce': True})
        q = self.call(
            'DOM.querySelector',
            {
                'nodeId': doc['root']['nodeId'],
                'selector': '[data-testid="stSidebar"] input[type="file"]',
            },
        )
        node_id = q.get('nodeId', 0)
        assert node_id > 0, 'Sidebar file uploader input[type="file"] not found'
        self.call('DOM.setFileInputFiles', {'nodeId': node_id, 'files': [str(csv_path.resolve())]})
        time.sleep(0.8)
        self.wait_idle()

    def save_screenshot(self, path: Path, *, scroll_top: int = 0) -> None:
        self.eval_js(
            f"""
            (() => {{
                for (const sel of ['[data-testid="stMain"]', 'section.main', '[data-testid="stAppViewContainer"]']) {{
                    const el = document.querySelector(sel);
                    if (el) el.scrollTop = {int(scroll_top)};
                }}
                window.scrollTo(0, {int(scroll_top)});
            }})()
            """
        )
        time.sleep(0.75)
        res = self.call('Page.captureScreenshot', {'format': 'png'})
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.b64decode(res['data']))


def _wait_download_file(dl_dir: Path, filename: str, timeout: float = 15.0) -> Path:
    target = dl_dir / filename
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if target.is_file() and target.stat().st_size > 0:
            # Ensure Chrome is finished renaming any .crdownload sibling
            time.sleep(0.25)
            return target
        time.sleep(0.2)
    raise AssertionError(f'Downloaded file {filename!r} did not appear in {dl_dir}')


@pytest.mark.local_artifacts
def test_dashboard_browser_end_to_end_and_screenshots(tmp_path: Path) -> None:
    chrome_exe = _find_browser_executable()
    if chrome_exe is None:
        pytest.skip('Chrome/Edge executable not installed in this environment')

    st_port = _free_port()
    cdp_port = _free_port()
    dl_dir = tmp_path / 'downloads'
    dl_dir.mkdir(parents=True)
    user_data_dir = tmp_path / 'chrome_profile'
    user_data_dir.mkdir(parents=True)

    env_shot_dir = os.environ.get('CTD_SCREENSHOT_DIR', '').strip()
    shot_dir = (REPO_ROOT / env_shot_dir) if env_shot_dir else (tmp_path / 'screenshots')
    shot_dir.mkdir(parents=True, exist_ok=True)
    extra_shot_raw = os.environ.get('CTD_EXTRA_SHOTS_DIR', '').strip()
    extra_shot_dir = Path(extra_shot_raw) if extra_shot_raw else None

    st_log_fh = (tmp_path / 'streamlit.log').open('w', encoding='utf-8')
    chrome_log_fh = (tmp_path / 'chrome.log').open('w', encoding='utf-8')

    local_env = dict(os.environ)
    local_env['SOC_PUBLIC_DEMO_MODE'] = '0'
    st_proc = subprocess.Popen(
        [
            sys.executable,
            '-m',
            'streamlit',
            'run',
            'app.py',
            '--server.address',
            '127.0.0.1',
            '--server.port',
            str(st_port),
            '--server.headless',
            'true',
            '--browser.gatherUsageStats',
            'false',
        ],
        cwd=str(REPO_ROOT),
        env=local_env,
        stdout=st_log_fh,
        stderr=subprocess.STDOUT,
        text=True,
    )

    chrome_proc: subprocess.Popen[str] | None = None
    cdp: _CDPClient | None = None
    created_batch_dirs: list[Path] = []
    syn_det_dir = REPO_ROOT / 'outputs' / 'detection' / 'synthetic'
    pre_existing_batches = {p.name for p in syn_det_dir.iterdir()} if syn_det_dir.is_dir() else set()

    try:
        # 1. Wait for Streamlit health endpoint
        health_url = f'http://127.0.0.1:{st_port}/_stcore/health'
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            try:
                r = requests.get(health_url, timeout=1.5)
                if r.status_code == 200 and 'ok' in r.text.lower():
                    break
            except requests.RequestException:
                pass
            time.sleep(0.3)
        else:
            raise RuntimeError('Streamlit server failed to respond on /_stcore/health')

        # 2. Launch headless Chrome on loopback Streamlit URL
        app_url = f'http://127.0.0.1:{st_port}'
        chrome_proc = subprocess.Popen(
            [
                str(chrome_exe),
                '--headless=new',
                '--disable-gpu',
                '--no-first-run',
                '--no-default-browser-check',
                '--window-size=1440,1080',
                f'--user-data-dir={user_data_dir}',
                f'--remote-debugging-port={cdp_port}',
                app_url,
            ],
            stdout=chrome_log_fh,
            stderr=subprocess.STDOUT,
            text=True,
        )

        # Connect CDP WebSocket to main page target
        ws_url = None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            try:
                targets = requests.get(f'http://127.0.0.1:{cdp_port}/json/list', timeout=1.5).json()
                pages = [t for t in targets if t.get('type') == 'page' and 'webSocketDebuggerUrl' in t]
                if pages:
                    ws_url = pages[0]['webSocketDebuggerUrl']
                    break
            except Exception:
                pass
            time.sleep(0.25)
        assert ws_url, 'Could not connect to Chrome DevTools WebSocket target'

        cdp = _CDPClient(ws_url)
        cdp.call('Page.enable')
        cdp.call('DOM.enable')
        cdp.call('Runtime.enable')
        cdp.call('Browser.setDownloadBehavior', {'behavior': 'allow', 'downloadPath': str(dl_dir), 'eventsEnabled': True})

        # Verify startup state in real Chrome
        cdp.wait_for_text('AI-Powered Cybersecurity Threat Detection System')
        cdp.wait_for_text('Local SOC Analyst Dashboard for Network Flow Monitoring and Threat Review')
        cdp.wait_for_text('No traffic analysis has been executed')

        # Navigate to Analyze Traffic and score Bundled Sample explicitly (in-memory session first per REV-077)
        cdp.click_sidebar_radio('Analyze Traffic')
        cdp.wait_for_text('Validated data/sample/demo_flows.csv')
        cdp.click_button('Analyze Traffic')
        cdp.wait_for_text('Total: 200')

        # Security Overview: verify exact KPIs and capture Screenshot 1 (plus full chart rows if extra dir set)
        cdp.click_sidebar_radio('Security Overview')
        cdp.wait_for_text('Total Flows')
        overview_txt = cdp.wait_for_text('Alerts by Recorded Flow Timestamp (UTC)', timeout=25.0)
        for val in ('200', '152', '48', '21', '27', '24.00%'):
            assert val in overview_txt, f'Missing KPI {val!r} in Security Overview'
        vega_deadline = time.monotonic() + 15.0
        vega_count = 0
        while time.monotonic() < vega_deadline:
            cdp.wait_idle(timeout=10.0)
            vega_count = int(cdp.eval_js("document.querySelectorAll('[data-testid=\"stVegaLiteChart\"]').length") or 0)
            if vega_count == 7:
                break
            time.sleep(0.25)
        assert vega_count == 7, f'Expected 7 Vega-Lite charts in Security Overview, found {vega_count}'
        cdp.save_screenshot(shot_dir / 'dashboard_overview.png')
        if extra_shot_dir is not None:
            cdp.save_screenshot(extra_shot_dir / 'overview_charts_mid.png', scroll_top=520)
            cdp.save_screenshot(extra_shot_dir / 'overview_charts_low.png', scroll_top=1050)

        # Alert Queue: filter Priority = high, inspect first alert, download Filtered CSV + Alerts JSON, capture Screenshot 3
        cdp.click_sidebar_radio('Alert Queue')
        cdp.wait_for_text('Displaying 48 of 48 total suspicious alerts')
        # Remove 'medium' chip inside Priority multiselect cleanly by matching its immediate SVG sibling
        prio_debug = cdp.eval_js(
            """
            (() => {
                const boxes = Array.from(document.querySelectorAll('[data-testid="stMultiSelect"]'));
                const pbox = boxes.find(b => (b.innerText || '').includes('Priority')) || boxes[0];
                if (!pbox) return {ok: false, html: 'NO_MULTISELECT_BOX'};
                const svgs = Array.from(pbox.querySelectorAll('svg'));
                for (const svg of svgs) {
                    const chip = svg.parentElement;
                    if (!chip) continue;
                    const txt = (chip.innerText || '').trim().toLowerCase();
                    if (txt === 'medium') {
                        svg.dispatchEvent(new MouseEvent('click', {bubbles: true, cancelable: true}));
                        return {ok: true, html: ''};
                    }
                    const p2 = chip.parentElement;
                    if (p2 && (p2.innerText || '').trim().toLowerCase() === 'medium') {
                        svg.dispatchEvent(new MouseEvent('click', {bubbles: true, cancelable: true}));
                        return {ok: true, html: ''};
                    }
                }
                return {ok: false, html: pbox.innerHTML.slice(0, 800)};
            })()
            """
        )
        assert prio_debug.get('ok'), f"Could not remove medium tag in Priority filter: {prio_debug.get('html')}"
        cdp.wait_for_text('Displaying 21 of 48 total suspicious alerts')
        cdp.wait_for_text('Alert Detail Inspector')
        cdp.wait_for_text('Connection Duration (s)')
        cdp.wait_for_text('Classifier Score Position')
        cdp.wait_for_text('NOT XAI feature attribution')
        cdp.wait_for_text('View Raw JSON / Developer Details')
        cdp.save_screenshot(shot_dir / 'alert_queue.png')
        cdp.save_screenshot(shot_dir / 'alert_detail_inspector.png', scroll_top=1400)
        if extra_shot_dir is not None:
            cdp.save_screenshot(extra_shot_dir / 'alert_inspector_mid.png', scroll_top=750)
            cdp.save_screenshot(extra_shot_dir / 'alert_inspector_low.png', scroll_top=1450)

        cdp.click_button('Download Filtered Alerts CSV')
        filt_csv = _wait_download_file(dl_dir, 'filtered_alerts.csv')
        assert len(filt_csv.read_text(encoding='utf-8').splitlines()) == 22  # header + 21 alerts

        cdp.click_button('Download Alerts JSON')
        alerts_json_p = _wait_download_file(dl_dir, 'alerts.json')
        alerts_doc = json.loads(alerts_json_p.read_text(encoding='utf-8'))
        assert alerts_doc['alert_count'] == 48

        # REV-077 Session-to-Persistent Browser E2E Flow:
        # 1. Perform session triage (new -> under_review) BEFORE saving batch
        cdp.click_sidebar_radio('Analyst Triage')
        cdp.wait_for_text('Session-Only Mode')
        cdp.select_option('Transition To', 'under_review')
        cdp.click_button('Submit Triage Decision')
        cdp.wait_for_text('Current Triage State')
        assert 'under_review' in cdp.body_text()

        # 2. Save detection batch to disk (persisting validated session triage_events.jsonl cleanly)
        cdp.click_sidebar_radio('Analyze Traffic')
        cdp.click_button('Save Detection Batch to Disk')
        cdp.wait_for_text('Batch already saved on disk')
        if syn_det_dir.is_dir():
            for child in syn_det_dir.iterdir():
                if child.name not in pre_existing_batches and child.name.startswith('batch_ui_'):
                    created_batch_dirs.append(child)
        assert len(created_batch_dirs) == 1
        saved_batch_id = created_batch_dirs[0].name

        # 3. REAL BROWSER RELOAD -> reopen batch -> verify under_review persisted -> continue under_review -> closed_benign
        cdp.call('Page.reload', {'ignoreCache': True})
        cdp.wait_for_text('AI-Powered Cybersecurity Threat Detection System')
        cdp.click_sidebar_radio('Analyze Traffic')
        cdp.select_option('Detection Batches', saved_batch_id)
        cdp.click_button('Reopen Saved Batch')
        cdp.wait_for_text(saved_batch_id)
        cdp.click_sidebar_radio('Analyst Triage')
        cdp.wait_for_text('Persistent Batch Mode')
        triage_reloaded_txt = cdp.wait_for_text('under_review')
        assert 'under_review' in triage_reloaded_txt

        # Continued valid transition AFTER reopening saved batch
        cdp.select_option('Transition To', 'closed_benign')
        cdp.click_button('Submit Triage Decision')
        cdp.wait_for_text('closed_benign')
        cdp.save_screenshot(shot_dir / 'analyst_triage.png')

        # Real file upload validation checks (including UAT fixtures in data/sample/uat/ and stale check after reopen!)
        cdp.click_sidebar_radio('Upload CSV')
        cdp.click_sidebar_radio('Security Overview')
        cdp.wait_for_text('Stale Analysis Invalidated')
        cdp.click_sidebar_radio('Analyze Traffic')
        cdp.wait_for_text('Please upload a CSV file')

        uat_dir = REPO_ROOT / 'data' / 'sample' / 'uat'
        for bad_uat in ('uat_missing_feature.csv', 'uat_duplicate_header.csv', 'uat_invalid_numeric.csv'):
            cdp.upload_csv_file(uat_dir / bad_uat)
            cdp.wait_for_text('Input rejected before inference')

        cdp.upload_csv_file(uat_dir / 'uat_valid_mixed_flows.csv')
        cdp.wait_for_text('Validated uat_valid_mixed_flows.csv')
        cdp.click_button('Analyze Traffic')
        cdp.wait_for_text('Total: 10')

        bad_quote_csv = tmp_path / 'bad_quote.csv'
        bad_quote_csv.write_text('dur,proto,service,state,spkts,dpkts,sbytes,dbytes\n0.1,"tcp,http,CON,1,1,60,60\n', encoding='utf-8')
        cdp.upload_csv_file(bad_quote_csv)
        cdp.wait_for_text('Input rejected before inference')

        # Valid uploaded CSV containing a formula-like flow_id to verify end-to-end CSV download escaping!
        demo_lines = (REPO_ROOT / 'data' / 'sample' / 'demo_flows.csv').read_text(encoding='utf-8').splitlines()
        valid_upload_csv = tmp_path / 'valid_upload.csv'
        first_data_parts = demo_lines[1].split(',')
        first_data_parts[0] = '=1+1'
        valid_upload_csv.write_text('\n'.join([demo_lines[0], ','.join(first_data_parts)] + demo_lines[2:26]) + '\n', encoding='utf-8')
        cdp.upload_csv_file(valid_upload_csv)
        cdp.wait_for_text('Validated valid_upload.csv')
        cdp.click_button('Analyze Traffic')
        cdp.wait_for_text('Total: 25')
        cdp.save_screenshot(shot_dir / 'analyze_traffic.png')

        cdp.click_button('Download Predictions CSV')
        pred_dl = _wait_download_file(dl_dir, 'predictions.csv')
        pred_content = pred_dl.read_text(encoding='utf-8')
        assert "'=1+1" in pred_content, 'Formula escaping missing in real Chrome downloaded predictions.csv'

        # Verify Stale Invalidation when switching Domain from synthetic to unsw without re-running Analyze Traffic
        cdp.select_option('Traffic Domain', 'unsw')
        cdp.click_sidebar_radio('Security Overview')
        cdp.wait_for_text('Stale Analysis Invalidated')
        assert 'Total Flows' not in cdp.body_text()

        # Verify Model Evaluation section on UNSW (novel entities warning + charts) -> Screenshot 5
        cdp.click_sidebar_radio('Model Evaluation')
        cdp.wait_for_text('Generalization Warning (UNSW Novel Entities)')
        cdp.save_screenshot(shot_dir / 'model_evaluation.png')

        # Verify synthetic + legacy_v1 unavailable without silent fallback -> Screenshot 6
        cdp.select_option('Traffic Domain', 'synthetic')
        cdp.select_option('Model Profile', 'Legacy V1 — Unavailable')
        leg_txt = cdp.wait_for_text('Model Unavailable (No Silent Fallback)')
        assert 'Legacy V1 is currently unavailable' in leg_txt
        assert 'Technical Details' in leg_txt
        assert 'C:\\Users\\' not in leg_txt and 'D:\\' not in leg_txt
        cdp.save_screenshot(shot_dir / 'legacy_unavailable.png')
        if extra_shot_dir is not None:
            cdp.click_sidebar_radio('Analyze Traffic')
            cdp.wait_for_text('Legacy V1 is currently unavailable')
            cdp.save_screenshot(extra_shot_dir / 'analyze_legacy_unavailable.png')
            cdp.eval_js(
                """
                (() => {
                    const sb = document.querySelector('[data-testid="stSidebar"] [data-testid="stSidebarContent"]') || document.querySelector('[data-testid="stSidebar"]');
                    if (sb) sb.scrollTop = sb.scrollHeight;
                })()
                """
            )
            cdp.save_screenshot(extra_shot_dir / 'analyze_legacy_sidebar_error.png')

        # Verify System Information -> Screenshot 7
        cdp.click_sidebar_radio('System Information')
        sys_txt = cdp.wait_for_text('Legacy Artifact Note', timeout=35.0)
        assert 'Runtime Environment & ML Stack' in sys_txt
        assert 'View Raw JSON / Developer Details' in sys_txt
        assert 'FileNotFoundError' not in sys_txt
        assert 'C:\\Users\\' not in sys_txt and 'D:\\' not in sys_txt
        cdp.save_screenshot(shot_dir / 'system_information.png')
        if extra_shot_dir is not None:
            cdp.save_screenshot(extra_shot_dir / 'system_info_bottom.png', scroll_top=550)
            cdp.eval_js(
                """
                (() => {
                    const sums = Array.from(document.querySelectorAll('[data-testid="stExpander"] summary'));
                    for (const s of sums) {
                        if ((s.innerText || '').includes('View Raw JSON / Developer Details')) {
                            s.click();
                            s.scrollIntoView({block: 'start'});
                            return true;
                        }
                    }
                    return false;
                })()
                """
            )
            cdp.wait_idle()
            cdp.save_screenshot(extra_shot_dir / 'system_info_raw_json_open.png', scroll_top=1200)

        # Verify zero uncaught Chrome console/JS exceptions & all 8 screenshots non-empty PNGs
        assert len(cdp.runtime_exceptions) == 0, f'Browser JS exceptions: {cdp.runtime_exceptions}'
        expected_pngs = [
            'dashboard_overview.png',
            'analyze_traffic.png',
            'alert_queue.png',
            'alert_detail_inspector.png',
            'analyst_triage.png',
            'model_evaluation.png',
            'legacy_unavailable.png',
            'system_information.png',
        ]
        for fname in expected_pngs:
            p = shot_dir / fname
            assert p.is_file() and p.stat().st_size > 10_000, f'Invalid screenshot {p}'
            assert p.read_bytes()[:8] == b'\x89PNG\r\n\x1a\n', f'{p} is not a valid PNG signature'

    finally:
        if cdp is not None:
            cdp.close()
        if chrome_proc is not None and chrome_proc.poll() is None:
            chrome_proc.terminate()
            try:
                chrome_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                chrome_proc.kill()
        if st_proc.poll() is None:
            st_proc.terminate()
            try:
                st_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                st_proc.kill()
        st_log_fh.close()
        chrome_log_fh.close()
        for bdir in created_batch_dirs:
            if bdir.is_dir():
                shutil.rmtree(bdir, ignore_errors=True)
