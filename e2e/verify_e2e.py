#!/usr/bin/env python3
"""
Headless Chromium (CDP) + live HTTP API E2E test runner for MeshVPN.

Drives real user scenarios in the MeshVPN Admin UI against a live local
admin-api (SQLite) and live meshd authority, cross-checking every mutation
and fleet metric against the HTTP API and meshctl authority state.

Never logs secrets, passwords, tokens, keys, or secret authority paths.
"""

from __future__ import annotations

import asyncio
import base64
import json
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import websockets


# Known valid 32-byte X25519 public key (RFC 7748 s6.1 Alice's public key, 64 lowercase hex).
RFC7748_X25519_PUB_HEX = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class E2EFailure(AssertionError):
    """Raised when an E2E UI or API assertion fails."""


class APIClient:
    """Minimal stdlib HTTP JSON client for verifying live admin-api state."""

    def __init__(self, api_base_url: str, api_root_url: str) -> None:
        self.api_base = api_base_url.rstrip("/")
        self.api_root = api_root_url.rstrip("/")
        self.token: str | None = None

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        use_root: bool = False,
        expected_statuses: tuple[int, ...] = (200,),
        send_auth: bool = True,
    ) -> tuple[int, Any, dict[str, str]]:
        base = self.api_root if use_root else self.api_base
        url = f"{base}{path}"
        headers = {"Accept": "application/json"}
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if send_auth and self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with _NO_PROXY_OPENER.open(req, timeout=15) as resp:
                status = resp.status
                raw = resp.read().decode("utf-8", errors="replace")
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        except urllib.error.HTTPError as err:
            status = err.code
            raw = err.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in err.headers.items()}

        parsed: Any
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = raw

        if status not in expected_statuses:
            raise E2EFailure(
                f"API {method} {path} returned HTTP {status} "
                f"(expected {expected_statuses}): {raw[:400]}"
            )
        return status, parsed, resp_headers

    def login(self, network_id: str, handle: str, credential: str) -> dict[str, Any]:
        _, data, _ = self.request(
            "POST",
            "/auth/login",
            body={
                "networkId": network_id,
                "handle": handle,
                "credential": credential,
            },
            expected_statuses=(200,),
            send_auth=False,
        )
        token = data.get("token") if isinstance(data, dict) else None
        if not token:
            raise E2EFailure("API login response missing bearer token")
        self.token = token
        return data

    def logout(self) -> None:
        self.request("POST", "/auth/logout", expected_statuses=(200, 204))


class CDPClient:
    """Async Chrome DevTools Protocol client over localhost WebSocket."""

    def __init__(self, ws_url: str, ui_origin: str, api_origin: str) -> None:
        self.ws_url = ws_url
        self.ui_origin = ui_origin.rstrip("/")
        self.api_origin = api_origin.rstrip("/")
        self.ws: Any = None
        self._cmd_id = 0
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._reader_task: asyncio.Task[None] | None = None
        self.console_errors: list[str] = []
        self.exceptions: list[str] = []
        self.http_errors: list[dict[str, Any]] = []
        self.external_network_warnings: list[str] = []

    async def connect(self) -> None:
        self.ws = await websockets.connect(
            self.ws_url,
            max_size=64 * 1024 * 1024,
            ping_interval=None,
        )
        self._reader_task = asyncio.create_task(self._read_loop())
        await self.call("Page.enable")
        await self.call("Runtime.enable")
        await self.call("DOM.enable")
        await self.call("Network.enable")
        await self.call("Log.enable")

    async def close(self) -> None:
        if self._reader_task:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except asyncio.CancelledError:
                pass
        if self.ws:
            await self.ws.close()

    async def _read_loop(self) -> None:
        assert self.ws is not None
        async for raw in self.ws:
            msg = json.loads(raw)
            if "id" in msg:
                fut = self._pending.pop(msg["id"], None)
                if fut and not fut.done():
                    if "error" in msg:
                        fut.set_exception(E2EFailure(f"CDP error: {msg['error']}"))
                    else:
                        fut.set_result(msg.get("result", {}))
            else:
                self._handle_event(msg.get("method", ""), msg.get("params", {}))

    def _is_local_url(self, url: str) -> bool:
        return url.startswith(self.ui_origin) or url.startswith(self.api_origin)

    def _handle_event(self, method: str, params: dict[str, Any]) -> None:
        if method == "Runtime.consoleAPICalled":
            level = params.get("type")
            if level in ("error", "assert"):
                parts = []
                for arg in params.get("args", []):
                    if "value" in arg:
                        parts.append(str(arg["value"]))
                    elif "description" in arg:
                        parts.append(str(arg["description"]))
                self.console_errors.append(f"[{level}] {' '.join(parts)}")
        elif method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails", {})
            text = details.get("text", "Uncaught exception")
            exc = details.get("exception", {})
            desc = exc.get("description") or text
            self.exceptions.append(desc[:500])
        elif method == "Log.entryAdded":
            entry = params.get("entry", {})
            if entry.get("level") == "error":
                url = entry.get("url", "")
                text = entry.get("text", "")
                if url and not self._is_local_url(url) and not url.startswith("about:"):
                    self.external_network_warnings.append(f"{url}: {text}")
                else:
                    self.console_errors.append(f"[log.error] {text} ({url})")
        elif method == "Network.responseReceived":
            resp = params.get("response", {})
            url = resp.get("url", "")
            status = int(resp.get("status", 0))
            if self._is_local_url(url):
                if status >= 400:
                    self.http_errors.append({"url": url, "status": status})
            elif status >= 400:
                self.external_network_warnings.append(f"HTTP {status} on {url}")
        elif method == "Network.loadingFailed":
            err_text = params.get("errorText", "loadingFailed")
            if not params.get("canceled"):
                self.external_network_warnings.append(f"loadingFailed: {err_text}")

    async def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        assert self.ws is not None
        self._cmd_id += 1
        cid = self._cmd_id
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[cid] = fut
        await self.ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
        return await asyncio.wait_for(fut, timeout=20.0)

    async def eval_js(self, expr: str) -> Any:
        res = await self.call(
            "Runtime.evaluate",
            {
                "expression": f"(async () => {{ {expr} }})()",
                "awaitPromise": True,
                "returnByValue": True,
            },
        )
        if "exceptionDetails" in res:
            details = res["exceptionDetails"]
            raise E2EFailure(f"JS eval error: {details}")
        return res.get("result", {}).get("value")

    async def navigate(self, url: str) -> None:
        await self.call("Page.navigate", {"url": url})
        await self.wait_for("return document.readyState === 'complete'", timeout=15.0, desc="page readyState")

    async def wait_for(
        self,
        js_body: str,
        *,
        timeout: float = 15.0,
        interval: float = 0.15,
        desc: str = "condition",
    ) -> Any:
        deadline = time.monotonic() + timeout
        last_err: Exception | None = None
        while time.monotonic() < deadline:
            try:
                val = await self.eval_js(js_body)
                if val:
                    return val
            except Exception as err:  # noqa: BLE001
                last_err = err
            await asyncio.sleep(interval)
        body_preview = await self._safe_body_preview()
        raise E2EFailure(
            f"Timed out after {timeout:.1f}s waiting for {desc}. "
            f"Last err={last_err}. Page preview: {body_preview!r}"
        )

    async def _safe_body_preview(self) -> str:
        try:
            url = await self.eval_js("return location.href")
            txt = await self.eval_js("return (document.body?.innerText || '').slice(0, 700)")
            return f"url={url} text={txt}"
        except Exception:  # noqa: BLE001
            return "<unavailable>"

    async def click_center(self, rect: dict[str, float]) -> None:
        x = rect["x"] + rect["width"] / 2.0
        y = rect["y"] + rect["height"] / 2.0
        await self.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": x, "y": y})
        await self.call(
            "Input.dispatchMouseEvent",
            {"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1},
        )
        await self.call(
            "Input.dispatchMouseEvent",
            {"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1},
        )

    async def click_selector(self, selector: str, *, timeout: float = 12.0) -> None:
        rect = await self.wait_for(
            f"""
            const el = document.querySelector({json.dumps(selector)});
            if (!el) return null;
            if (el.disabled || el.getAttribute('aria-disabled') === 'true') return null;
            const st = getComputedStyle(el);
            if (st.display === 'none' || st.visibility === 'hidden') return null;
            el.scrollIntoView({{ block: 'center', inline: 'center' }});
            const r = el.getBoundingClientRect();
            if (r.width <= 0 || r.height <= 0) return null;
            return {{ x: r.left, y: r.top, width: r.width, height: r.height }};
            """,
            timeout=timeout,
            desc=f"clickable selector {selector}",
        )
        await self.click_center(rect)

    async def click_text(
        self,
        text: str,
        *,
        tag_filter: str = "button, a",
        exact: bool = False,
        scope_selector: str = "body",
        exclude_ancestor_selector: str = "",
        timeout: float = 12.0,
    ) -> None:
        rect = await self.wait_for(
            f"""
            const scope = document.querySelector({json.dumps(scope_selector)}) || document.body;
            const nodes = Array.from(scope.querySelectorAll({json.dumps(tag_filter)}));
            const targetText = {json.dumps(text)};
            const exact = {json.dumps(exact)};
            const excl = {json.dumps(exclude_ancestor_selector)};
            const match = nodes.find(el => {{
              if (excl && el.closest(excl)) return false;
              if (el.disabled || el.getAttribute('aria-disabled') === 'true') return false;
              const st = getComputedStyle(el);
              if (st.display === 'none' || st.visibility === 'hidden' || st.pointerEvents === 'none') return false;
              const r = el.getBoundingClientRect();
              if (r.width <= 0 || r.height <= 0) return false;
              const t = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();
              return exact ? t === targetText : t.includes(targetText);
            }});
            if (!match) return null;
            match.scrollIntoView({{ block: 'center', inline: 'center' }});
            const r = match.getBoundingClientRect();
            return {{ x: r.left, y: r.top, width: r.width, height: r.height }};
            """,
            timeout=timeout,
            desc=f"clickable text {text!r} inside {scope_selector}",
        )
        await self.click_center(rect)

    async def fill_input(self, selector: str, value: str, *, timeout: float = 12.0) -> None:
        await self.wait_for(
            f"""
            const el = document.querySelector({json.dumps(selector)});
            if (!el || el.disabled) return false;
            const st = getComputedStyle(el);
            if (st.display === 'none' || st.visibility === 'hidden') return false;
            el.scrollIntoView({{ block: 'center' }});
            el.focus();
            const proto = el.tagName === 'TEXTAREA'
              ? HTMLTextAreaElement.prototype
              : HTMLInputElement.prototype;
            const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
            if (setter) setter.call(el, {json.dumps(value)});
            else el.value = {json.dumps(value)};
            el.dispatchEvent(new Event('input', {{ bubbles: true }}));
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
            return el.value === {json.dumps(value)};
            """,
            timeout=timeout,
            desc=f"input {selector}",
        )

    async def select_value(self, selector: str, value: str, *, timeout: float = 12.0) -> None:
        await self.wait_for(
            f"""
            const el = document.querySelector({json.dumps(selector)});
            if (!el || el.disabled) return false;
            const opt = Array.from(el.options).find(o => o.value === {json.dumps(value)});
            if (!opt) return false;
            el.value = {json.dumps(value)};
            el.dispatchEvent(new Event('input', {{ bubbles: true }}));
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
            return el.value === {json.dumps(value)};
            """,
            timeout=timeout,
            desc=f"select {selector}={value}",
        )

    async def screenshot(self, path: Path) -> None:
        await asyncio.sleep(0.25)
        res = await self.call("Page.captureScreenshot", {"format": "png"})
        raw = base64.b64decode(res["data"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)


def get_cdp_page_ws(cdp_port: int) -> str:
    url = f"http://127.0.0.1:{cdp_port}/json/list"
    with _NO_PROXY_OPENER.open(url, timeout=5) as resp:
        targets = json.loads(resp.read().decode("utf-8"))
    for target in targets:
        if target.get("type") == "page" and target.get("webSocketDebuggerUrl"):
            return target["webSocketDebuggerUrl"]
    with _NO_PROXY_OPENER.open(f"http://127.0.0.1:{cdp_port}/json/new?about:blank", timeout=5) as resp:
        target = json.loads(resp.read().decode("utf-8"))
    return target["webSocketDebuggerUrl"]


def run_meshctl_status(meshctl_bin: str, state_dir: str) -> dict[str, Any]:
    proc = subprocess.run(
        [meshctl_bin, "--state-dir", state_dir, "--json", "status"],
        check=True,
        capture_output=True,
        text=True,
    )
    raw = json.loads(proc.stdout)
    authorities = []
    for auth in raw.get("authorities") or []:
        authorities.append(
            {
                "node_id": auth.get("node_id"),
                "reachable": auth.get("reachable"),
                "chain_head": auth.get("chain_head"),
                "ops_digest": auth.get("ops_digest"),
                "error": auth.get("error"),
            }
        )
    return {
        "local_head": raw.get("local_head"),
        "local_ops": raw.get("local_ops"),
        "authorities": authorities,
    }


def extract_digest(summary: dict[str, Any]) -> str:
    auth_dig = summary.get("authorityDigest") or {}
    for auth in auth_dig.get("authorities") or []:
        if auth.get("opsDigest"):
            return str(auth["opsDigest"])
    distinct = auth_dig.get("distinctOpsDigests") or []
    return str(distinct[0]) if distinct else ""


async def click_device_row_action(cdp: CDPClient, device_label: str, button_text: str) -> None:
    rect = await cdp.wait_for(
        f"""
        const rows = Array.from(document.querySelectorAll('tr, .device-row, .device-card, .dev-card'));
        const row = rows.find(r => (r.innerText || '').includes({json.dumps(device_label)}));
        if (!row) return null;
        const btns = Array.from(row.querySelectorAll('button'));
        const btn = btns.find(b => !b.disabled && (b.innerText || b.textContent || '').includes({json.dumps(button_text)}));
        if (!btn) return null;
        btn.scrollIntoView({{ block: 'center', inline: 'center' }});
        const r = btn.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) return null;
        return {{ x: r.left, y: r.top, width: r.width, height: r.height }};
        """,
        timeout=12.0,
        desc=f"device {device_label!r} button {button_text!r}",
    )
    await cdp.click_center(rect)


async def run_scenarios(cfg: dict[str, Any]) -> dict[str, Any]:
    ui_url = cfg["ui_url"].rstrip("/")
    api_base = cfg["api_base_url"].rstrip("/")
    api_root = cfg["api_root_url"].rstrip("/")
    net_id = cfg["network_id"]
    api_origin = f"{urllib.parse.urlparse(api_root).scheme}://{urllib.parse.urlparse(api_root).netloc}"
    shots_dir = Path(cfg["shots_dir"])

    api = APIClient(api_base, api_root)

    # Check unauthenticated health endpoint CORS behavior.
    _, up_body, up_headers = api.request("GET", "/up", use_root=True, send_auth=False)
    if not isinstance(up_body, dict) or up_body.get("status") != "ok":
        raise E2EFailure(f"Unexpected /up payload: {up_body}")
    if up_headers.get("access-control-allow-credentials"):
        raise E2EFailure("Unexpected Access-Control-Allow-Credentials header on /up")

    # Unauthenticated protected API endpoint must return 401.
    api.request("GET", f"/networks/{net_id}/fleet/summary", expected_statuses=(401,), send_auth=False)

    # Authenticate independent API verifier client & wait for initial authority poll.
    api.login(net_id, cfg["operator_handle"], cfg["operator_password"])

    initial_summary: dict[str, Any] = {}
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        _, summary, _ = api.request("GET", f"/networks/{net_id}/fleet/summary")
        if summary.get("statusCounts", {}).get("fresh", 0) >= 1 and extract_digest(summary):
            initial_summary = summary
            break
        await asyncio.sleep(0.5)
    if not initial_summary:
        _, last_sum, _ = api.request("GET", f"/networks/{net_id}/fleet/summary")
        raise E2EFailure(f"Authority never became fresh in /fleet/summary: {last_sum}")

    ws_url = get_cdp_page_ws(int(cfg["cdp_port"]))
    cdp = CDPClient(ws_url, ui_url, api_origin)
    await cdp.connect()

    report: dict[str, Any] = {
        "scenarios": {},
        "initial_summary": None,
        "final_summary": None,
        "console_errors": [],
        "exceptions": [],
        "http_errors": [],
        "external_network_warnings": [],
    }

    try:
        # ------------------------------------------------------------------
        # Scenario 0: Login + LIVE API + GET /up health pill
        # ------------------------------------------------------------------
        await cdp.navigate(ui_url)
        await cdp.wait_for("return location.pathname === '/login'", desc="redirect to /login")
        await cdp.wait_for(
            "return (document.body.innerText || '').includes('LIVE API')",
            desc="LIVE API mode pill",
        )
        await cdp.wait_for(
            "return (document.body.innerText || '').includes('GET /up') && "
            "(document.body.innerText || '').includes('ok')",
            desc="GET /up -> ok health pill",
        )
        await cdp.screenshot(shots_dir / "01-login.png")

        await cdp.fill_input("#login-network", net_id)
        await cdp.fill_input("#login-handle", cfg["operator_handle"])
        await cdp.fill_input("#login-credential", cfg["operator_password"])
        await cdp.click_selector("button[type='submit']")
        await cdp.wait_for(
            "return location.pathname !== '/login'",
            timeout=15.0,
            desc="navigation away from /login after submit",
        )
        await cdp.wait_for(
            "const el = document.querySelector(\"[data-testid='realtime-indicator']\"); "
            "return !!el && (el.innerText || '').includes('Живые: вкл');",
            timeout=15.0,
            desc="Reverb live updates indicator connected",
        )
        report["scenarios"]["login_and_health"] = "passed"

        # ------------------------------------------------------------------
        # Scenario 1: Fleet Summary (/, /servers, /servers/:id) + API + meshctl
        # ------------------------------------------------------------------
        await cdp.wait_for(
            "const t = document.body.innerText || ''; "
            "return t.includes('Свежесть и покрытие') && t.includes('Digest authority') && "
            "t.includes('1/1') && t.includes('Синхронны');",
            timeout=15.0,
            desc="Dashboard Fleet Summary KPIs",
        )
        initial_digest = extract_digest(initial_summary)
        mesh_status_initial = run_meshctl_status(cfg["meshctl_bin"], cfg["meshctl_state_dir"])
        auth_digest_initial = (mesh_status_initial.get("authorities") or [{}])[0].get("ops_digest") or ""
        if initial_digest != auth_digest_initial:
            raise E2EFailure(
                f"Initial digest mismatch: api={initial_digest!r} vs meshctl={auth_digest_initial!r}"
            )
        report["initial_summary"] = {
            "summary": initial_summary,
            "meshctl_status": mesh_status_initial,
        }
        await cdp.screenshot(shots_dir / "02-dashboard-fleet.png")

        # Navigate to /servers and check own authority + "Свои" filter
        await cdp.click_text("Серверы", tag_filter="a, button")
        await cdp.wait_for("return location.pathname === '/servers'", desc="/servers route")
        _, servers_payload, _ = api.request("GET", f"/networks/{net_id}/servers")
        servers_list = servers_payload.get("items") or []
        if len(servers_list) < 1:
            raise E2EFailure(f"Expected >= 1 server in /servers, got {servers_payload}")
        auth_srv = next(
            (s for s in servers_list if cfg["node_id"] in json.dumps(s)),
            servers_list[0],
        )
        if auth_srv.get("owner") not in ("own", "operator"):
            raise E2EFailure(f"Expected own/operator owner on authority server: {auth_srv}")

        await cdp.click_text("Свои", tag_filter="button, label, [role='tab']")
        await cdp.wait_for(
            "return document.querySelectorAll('.srv-name-link').length >= 1;",
            desc="own server visible under 'Свои' filter",
        )
        await cdp.screenshot(shots_dir / "03-servers.png")

        await cdp.click_selector(".srv-name-link")
        await cdp.wait_for(
            f"const t = document.body.textContent || ''; "
            f"return location.pathname.startsWith('/servers/') && "
            f"t.includes('Свой сервер') && t.includes('Состояние authority') && "
            f"(t.includes({json.dumps(auth_digest_initial[:12])}) || "
            f"!!document.querySelector('[title=' + {json.dumps(json.dumps(auth_digest_initial))} + ']'));",
            timeout=15.0,
            desc="ServerDetailView own server chip, authority health & initial opsDigest",
        )
        owner_chips = await cdp.eval_js(
            "return Array.from(document.querySelectorAll('.chip')).map(el => (el.innerText || '').trim());"
        )
        if any("Партнёр" in c for c in owner_chips):
            raise E2EFailure(f"Own authority has partner chip: {owner_chips}")
        await cdp.screenshot(shots_dir / "04-server-detail.png")
        report["scenarios"]["fleet_summary_and_servers"] = "passed"

        # ------------------------------------------------------------------
        # Scenario 2: Add Person + Add 2 Devices (manual slot #0, native x25519 slot #1)
        # ------------------------------------------------------------------
        await cdp.click_text("Люди", tag_filter="a, button")
        await cdp.wait_for("return location.pathname === '/users'", desc="/users route")
        await cdp.screenshot(shots_dir / "05-users-initial.png")

        await cdp.click_text("Добавить человека", tag_filter="button")
        await cdp.fill_input("#add-person-name", "Анна Тест")
        has_visible_tags = await cdp.eval_js(
            "const el = document.querySelector('#add-person-tags'); "
            "return !!el && getComputedStyle(el).display !== 'none';"
        )
        if not has_visible_tags:
            await cdp.click_selector(".advanced-toggle")
        await cdp.fill_input("#add-person-tags", "vip, e2e")
        await cdp.screenshot(shots_dir / "06-add-person-modal.png")

        await cdp.click_selector("form button[type='submit']")
        await cdp.wait_for(
            "return (document.body.innerText || '').includes('добавлен в сеть');",
            timeout=15.0,
            desc="person added confirmation inside modal",
        )

        _, users_payload, _ = api.request("GET", f"/networks/{net_id}/users")
        users_list = users_payload.get("items") or []
        person = next((u for u in users_list if u.get("displayName") == "Анна Тест"), None)
        if not person:
            raise E2EFailure(f"Created person 'Анна Тест' not found in /users: {users_payload}")
        person_id = person["id"]
        if person.get("status") != "active" or person.get("revoked") is not False:
            raise E2EFailure(f"Expected active non-revoked person: {person}")
        if sorted(person.get("tags") or []) != ["e2e", "vip"]:
            raise E2EFailure(f"Expected tags ['e2e','vip'], got: {person.get('tags')}")

        # Transition from AddPersonModal success -> AddDeviceModal (Device #1, manual=true slot #0)
        await cdp.click_text("Добавить устройство", tag_filter="button")
        await cdp.select_value("#add-device-kind", "windows")
        await cdp.fill_input("#add-device-label", "Ноутбук Win")
        await cdp.screenshot(shots_dir / "07-add-device-modal.png")
        await cdp.click_selector("form button[type='submit']")
        await cdp.wait_for(
            "return (document.body.innerText || '').includes('добавлено (слот #');",
            timeout=15.0,
            desc="device #1 added confirmation",
        )
        await cdp.screenshot(shots_dir / "08-device1-added.png")

        # Add Device #2 via native MeshVPN app (manual=false + 64-hex X25519 boxKey)
        await cdp.click_text("Добавить ещё", tag_filter="button")
        await cdp.select_value("#add-device-kind", "android")
        await cdp.fill_input("#add-device-label", "Pixel Тест")
        await cdp.wait_for(
            """
            const radios = Array.from(document.querySelectorAll("input[type='radio']"));
            if (radios.length < 2) return false;
            radios[1].click();
            radios[1].dispatchEvent(new Event('change', { bubbles: true }));
            return !!document.querySelector('#add-device-boxkey');
            """,
            desc="select MeshVPN app radio and reveal #add-device-boxkey",
        )
        await cdp.fill_input("#add-device-boxkey", RFC7748_X25519_PUB_HEX)
        await cdp.click_selector("form button[type='submit']")
        await cdp.wait_for(
            "const t = document.body.innerText || ''; "
            "return t.includes('Pixel Тест') && t.includes('добавлено (слот #');",
            timeout=15.0,
            desc="device #2 added confirmation",
        )

        await cdp.click_text("Открыть карточку", tag_filter="button, a")
        await cdp.wait_for(
            f"return location.pathname.includes({json.dumps(person_id)}) && "
            "(document.body.innerText || '').includes('Ноутбук Win') && "
            "(document.body.innerText || '').includes('Pixel Тест');",
            timeout=15.0,
            desc="UserDetailView with 2 active devices",
        )

        _, devices_payload, _ = api.request("GET", f"/networks/{net_id}/users/{person_id}/devices")
        devices = devices_payload.get("items") or []
        if len(devices) != 2:
            raise E2EFailure(f"Expected 2 devices, got {len(devices)}: {devices_payload}")
        dev0 = next((d for d in devices if d.get("label") == "Ноутбук Win"), None)
        dev1 = next((d for d in devices if d.get("label") == "Pixel Тест"), None)
        if not dev0 or not dev1:
            raise E2EFailure(f"Device labels mismatch in API: {devices}")
        if dev0.get("revoked") is not False or dev0.get("manual") is not True:
            raise E2EFailure(f"Unexpected dev0 state: {dev0}")
        if dev1.get("revoked") is not False or dev1.get("manual") is not False or dev1.get("boxKey") != RFC7748_X25519_PUB_HEX:
            raise E2EFailure(f"Unexpected dev1 state: {dev1}")

        await cdp.screenshot(shots_dir / "09-user-detail-2devices.png")
        report["scenarios"]["add_person_and_devices"] = {
            "status": "passed",
            "person_id": person_id,
            "device_ids": [dev0["id"], dev1["id"]],
        }

        # ------------------------------------------------------------------
        # Scenario 3: Pause -> Restore -> Revoke Device -> Tombstone Device -> Revoke Person
        # ------------------------------------------------------------------
        await cdp.click_text("Пауза", tag_filter="button", exact=True)
        await cdp.click_text("Поставить на паузу", tag_filter="button")
        await cdp.wait_for(
            "const t = document.body.innerText || ''; "
            "return t.includes('На паузе') && t.includes('Восстановить');",
            timeout=15.0,
            desc="user paused state in UI",
        )
        _, after_pause, _ = api.request("GET", f"/networks/{net_id}/users/{person_id}")
        if after_pause.get("status") != "suspended":
            raise E2EFailure(f"Expected status='suspended' after Pause, got {after_pause}")
        await cdp.screenshot(shots_dir / "10-user-paused.png")

        await cdp.click_text("Восстановить", tag_filter="button", exact=True)
        await cdp.click_text("Восстановить доступ", tag_filter="button")
        await cdp.wait_for(
            "const t = document.body.innerText || ''; "
            "return t.includes('Активен') && !t.includes('На паузе');",
            timeout=15.0,
            desc="user restored state in UI",
        )
        _, after_restore, _ = api.request("GET", f"/networks/{net_id}/users/{person_id}")
        if after_restore.get("status") != "active":
            raise E2EFailure(f"Expected status='active' after Restore, got {after_restore}")
        await cdp.screenshot(shots_dir / "11-user-restored.png")

        # Revoke Device #1 (mode=revoke) via UI
        await click_device_row_action(cdp, "Ноутбук Win", "Отозвать")
        await cdp.click_text("Отозвать навсегда", tag_filter="button")
        await cdp.wait_for(
            """
            const rows = Array.from(document.querySelectorAll('tr, .device-row, .device-card, .dev-card'));
            const row = rows.find(r => (r.innerText || '').includes('Ноутбук Win'));
            return row && (row.innerText || '').includes('Отозвано');
            """,
            timeout=15.0,
            desc="device #1 revoked in UI",
        )
        _, devs_after_r1_payload, _ = api.request("GET", f"/networks/{net_id}/users/{person_id}/devices")
        devs_after_r1 = devs_after_r1_payload.get("items") or []
        d0_after = next((d for d in devs_after_r1 if d["id"] == dev0["id"]), None)
        if not d0_after or d0_after.get("revoked") is not True:
            raise E2EFailure(f"Expected dev0 revoked=true in API: {devs_after_r1}")

        # Negative API check: re-revoking already revoked device -> 409
        api.request(
            "DELETE",
            f"/networks/{net_id}/devices/{dev0['id']}",
            body={"mode": "revoke"},
            expected_statuses=(409,),
        )
        await cdp.screenshot(shots_dir / "12-device-revoked.png")

        # Tombstone Device #2 via "Тех. поля" -> "tombstone"
        await cdp.click_text("Тех. поля", tag_filter="button")
        await click_device_row_action(cdp, "Pixel Тест", "tombstone")
        await cdp.click_text("Удалить навсегда", tag_filter="button")
        await cdp.wait_for(
            """
            const rows = Array.from(document.querySelectorAll('tr, .device-row, .device-card, .dev-card'));
            const row = rows.find(r => (r.innerText || '').includes('Pixel Тест'));
            return !row || (row.innerText || '').includes('Отозвано') || (row.innerText || '').includes('Удален');
            """,
            timeout=15.0,
            desc="device #2 tombstoned in UI",
        )
        _, devs_after_r2_payload, _ = api.request("GET", f"/networks/{net_id}/users/{person_id}/devices")
        devs_after_r2 = devs_after_r2_payload.get("items") or []
        d1_after = next((d for d in devs_after_r2 if d["id"] == dev1["id"]), None)
        if d1_after is not None and d1_after.get("revoked") is not True:
            raise E2EFailure(f"Expected dev1 tombstoned/revoked or absent, got: {d1_after}")
        await cdp.screenshot(shots_dir / "13-device-tombstoned.png")

        # Revoke Person permanently (header "Отозвать", outside device rows/tables)
        await cdp.click_text(
            "Отозвать",
            tag_filter="button",
            exact=True,
            exclude_ancestor_selector="tr, tbody, .device-row, .device-card, .dev-card",
        )
        await cdp.click_text("Отозвать навсегда", tag_filter="button")
        await cdp.wait_for(
            "return (document.body.innerText || '').includes('Доступ человека отозван навсегда');",
            timeout=15.0,
            desc="permanent person revocation banner",
        )
        _, after_person_revoke, _ = api.request("GET", f"/networks/{net_id}/users/{person_id}")
        if after_person_revoke.get("revoked") is not True:
            raise E2EFailure(f"Expected revoked=true on person, got {after_person_revoke}")

        # Negative API checks on revoked person -> HTTP 409
        api.request("PATCH", f"/networks/{net_id}/users/{person_id}", body={"status": "suspended"}, expected_statuses=(409,))
        api.request("PATCH", f"/networks/{net_id}/users/{person_id}", body={"status": "active"}, expected_statuses=(409,))
        api.request("DELETE", f"/networks/{net_id}/users/{person_id}", expected_statuses=(409,))
        api.request(
            "POST",
            f"/networks/{net_id}/users/{person_id}/devices",
            body={"kind": "linux", "label": "BlockedAfterRevoke", "manual": True},
            expected_statuses=(409,),
        )
        await cdp.screenshot(shots_dir / "14-user-revoked.png")
        report["scenarios"]["pause_restore_and_revoke"] = "passed"

        # ------------------------------------------------------------------
        # Scenario 4: Fleet Summary & Directory Sync + Networks + Logout
        # ------------------------------------------------------------------
        await cdp.click_text("Люди", tag_filter="a, button")
        await cdp.wait_for("return location.pathname === '/users'", desc="return to /users")
        has_person = await cdp.eval_js("return (document.body.innerText || '').includes('Анна Тест');")
        if not has_person:
            await cdp.click_text("Все", tag_filter="button, [role='tab']")
            await cdp.wait_for(
                "return (document.body.innerText || '').includes('Анна Тест');",
                desc="revoked person visible in /users under Все filter",
            )
        await cdp.screenshot(shots_dir / "15-users-final.png")

        # Return to Dashboard and verify live Reverb update WITHOUT page reload
        await cdp.click_text("Обзор", tag_filter="a, button")
        await cdp.wait_for("return location.pathname === '/'", desc="Dashboard route")
        await cdp.wait_for(
            "const el = document.querySelector(\"[data-testid='realtime-indicator']\"); "
            "return !!el && (el.innerText || '').includes('Живые: вкл');",
            timeout=10.0,
            desc="Reverb live updates indicator still connected on Dashboard",
        )

        # Mark the open JS window so we prove no page reload occurred
        await cdp.eval_js("window.__e2eNoReloadMarker = 'alive-without-reload'; return true;")

        # Trigger an external server-side mutation via API while browser sits on Dashboard
        _, live_user, _ = api.request(
            "POST",
            f"/networks/{net_id}/users",
            body={"displayName": "Борис Live", "tags": ["reverb"]},
            expected_statuses=(201,),
        )

        mesh_status_final = run_meshctl_status(cfg["meshctl_bin"], cfg["meshctl_state_dir"])
        auth_digest_final = (mesh_status_final.get("authorities") or [{}])[0].get("ops_digest") or ""
        if not auth_digest_final or auth_digest_final == auth_digest_initial:
            raise E2EFailure(
                f"Expected authority ops_digest to advance after mutations: "
                f"initial={auth_digest_initial!r} final={auth_digest_final!r}"
            )

        # Wait for FleetPollTick -> Reverb fleet.authority.digest_changed -> UI REST resync without reload
        await cdp.wait_for(
            "const t = document.body.innerText || ''; "
            "return window.__e2eNoReloadMarker === 'alive-without-reload' && "
            "t.includes('Борис Live') && t.includes('1 отозвано') && t.includes('Синхронны');",
            timeout=45.0,
            desc="Dashboard live update via Reverb without page reload",
        )
        no_reload_ok = await cdp.eval_js("return window.__e2eNoReloadMarker === 'alive-without-reload';")
        if not no_reload_ok:
            raise E2EFailure("Page reloaded unexpectedly during live update check")

        _, final_summary, _ = api.request("GET", f"/networks/{net_id}/fleet/summary")
        if extract_digest(final_summary) != auth_digest_final:
            raise E2EFailure(
                f"Fleet summary digest mismatch after live update: "
                f"expected={auth_digest_final!r} got={extract_digest(final_summary)!r}"
            )

        await cdp.screenshot(shots_dir / "16-dashboard-final.png")
        report["final_summary"] = {
            "summary": final_summary,
            "meshctl_status": mesh_status_final,
            "live_user_id": live_user.get("id") if isinstance(live_user, dict) else None,
        }
        report["scenarios"]["reverb_live_update_without_reload"] = "passed"

        # Verify updated opsDigest appears in ServerDetailView after FleetPollTick convergence
        await cdp.click_text("Серверы", tag_filter="a, button")
        await cdp.click_selector(".srv-name-link")
        await cdp.wait_for(
            f"const t = document.body.textContent || ''; "
            f"return t.includes({json.dumps(auth_digest_final[:12])}) || "
            f"!!document.querySelector('[title=' + {json.dumps(json.dumps(auth_digest_final))} + ']');",
            timeout=15.0,
            desc=f"ServerDetailView updated opsDigest prefix {auth_digest_final[:12]}",
        )

        # Networks view
        await cdp.click_text("Сети", tag_filter="a, button")
        await cdp.wait_for(
            "return location.pathname === '/networks' && "
            "(document.body.innerText || '').includes('E2E Test Mesh');",
            timeout=15.0,
            desc="Networks view showing E2E Test Mesh",
        )
        await cdp.screenshot(shots_dir / "17-networks.png")

        # Logout via UI button and verify session invalidation
        await cdp.click_selector("button[title='Выйти из сессии']")
        await cdp.wait_for("return location.pathname === '/login'", desc="redirect to /login on logout")
        await cdp.screenshot(shots_dir / "18-logout-login.png")

        api.logout()
        api.request("GET", f"/networks/{net_id}/fleet/summary", expected_statuses=(401,), send_auth=True)
        report["scenarios"]["fleet_sync_networks_and_logout"] = "passed"

        report["console_errors"] = cdp.console_errors
        report["exceptions"] = cdp.exceptions
        report["http_errors"] = cdp.http_errors
        report["external_network_warnings"] = cdp.external_network_warnings

        if cdp.console_errors or cdp.exceptions or cdp.http_errors:
            raise E2EFailure(
                f"Browser reported runtime/network errors: "
                f"console={cdp.console_errors} exceptions={cdp.exceptions} http={cdp.http_errors}"
            )
    finally:
        await cdp.close()
        report_path = Path(cfg["logs_dir"]) / "e2e-report.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")

    return report


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: verify_e2e.py <e2e-config.json>", file=sys.stderr)
        return 2
    cfg_path = Path(sys.argv[1])
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    report = asyncio.run(run_scenarios(cfg))
    print(json.dumps({"ok": True, "scenarios": report["scenarios"]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
