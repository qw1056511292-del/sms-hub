"""Roamless Android App 零侵入 ADB 采集与云端桥接（支持无线/USB 调试）。"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..extract import extract_code, sender_match, ssl_context

ROAMLESS_PACKAGE = "com.roamless.roamless"
ROAMLESS_ACTIVITY = "com.roamless.roamless/.MainActivity"
REMOTE_UI_DUMP = "/data/local/tmp/sms_hub_roamless_ui.xml"

_SMS_TAB_LABELS = ("短信/消息", "短信", "消息", "Messages", "SMS")
_MSG_PAGE_TITLES = ("消息", "Messages")
_DEFAULT_CONFS = (
    Path.home() / ".sms-hub" / "config.json",
    Path.home() / ".storytrain" / "cloud_api.json",
)


class RoamlessAdbError(Exception):
    pass


@dataclass
class RoamlessSms:
    source: str  # "ui" | "notification"
    sender: str
    content: str
    time: str = ""
    code: str | None = None
    row_id: str = ""
    notif_key: str = ""
    when_ms: int = 0

    def fingerprint(self) -> tuple[str, str, str, str]:
        if self.source == "notification":
            return ("notification", self.notif_key, str(self.when_ms), self.content)
        return ("ui", self.row_id or self.sender, self.time, self.content)


def parse_adb_devices(output: str) -> list[dict[str, str]]:
    devices: list[dict[str, str]] = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices"):
            continue
        parts = line.split()
        if len(parts) < 2 or parts[1] != "device":
            continue
        info: dict[str, str] = {"serial": parts[0], "state": parts[1]}
        for tok in parts[2:]:
            if ":" in tok:
                k, v = tok.split(":", 1)
                info[k] = v
        devices.append(info)
    return devices


def parse_bounds_center(bounds: str) -> tuple[int, int] | None:
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds or "")
    if not m:
        return None
    x1, y1, x2, y2 = (int(g) for g in m.groups())
    return (x1 + x2) // 2, (y1 + y2) // 2


def parse_ui_messages(xml_text: str) -> list[RoamlessSms]:
    idx = xml_text.find("<?xml")
    if idx < 0:
        idx = xml_text.find("<hierarchy")
    if idx < 0:
        return []
    try:
        root = ET.fromstring(xml_text[idx:])
    except ET.ParseError as exc:
        raise RoamlessAdbError(f"UI XML 解析失败: {exc}") from None

    results: list[RoamlessSms] = []
    for node in root.iter("node"):
        rid = node.attrib.get("resource-id", "")
        if not rid.startswith("row."):
            continue
        texts = [
            (ch.attrib.get("text") or "").strip()
            for ch in node.iter("node")
            if (ch.attrib.get("text") or "").strip()
        ]
        if not texts:
            continue
        sender = texts[0]
        if len(texts) >= 3:
            msg_time, content = texts[1], " ".join(texts[2:])
        elif len(texts) == 2:
            msg_time, content = "", texts[1]
        else:
            msg_time, content = "", texts[0]

        results.append(
            RoamlessSms(
                source="ui",
                sender=sender,
                time=msg_time,
                content=content,
                code=extract_code(content),
                row_id=rid,
            )
        )
    return results


def find_sms_tab_center(xml_text: str) -> tuple[int, int] | None:
    idx = xml_text.find("<?xml")
    if idx < 0:
        idx = xml_text.find("<hierarchy")
    if idx < 0:
        return None
    try:
        root = ET.fromstring(xml_text[idx:])
    except ET.ParseError:
        return None

    fallback: tuple[int, int] | None = None
    for node in root.iter("node"):
        text = (node.attrib.get("text") or "").strip()
        desc = (node.attrib.get("content-desc") or "").strip()
        if text in _SMS_TAB_LABELS or desc in _SMS_TAB_LABELS:
            center = parse_bounds_center(node.attrib.get("bounds", ""))
            if not center:
                continue
            if center[1] > 1000:
                return center
            if fallback is None:
                fallback = center
    return fallback


def is_on_messages_page(xml_text: str) -> bool:
    if 'resource-id="row.' in xml_text or 'resource-id="search_input"' in xml_text:
        return True
    idx = xml_text.find("<?xml")
    if idx < 0:
        idx = xml_text.find("<hierarchy")
    if idx < 0:
        return False
    try:
        root = ET.fromstring(xml_text[idx:])
    except ET.ParseError:
        return False
    for node in root.iter("node"):
        text = (node.attrib.get("text") or "").strip()
        if text in _MSG_PAGE_TITLES:
            center = parse_bounds_center(node.attrib.get("bounds", ""))
            if center and center[1] < 500:
                return True
    return False


_NOTIF_HEADER_RE = re.compile(r"NotificationRecord\([^)]*pkg=([^\s]+)[^)]*key=([^\s:]+)")
_EXTRA_STR_RE = re.compile(
    r"android\.(title|text|bigText|subText)=(?:String|SpannableString)\s*\((.*)\)\s*$"
)
_WHEN_RE = re.compile(r"\bwhen=(\d+)")


def parse_notifications(dump_text: str, package: str = ROAMLESS_PACKAGE) -> list[RoamlessSms]:
    section = dump_text
    for marker in ("\n  AggregatedStats:", "\n  Notification History:", "\n  Notification Preferences:"):
        pos = section.find(marker)
        if pos != -1:
            section = section[:pos]

    results: list[RoamlessSms] = []
    for block in re.split(r"(?=NotificationRecord\()", section):
        m = _NOTIF_HEADER_RE.search(block)
        if not m or m.group(1) != package:
            continue
        key = m.group(2)
        wm = _WHEN_RE.search(block)
        when_ms = int(wm.group(1)) if wm else 0
        fields: dict[str, str] = {}
        for line in block.splitlines():
            em = _EXTRA_STR_RE.search(line)
            if em:
                fields[em.group(1)] = em.group(2).strip()
        title = fields.get("title", "")
        body = fields.get("bigText") or fields.get("text") or ""
        if not title and not body:
            continue
        content = body or title
        results.append(
            RoamlessSms(
                source="notification",
                sender=title or "Roamless",
                content=content,
                time=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when_ms / 1000))
                if when_ms
                else "",
                code=extract_code(content) or extract_code(f"{title} {content}"),
                notif_key=key,
                when_ms=when_ms,
            )
        )
    results.sort(key=lambda s: s.when_ms, reverse=True)
    return results


class RoamlessAdbClient:
    def __init__(
        self,
        serial: str | None = None,
        adb_bin: str = "adb",
        package: str = ROAMLESS_PACKAGE,
        timeout: float = 15.0,
    ) -> None:
        self.serial = serial or os.environ.get("ROAMLESS_ADB_SERIAL") or None
        self.adb_bin = adb_bin
        self.package = package
        self.timeout = timeout

    def _run_adb(self, *args: str, timeout: float | None = None) -> str:
        cmd = [self.adb_bin]
        if self.serial:
            cmd.extend(["-s", self.serial])
        cmd.extend(args)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout or self.timeout)
        except FileNotFoundError:
            raise RoamlessAdbError(f"找不到 adb: {self.adb_bin}") from None
        except subprocess.TimeoutExpired:
            raise RoamlessAdbError(f"adb 超时: {' '.join(cmd)}") from None
        if proc.returncode != 0:
            raise RoamlessAdbError((proc.stderr or proc.stdout).strip())
        return proc.stdout

    def list_devices(self) -> list[dict[str, str]]:
        try:
            proc = subprocess.run(
                [self.adb_bin, "devices", "-l"], capture_output=True, text=True, timeout=self.timeout
            )
        except FileNotFoundError:
            raise RoamlessAdbError(f"找不到 adb: {self.adb_bin}") from None
        if proc.returncode != 0:
            raise RoamlessAdbError((proc.stderr or proc.stdout).strip())
        return parse_adb_devices(proc.stdout)

    def ensure_device(self) -> str:
        if self.serial:
            return self.serial
        devs = self.list_devices()
        if not devs:
            raise RoamlessAdbError("未检测到在线 ADB 设备（请打开无线调试或连接 USB）")
        self.serial = devs[0]["serial"]
        return self.serial

    def notifications(self) -> list[RoamlessSms]:
        self.ensure_device()
        out = self._run_adb("shell", "dumpsys notification --noredact")
        return parse_notifications(out, package=self.package)

    def dump_ui_xml(self) -> str:
        self.ensure_device()
        return self._run_adb(
            "shell",
            f"uiautomator dump {REMOTE_UI_DUMP} >/dev/null 2>&1; cat {REMOTE_UI_DUMP}; rm -f {REMOTE_UI_DUMP}",
        )

    def open_messages_page(self, wait_s: float = 2.0) -> str:
        self.ensure_device()
        self._run_adb("shell", f"am start -n {ROAMLESS_ACTIVITY}")
        time.sleep(wait_s)
        xml_text = self.dump_ui_xml()
        if is_on_messages_page(xml_text):
            return xml_text
        center = find_sms_tab_center(xml_text)
        if center:
            self._run_adb("shell", f"input tap {center[0]} {center[1]}")
            time.sleep(1.5)
            xml_text = self.dump_ui_xml()
        return xml_text

    def ui_messages(self, ensure_open: bool = True) -> list[RoamlessSms]:
        xml_text = self.open_messages_page() if ensure_open else self.dump_ui_xml()
        return parse_ui_messages(xml_text)

    def wait_for_code(
        self,
        timeout: float = 180.0,
        interval: float = 3.0,
        mode: str = "auto",
        sender: str | None = None,
        pattern: str | None = None,
        include_existing: bool = False,
    ) -> dict[str, Any]:
        if mode not in ("auto", "notification", "ui"):
            raise ValueError("mode 只能是 auto / notification / ui")
        self.ensure_device()

        def _poll(first_ui: bool = False) -> list[RoamlessSms]:
            found: list[RoamlessSms] = []
            if mode in ("auto", "notification"):
                found.extend(self.notifications())
            if mode in ("auto", "ui"):
                found.extend(self.ui_messages(ensure_open=first_ui))
            return found

        initial = _poll(first_ui=True)
        if include_existing:
            for sms in initial:
                if sender_match(sender, sms.sender, sms.content):
                    return {
                        "code": extract_code(sms.content, pattern),
                        "content": sms.content,
                        "sender": sms.sender,
                        "time": sms.time,
                        "source": sms.source,
                    }

        baseline = {s.fingerprint() for s in initial}
        deadline = time.monotonic() + timeout
        while True:
            time.sleep(interval)
            for sms in _poll(first_ui=False):
                fp = sms.fingerprint()
                if fp in baseline:
                    continue
                baseline.add(fp)
                if not sender_match(sender, sms.sender, sms.content):
                    continue
                return {
                    "code": extract_code(sms.content, pattern),
                    "content": sms.content,
                    "sender": sms.sender,
                    "time": sms.time,
                    "source": sms.source,
                }
            if time.monotonic() >= deadline:
                raise RoamlessAdbError(f"等待 Roamless 验证码超时（{timeout:.0f}s）")

    def push_to_hub(
        self,
        sms: RoamlessSms,
        api_url: str,
        phone: str,
        api_token: str = "",
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        encoded = urllib.parse.quote(phone.strip(), safe="+")
        endpoint = f"{api_url.rstrip('/')}/api/v1/phones/{encoded}/ingest"
        body = json.dumps({**asdict(sms), "provider": "roamless"}, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if api_token:
            headers["Authorization"] = f"Bearer {api_token}"
        req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ssl_context()) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            raise RoamlessAdbError(
                f"推送失败 HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')[:200]}"
            ) from None
        except urllib.error.URLError as exc:
            raise RoamlessAdbError(f"推送网络错误: {exc.reason}") from None

    def run_bridge(
        self,
        api_url: str,
        phone: str,
        api_token: str = "",
        mode: str = "notification",
        interval: float = 3.0,
        sync_initial: bool = True,
        once: bool = False,
    ) -> int:
        if mode not in ("auto", "notification", "ui"):
            raise ValueError("mode 只能是 auto / notification / ui")
        self.ensure_device()
        seen: set[tuple[str, str, str, str]] = set()
        pushed = 0

        def _poll(first_ui: bool = False) -> list[RoamlessSms]:
            found: list[RoamlessSms] = []
            if mode in ("auto", "notification"):
                found.extend(self.notifications())
            if mode in ("auto", "ui"):
                found.extend(self.ui_messages(ensure_open=first_ui))
            return found

        for sms in _poll(first_ui=True):
            seen.add(sms.fingerprint())
            if sync_initial:
                self.push_to_hub(sms, api_url, phone, api_token)
                pushed += 1
                print(f"[同步] {phone} <- {sms.sender} code={sms.code or '-'} -> {api_url}", flush=True)

        if once:
            return pushed

        print(f"Roamless 桥接已启动 (phone={phone}, mode={mode}, interval={interval}s) -> {api_url}", flush=True)
        while True:
            time.sleep(interval)
            try:
                for sms in _poll(first_ui=False):
                    fp = sms.fingerprint()
                    if fp in seen:
                        continue
                    seen.add(fp)
                    self.push_to_hub(sms, api_url, phone, api_token)
                    pushed += 1
                    print(f"[转发] {phone} <- {sms.sender} code={sms.code or '-'}", flush=True)
            except RoamlessAdbError as exc:
                print(f"[警告] {exc}", file=sys.stderr, flush=True)


def _load_local_conf() -> dict[str, Any]:
    for p in _DEFAULT_CONFS:
        if p.exists():
            try:
                return json.loads(p.read_text("utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
    return {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sms-hub-roamless", description="Roamless ADB 采集与云端桥接")
    parser.add_argument("--serial", help="指定 ADB 设备序列号")
    parser.add_argument("--json", action="store_true")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("devices", help="列出在线 ADB 设备")
    p = sub.add_parser("messages", help="读取 Roamless 页面短信")
    p.add_argument("--no-open", action="store_true")
    sub.add_parser("notifications", help="读取 Roamless 活跃通知")

    p = sub.add_parser("wait", help="等待新短信并抽码")
    p.add_argument("--mode", choices=["auto", "notification", "ui"], default="auto")
    p.add_argument("--timeout", type=float, default=180)
    p.add_argument("--interval", type=float, default=3)
    p.add_argument("--sender")
    p.add_argument("--pattern")
    p.add_argument("--include-existing", action="store_true")

    p = sub.add_parser("bridge", help="将手机 Roamless 短信实时推送到 SMS Hub 云端")
    p.add_argument("--phone")
    p.add_argument("--api-url")
    p.add_argument("--token")
    p.add_argument("--mode", choices=["auto", "notification", "ui"], default="notification")
    p.add_argument("--interval", type=float, default=3.0)
    p.add_argument("--no-sync-initial", action="store_true")
    p.add_argument("--once", action="store_true")

    args = parser.parse_args(argv)
    client = RoamlessAdbClient(serial=args.serial)

    try:
        if args.cmd == "devices":
            devs = client.list_devices()
            if args.json:
                print(json.dumps(devs, ensure_ascii=False, indent=2))
            else:
                for d in devs:
                    print(f"{d['serial']}  model={d.get('model', '-')}")
            return 0
        if args.cmd == "messages":
            items = client.ui_messages(ensure_open=not args.no_open)
            print(json.dumps([asdict(i) for i in items], ensure_ascii=False, indent=2) if args.json else "\n".join(
                f"[{i.source}] {i.sender} {i.time} [{i.code or '-'}] {i.content}" for i in items
            ) or "暂无短信")
            return 0
        if args.cmd == "notifications":
            items = client.notifications()
            print(json.dumps([asdict(i) for i in items], ensure_ascii=False, indent=2) if args.json else "\n".join(
                f"[{i.source}] {i.sender} {i.time} [{i.code or '-'}] {i.content}" for i in items
            ) or "暂无通知")
            return 0
        if args.cmd == "wait":
            res = client.wait_for_code(
                timeout=args.timeout, interval=args.interval, mode=args.mode,
                sender=args.sender, pattern=args.pattern, include_existing=args.include_existing,
            )
            print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"验证码: {res['code']} | {res['content']}")
            return 0
        if args.cmd == "bridge":
            conf = _load_local_conf()
            api_url = args.api_url or os.environ.get("SMS_HUB_URL") or os.environ.get("SMS_API_URL") or conf.get("api_url", "")
            token = args.token or os.environ.get("SMS_HUB_TOKEN") or os.environ.get("SMS_API_TOKEN") or conf.get("api_token", "")
            phone = args.phone or os.environ.get("ROAMLESS_PHONE") or conf.get("roamless_phone", "")
            if not api_url or not phone:
                raise RoamlessAdbError("缺少 api_url 或 phone（请传参数或配置 ~/.storytrain/cloud_api.json）")
            client.run_bridge(
                api_url=api_url, phone=phone, api_token=token, mode=args.mode,
                interval=args.interval, sync_initial=not args.no_sync_initial, once=args.once,
            )
            return 0
    except RoamlessAdbError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
