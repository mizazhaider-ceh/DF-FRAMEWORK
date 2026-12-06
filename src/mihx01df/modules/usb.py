"""Link a USB device to a Windows PC.

Sources, each independent: setupapi.dev.log (first install), SYSTEM\\USBSTOR,
SYSTEM\\MountedDevices, NTUSER\\...\\MountPoints2, plus a raw byte search of any
file (ASCII and UTF-16LE). The more sources agree on a serial,
the higher the confidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ..core.timeutil import iso, parse_ts

_SECTION = re.compile(r"^>>>\s+\[(?P<title>.+)\]\s*$")
_START = re.compile(r"^>>>\s+Section start (?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d+)")
_USBSTOR = re.compile(
    r"USBSTOR[#\\]Disk&Ven_(?P<ven>[^&#\\]*)&Prod_(?P<prod>[^&#\\]*)&Rev_(?P<rev>[^#\\]*)[#\\](?P<serial>[^#\\&\]}]+)",
    re.I)


@dataclass
class UsbDevice:
    serial: str
    vendor: str = ""
    product: str = ""
    revision: str = ""
    first_install_utc: str | None = None
    sources: dict[str, list[str]] = field(default_factory=dict)

    def add(self, source: str, detail: str) -> None:
        self.sources.setdefault(source, [])
        if detail not in self.sources[source]:
            self.sources[source].append(detail)


def parse_setupapi(text: str, pc_tz: str) -> dict[str, UsbDevice]:
    """First-install sections for USB storage. Times in the log are PC local time."""
    devices: dict[str, UsbDevice] = {}
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = _SECTION.match(line)
        if not m or "Device Install" not in m.group("title"):
            continue
        u = _USBSTOR.search(m.group("title"))
        if not u:
            continue
        ts = None
        if i + 1 < len(lines):
            s = _START.match(lines[i + 1])
            if s:
                ts = parse_ts(s.group("ts"), pc_tz)
        serial = u.group("serial").upper()
        dev = devices.setdefault(serial, UsbDevice(serial, u.group("ven"), u.group("prod"), u.group("rev")))
        if ts and (dev.first_install_utc is None or iso(ts) < dev.first_install_utc):
            dev.first_install_utc = iso(ts)
        dev.add("setupapi.dev.log", f"line {i + 1}: {m.group('title')[:120]}" + (f" @ {iso(ts)}" if ts else ""))
    return devices


def count_serial_mentions(text: str, serial: str) -> int:
    return len(re.findall(re.escape(serial), text, re.I))


# ------------------------------------------------------------- registry
def _hive(path: str):
    try:
        from regipy.registry import RegistryHive
    except ImportError as exc:  # optional dependency
        raise RuntimeError("regipy is not installed: pip install 'mihx01df[registry]'") from exc
    return RegistryHive(path)


def _subkey(key, name):
    for sk in key.iter_subkeys():
        if sk.name.lower() == name.lower():
            return sk
    return None


def usbstor_from_system(system_hive: str, devices: dict[str, UsbDevice]) -> None:
    hive = _hive(system_hive)
    for cs in ("ControlSet001", "ControlSet002"):
        try:
            root = hive.get_key(f"\\{cs}\\Enum\\USBSTOR")
        except Exception:
            continue
        for dev_key in root.iter_subkeys():
            m = re.match(r"Disk&Ven_(?P<ven>[^&]*)&Prod_(?P<prod>[^&]*)&Rev_(?P<rev>.*)", dev_key.name, re.I)
            for inst in dev_key.iter_subkeys():
                serial = inst.name.split("&")[0].upper()
                dev = devices.setdefault(serial, UsbDevice(serial))
                if m:
                    dev.vendor = dev.vendor or m.group("ven")
                    dev.product = dev.product or m.group("prod")
                    dev.revision = dev.revision or m.group("rev")
                friendly = next((v.value for v in inst.iter_values() if v.name == "FriendlyName"), "")
                dev.add("SYSTEM\\USBSTOR", f"{cs}\\Enum\\USBSTOR\\{dev_key.name}\\{inst.name} "
                        f"last write {iso(inst.header_last_modified) if hasattr(inst, 'header_last_modified') else _lw(inst)}"
                        + (f" FriendlyName={friendly}" if friendly else ""))
                props = _subkey(inst, "Properties")
                if props:
                    _device_times(props, dev, cs)


def _lw(key) -> str:
    ts = getattr(key.header, "last_modified", None)
    from ..core.timeutil import filetime_to_utc
    dt = filetime_to_utc(ts) if isinstance(ts, int) else None
    return iso(dt) if dt else "?"


_PROP_TIMES = {"0064": "first install", "0065": "install date", "0066": "last arrival", "0067": "last removal"}


def _device_times(props, dev: UsbDevice, cs: str) -> None:
    """DEVPKEY {83da6326-97a6-4088-9453-a1923f573b29}\\0064..0067 hold the device timeline."""
    guid = _subkey(props, "{83da6326-97a6-4088-9453-a1923f573b29}")
    if not guid:
        return
    for sk in guid.iter_subkeys():
        label = _PROP_TIMES.get(sk.name.upper().rjust(4, "0"))
        if not label:
            continue
        # the value itself is a REG_FILETIME; the key's last-write time is only a fallback
        when = None
        for v in sk.iter_values():
            when = parse_ts(str(v.value), "UTC")
            if when:
                break
        dev.add("SYSTEM\\USBSTOR\\Properties", f"{label}: {iso(when) if when else _lw(sk)} ({cs})")


def mounted_devices(system_hive: str, devices: dict[str, UsbDevice]) -> None:
    hive = _hive(system_hive)
    try:
        key = hive.get_key("\\MountedDevices")
    except Exception:
        return
    for v in key.iter_values(trim_values=False):  # regipy trims binary data to 128 bytes by default
        raw = v.value
        if isinstance(raw, str) and re.fullmatch(r"(?:[0-9a-fA-F]{2})+", raw):
            raw = bytes.fromhex(raw)  # regipy renders REG_BINARY as hex text
        elif not isinstance(raw, (bytes, bytearray)):
            raw = str(raw).encode()
        text = raw.decode("utf-16-le", "ignore") if b"\x00" in raw else raw.decode("ascii", "ignore")
        for serial, dev in devices.items():
            if serial.lower() in text.lower():
                dev.add("SYSTEM\\MountedDevices", f"{v.name}")


def mountpoints2(ntuser_hive: str, volume_guids: set[str], devices: dict[str, UsbDevice], user: str = "") -> None:
    hive = _hive(ntuser_hive)
    try:
        key = hive.get_key("\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2")
    except Exception:
        return
    for sk in key.iter_subkeys():
        name = sk.name.lower()
        for serial, dev in devices.items():
            for src in dev.sources.get("SYSTEM\\MountedDevices", []):
                g = re.search(r"\{[0-9a-f-]{36}\}", src, re.I)
                if g and g.group().lower() == name:
                    dev.add("NTUSER\\MountPoints2", f"{user} {sk.name} last write {_lw(sk)}".strip())


def search_files(paths: list[str], serial: str) -> dict[str, int]:
    """Raw search in any file (hives, logs, images): ASCII and UTF-16LE, case-insensitive."""
    counts = {}
    a = serial.encode()
    u = serial.encode("utf-16-le")
    pats = [re.compile(re.escape(a), re.I), re.compile(re.escape(u), re.I)]
    for p in paths:
        data = Path(p).read_bytes()
        n = sum(len(pt.findall(data)) for pt in pats)
        if n:
            counts[p] = n
    return counts


def link(setupapi: str | None, system: str | None, ntusers: list[str], pc_tz: str,
         serial_filter: str | None = None) -> dict[str, UsbDevice]:
    devices: dict[str, UsbDevice] = {}
    if setupapi:
        devices.update(parse_setupapi(Path(setupapi).read_text(encoding="utf-8", errors="replace"), pc_tz))
    if system:
        usbstor_from_system(system, devices)
        mounted_devices(system, devices)
    for nt in ntusers:
        mountpoints2(nt, set(), devices, Path(nt).parent.name or Path(nt).name)
    if serial_filter:
        devices = {k: v for k, v in devices.items() if serial_filter.upper() in k}
    return devices
