"""Remember the devices on each network and report what changed since the last scan."""

import json
import os
import re
from collections import Counter
from datetime import datetime

FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "history")


def history_path(targets):
    return os.path.join(FOLDER, re.sub(r"[^0-9.-]+", "_", " ".join(sorted(targets))) + ".json")


def load(path):
    """Return {device key: record}. Raises ValueError if the file is damaged."""
    try:
        with open(path, encoding="utf-8") as file:
            devices = json.load(file)
    except FileNotFoundError:
        return {}
    if not isinstance(devices, dict):
        raise ValueError("unexpected content")
    return devices


def save(path, devices):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".part", "w", encoding="utf-8") as file:
        json.dump(devices, file)
    os.replace(path + ".part", path)


def describe(record):
    name = record["name"] or record["manufacturer"] or "Unknown device"
    return f"{name} ({record['ip']})"


def compare(devices, hosts, scanned_ports, now=None):
    """Return (changes, updated devices). A device is recognised by its MAC address."""
    now = now or datetime.now().isoformat(sep=" ", timespec="seconds")
    first_scan = not devices
    updated = {key: dict(record) for key, record in devices.items()}
    mac_counts = Counter(host.mac for host in hosts)
    changes, present = [], set()
    for host in hosts:
        if host.mac is None:  # its MAC may be missing only this time, so go by address
            key = next((k for k, r in devices.items() if r["ip"] == host.ip), host.ip)
        elif mac_counts[host.mac] > 1:  # one machine answering for several addresses
            key = f"{host.mac} {host.ip}"
        else:
            key = host.mac
            if key not in devices and devices.get(host.ip, {}).get("mac", "") is None:
                # Last time its MAC was missing, so it was filed under its address.
                devices = {**devices, key: devices[host.ip]}
                del devices[host.ip], updated[host.ip]
        present.add(key)
        old = devices.get(key)
        record = {"ip": host.ip, "mac": host.mac, "name": host.name,
                  "manufacturer": host.manufacturer, "os": host.os,
                  "confidence": host.confidence, "ports": sorted(host.ports),
                  "scanned_ports": sorted(scanned_ports), "first_seen": now,
                  "last_seen": now, "present": True}
        if old:
            compare_device(old, record, changes)
        elif not first_scan:
            changes.append(f"NEW DEVICE: {describe(record)}, MAC {host.mac or 'unknown'}, "
                           f"{host.manufacturer or 'unknown manufacturer'}, {host.os}")
        updated[key] = record
    for key, record in updated.items():
        if key not in present and record["present"]:
            record["present"] = False
            changes.append(f"Not seen this time: {describe(record)}, "
                           f"last seen {record['last_seen']}")
    return changes, updated


def compare_device(old, new, changes):
    """Note what changed, and carry over what this scan did not check."""
    new["first_seen"] = old["first_seen"]
    new["mac"] = new["mac"] or old["mac"]
    new["name"] = new["name"] or old["name"]
    new["manufacturer"] = new["manufacturer"] or old["manufacturer"]
    label = describe(new)
    if not old["present"]:
        changes.append(f"Back: {label}, last seen {old['last_seen']}")
    if old["ip"] != new["ip"]:
        changes.append(f"New address: {label} was {old['ip']}")
    before, after = set(old["ports"]), set(new["ports"])
    checked_before, checked_now = set(old["scanned_ports"]), set(new["scanned_ports"])
    if opened := (after - before) & checked_before:
        changes.append(f"Ports opened: {label}: {', '.join(map(str, sorted(opened)))}")
    if closed := (before - after) & checked_now:
        changes.append(f"Ports closed: {label}: {', '.join(map(str, sorted(closed)))}")
    sure = {"high", "medium"}
    if old["os"] != new["os"] and {old["confidence"], new["confidence"]} <= sure \
            and checked_before == checked_now:
        changes.append(f"OS changed: {label}: {old['os']} -> {new['os']}")
    new["ports"] = sorted(after | (before - checked_now))
    new["scanned_ports"] = sorted(checked_before | checked_now)
