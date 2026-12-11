#!/usr/bin/env python3
"""Adaptive Linux network tuning and client-side measurements. Python 3.9+, standard library."""

import argparse
import contextlib
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

CC = "net.ipv4.tcp_congestion_control"
PMTU = "net.ipv4.tcp_mtu_probing"
TFO = "net.ipv4.tcp_fastopen"
SS_IDLE = "net.ipv4.tcp_slow_start_after_idle"
NOTSENT = "net.ipv4.tcp_notsent_lowat"
RMEM_MAX = "net.core.rmem_max"
WMEM_MAX = "net.core.wmem_max"
TCP_RMEM = "net.ipv4.tcp_rmem"
TCP_WMEM = "net.ipv4.tcp_wmem"
DEF_QDISC = "net.core.default_qdisc"
SOMAXCONN = "net.core.somaxconn"
SYN_BACKLOG = "net.ipv4.tcp_max_syn_backlog"
NETDEV_BACKLOG = "net.core.netdev_max_backlog"
KA_TIME = "net.ipv4.tcp_keepalive_time"
KA_INTVL = "net.ipv4.tcp_keepalive_intvl"
KA_PROBES = "net.ipv4.tcp_keepalive_probes"
FIN_TIMEOUT = "net.ipv4.tcp_fin_timeout"
AVAIL = "net.ipv4.tcp_available_congestion_control"
ALLOWED = "net.ipv4.tcp_allowed_congestion_control"
KEYS = (
    CC,
    PMTU,
    TFO,
    SS_IDLE,
    NOTSENT,
    RMEM_MAX,
    WMEM_MAX,
    TCP_RMEM,
    TCP_WMEM,
    DEF_QDISC,
    SOMAXCONN,
    SYN_BACKLOG,
    NETDEV_BACKLOG,
    KA_TIME,
    KA_INTVL,
    KA_PROBES,
    FIN_TIMEOUT,
)
STATE = Path("/var/lib/vpsspeedup")
SYSCONF = Path("/etc/sysctl.d/90-vpsspeedup.conf")
DNS_NAME = "90-vpsspeedup-cache.conf"
DNS_RUN = Path("/run/systemd/resolved.conf.d") / DNS_NAME
DNS_ETC = Path("/etc/systemd/resolved.conf.d") / DNS_NAME
DNS_BYTES = b"# Managed by vpsspeedup\n[Resolve]\nCache=yes\n"
UNIT = "systemd-resolved.service"


class Error(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Error(message)


def cmd(args, *, timeout=8, check=True):
    try:
        r = subprocess.run(
            list(map(str, args)),
            check=False,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            env={
                **{k: v for k, v in os.environ.items() if k != "SSLKEYLOGFILE"},
                "LC_ALL": "C",
                "LANG": "C",
                "SYSTEMD_COLORS": "0",
                "SYSTEMD_PAGER": "cat",
            },
        )
    except (OSError, subprocess.TimeoutExpired) as ex:
        raise Error(f"{args[0]}: недоступно или истёк таймаут") from ex
    if check and r.returncode:
        raise Error(f"{args[0]}: код {r.returncode}; изменение не подтверждено")
    return r


def out(args, **kw):
    return cmd(args, **kw).stdout.decode("utf-8", "replace").strip()


def fqdn(s):
    need(
        isinstance(s, str)
        and "." in s
        and len(s) <= 253
        and all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", p)
            for p in s.split(".")
        ),
        "Нужен DNS-домен в ASCII/punycode, без порта и схемы.",
    )
    try:
        ipaddress.ip_address(s)
    except ValueError:
        return s
    raise Error("Ожидался DNS-домен, не IP-адрес.")


def kval(k):
    need(k in (*KEYS, AVAIL, ALLOWED), "Неизвестный sysctl")
    return " ".join(Path("/proc/sys", *k.split(".")).read_text().split())


def optional(k):
    try:
        return kval(k)
    except OSError:
        return None


def allowed_cc():
    return sorted(set((optional(ALLOWED) or "").split()))


def check_cc_policy(st):
    old = st.get("cc_policy")
    if old is None:
        return
    orig = set(old)
    actual = set(allowed_cc())
    need(
        actual
        in (
            orig,
            orig | {"bbr"},
            orig | {"bbr", st["before"][CC]},
            orig | {st["before"][CC]},
        ),
        "Список разрешённых TCP-алгоритмов изменён; не перезаписываю.",
    )


def restore_cc_policy(st):
    old = st.get("cc_policy")
    if old is None or set(old) == set(allowed_cc()):
        return
    check_cc_policy(st)
    need(
        old
        and all(re.fullmatch(r"[A-Za-z0-9_-]{1,32}", k) for k in old)
        and set(old) <= set(kval(AVAIL).split()),
        "Старый список алгоритмов не восстановим автоматически",
    )
    cmd(["sysctl", "-q", "-w", ALLOWED + "=" + " ".join(old)])
    need(
        set(allowed_cc()) == set(old),
        "Ядро не подтвердило восстановление разрешённых алгоритмов",
    )


def setval(k, v):
    need(
        k in KEYS
        and bool(re.fullmatch(r"[A-Za-z0-9_-]{1,32}(?: [0-9]{1,12}){0,2}", v)),
        "Недопустимый sysctl",
    )
    cmd(["sysctl", "-q", "-w", f"{k}={v}"])
    need(kval(k) == v, f"Ядро не подтвердило {k}")
    if k == CC:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            actual = (
                s.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 32)
                .split(b"\x00")[0]
                .decode()
            )
            need(actual == v, "Новый TCP-сокет не подтвердил алгоритм")


def policy(cc, available, loadable, probe, fastopen, *, bbr, pmtu, tfo):
    changes = {}
    notes = []
    if bbr:
        if cc == "bbr":
            notes.append("BBR уже выбран.")
        elif cc is None:
            notes.append("Настройка congestion control недоступна; пропущено.")
        elif cc not in ("cubic", "reno"):
            notes.append("Сохранён нестандартный алгоритм перегрузки: " + cc)
        elif "bbr" in available or loadable:
            changes[CC] = "bbr"
        else:
            notes.append(
                "BBR не зарегистрирован и подходящий модуль не обнаружен; ядро не меняется."
            )
    if pmtu:
        if probe == "0":
            changes[PMTU] = "1"
        else:
            notes.append("Текущий режим PLPMTUD сохранён: " + str(probe))
    if tfo and fastopen is None:
        notes.append("TCP Fast Open недоступен.")
    if tfo and fastopen is not None:
        flags = int(fastopen, 0)
        if flags & ~3:
            notes.append("У TFO нестандартная битовая маска: автоизменение пропущено.")
        elif not flags & 2:
            changes[TFO] = str(flags | 2)
    return changes, notes


def ram_mib():
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            m = re.match(r"^MemTotal:\s+(\d+)\s+kB$", line.strip())
            if m:
                return int(m[1]) // 1024
    except OSError:
        return None
    return None


def _parse_int(val):
    if val is None or not re.fullmatch(r"\d+", str(val).strip()):
        return None
    return int(val)


def _parse_triple(val):
    if val is None:
        return None
    parts = str(val).split()
    if len(parts) != 3 or not all(re.fullmatch(r"\d+", p) for p in parts):
        return None
    return tuple(int(p) for p in parts)


def tuning_policy(current, mem_mib, *, tune=True):
    if not tune:
        return {}, []
    changes = {}
    notes = []
    if mem_mib is not None and mem_mib >= 2048:
        cap = 16777216
    elif mem_mib is not None and mem_mib >= 1024:
        cap = 8388608
    else:
        cap = 4194304
    if current.get(SS_IDLE) == "1":
        changes[SS_IDLE] = "0"
    notsent = _parse_int(current.get(NOTSENT))
    if notsent is not None and notsent > 131072:
        changes[NOTSENT] = "131072"
    for key in (RMEM_MAX, WMEM_MAX):
        v = _parse_int(current.get(key))
        if v is not None and v < cap:
            changes[key] = str(cap)
    for key, mid_floor in ((TCP_RMEM, 131072), (TCP_WMEM, 65536)):
        t = _parse_triple(current.get(key))
        if t is not None and t[2] < cap:
            changes[key] = f"{t[0]} {max(t[1], mid_floor)} {cap}"
    if current.get(DEF_QDISC) == "pfifo_fast":
        changes[DEF_QDISC] = "fq"
    for key in (SOMAXCONN, SYN_BACKLOG, NETDEV_BACKLOG):
        v = _parse_int(current.get(key))
        if v is not None and v < 4096:
            changes[key] = "4096"
    for key, limit in (
        (KA_TIME, 600),
        (KA_INTVL, 30),
        (KA_PROBES, 5),
        (FIN_TIMEOUT, 30),
    ):
        v = _parse_int(current.get(key))
        if v is not None and v > limit:
            changes[key] = str(limit)
    if changes:
        notes.append(
            f"Сетевой профиль: потолок TCP-буферов {cap // (1024 * 1024)} МиБ"
            + (f" (RAM {mem_mib} МиБ)" if mem_mib is not None else "")
            + ", без сброса cwnd после простоя и с ограничением очереди отправки."
        )
    return changes, notes


def boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def namespace():
    return os.readlink("/proc/self/ns/net")


def in_container():
    if any(
        Path(x).exists()
        for x in ("/.dockerenv", "/run/.containerenv", "/run/systemd/container")
    ):
        return True
    return bool(
        shutil.which("systemd-detect-virt")
        and cmd(
            ["systemd-detect-virt", "--quiet", "--container"], check=False
        ).returncode
        == 0
    )


def stub_only(text):
    servers = []
    for line in text.splitlines():
        cols = re.split(r"[;#]", line, maxsplit=1)[0].split()
        if cols and cols[0] == "nameserver":
            servers.append(" ".join(cols[1:]))
    return bool(servers) and set(servers) == {"127.0.0.53"}


def resolved_mode(text):
    sec = ""
    mode = "yes"
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("["):
            sec = s
            continue
        # Do not guess about continuations in a configuration we might modify.
        if s.endswith("\\"):
            return None
        k, eq, v = s.partition("=")
        if sec == "[Resolve]" and eq and k.strip() == "Cache":
            val = v.strip().lower()
            if val in ("", "yes", "true", "1", "on"):
                mode = "yes"
            elif val in ("no", "false", "0", "off"):
                mode = "no"
            elif val == "no-negative":
                mode = val
            else:
                return None
    return mode


def cache_setting():
    return resolved_mode(
        out(["systemd-analyze", "cat-config", "systemd/resolved.conf"])
    )


def dns_snapshot():
    # Compare the routing and security policies without storing server names or private domains.
    groups = []
    custom = False
    for attr in ("dns", "domain", "default-route", "dnssec", "dnsovertls", "nta"):
        data = out(["resolvectl", attr])
        # Some versions include a status block for default-route. Current DNS Server
        # is runtime selection, initially absent after a restart. The configured
        # DNS Servers list, order, link associations and security policy must match.
        stable = [
            x.strip()
            for x in data.splitlines()
            if x.strip() and not x.strip().startswith("Current DNS Server:")
        ]
        groups.append(attr + "\n" + "\n".join(stable))
        for line in data.splitlines():
            m = re.match(r"^Link\s+\d+\s+\([^)]*\):\s*(.*)$", line.strip())
            if not m:
                continue
            rhs = m[1].strip()
            if (attr in ("dns", "domain", "nta") and rhs) or (
                attr in ("default-route", "dnssec", "dnsovertls")
                and rhs not in ("", "no", "default", "auto")
            ):
                custom = True
    return hashlib.sha256("\n".join(groups).encode()).hexdigest(), custom


def dns_info(allow_restart):
    if not all(
        shutil.which(x)
        for x in ("systemctl", "systemd-analyze", "resolvectl", "getent")
    ):
        return None, "нет стека systemd-resolved; DNS сохранён"
    try:
        if (
            not stub_only(Path("/etc/resolv.conf").read_text())
            or cmd(["systemctl", "is-active", "--quiet", UNIT], check=False).returncode
        ):
            return (
                None,
                "не используется исключительно активный stub 127.0.0.53; DNS сохранён",
            )
        mode = cache_setting()
        if mode != "no":
            return None, "политика Cache=" + str(
                mode or "не распознана"
            ) + "; оставлена без изменений"
        can = (
            out(["systemctl", "show", UNIT, "--property=CanReload", "--value"]) == "yes"
        )
        stamp, custom = dns_snapshot()
        if not can and (not allow_restart or custom):
            return (
                None,
                "Cache=no; live reload недоступен. Restart только с --restart-dns и без специальных настроек каналов.",
            )
        return {
            "method": "reload" if can else "restart",
            "routes": stamp,
        }, "включить штатный кэш с TTL, сохранив DNS/домены/политики"
    except (Error, OSError, UnicodeError):
        return None, "эффективную DNS-конфигурацию подтвердить не удалось; пропущено"


def dns_health(name):
    fqdn(name)
    need(
        bool(out(["getent", "ahosts", name], timeout=6)),
        "Проверка системного DNS не вернула адрес",
    )
    cmd(["resolvectl", "query", name], timeout=7)


def dns_reload(action):
    need(action in ("reload", "restart"), "Недопустимое действие resolved")
    need(
        not cmd(["systemctl", "is-active", "--quiet", UNIT], check=False).returncode,
        "DNS-служба остановлена; не запускаю её",
    )
    if action == "restart":
        need(
            not dns_snapshot()[1],
            "Обнаружены настройки отдельных каналов; перезапуск DNS отменён",
        )
    cmd(["systemctl", action, UNIT], timeout=20)


def dns_verify(stamp, name):
    for delay in (0, 0.2, 0.5, 1):
        if delay:
            time.sleep(delay)
        if dns_snapshot()[0] == stamp:
            dns_health(name)
            return
    raise Error("DNS-маршруты/политики после применения отличаются; требуется откат")


def net_inventory():
    result = {}
    for util, args, fields in [
        ("ip", ["-j", "link", "show"], ("ifname", "mtu")),
        ("tc", ["-j", "qdisc", "show"], ("dev", "kind")),
    ]:
        if not shutil.which(util):
            continue
        try:
            result[util] = [
                {k: v[k] for k in fields if k in v}
                for v in json.loads(out([util, *args]))
            ]
        except (Error, ValueError):
            pass
    return result


def create_plan(opt):
    now = {k: optional(k) for k in KEYS}
    avail = set((optional(AVAIL) or "").split())
    permitted = allowed_cc()
    ver = re.match(r"(\d+)\.(\d+)", platform.release())
    modern = bool(ver and (int(ver[1]), int(ver[2])) >= (4, 20))
    cont = in_container()
    module = bool(
        opt["bbr"]
        and modern
        and avail
        and permitted
        and now[CC] in ("reno", "cubic")
        and "bbr" not in avail
        and not cont
        and shutil.which("modinfo")
        and shutil.which("modprobe")
        and not cmd(["modinfo", "tcp_bbr"], check=False).returncode
    )
    changes, notes = policy(
        now[CC],
        avail,
        module,
        now[PMTU],
        now[TFO],
        bbr=opt["bbr"] and modern,
        pmtu=opt["pmtu"],
        tfo=opt["tfo"],
    )
    mem = ram_mib()
    if opt.get("tune", True):
        if cont:
            notes.append(
                "В контейнере глобальные TCP-буферы и очереди хоста не изменяются."
            )
        else:
            t_changes, t_notes = tuning_policy(now, mem, tune=True)
            changes.update(t_changes)
            notes.extend(t_notes)
    dns, note = (
        dns_info(opt["restart_dns"]) if opt["dns"] else (None, "DNS не запрошен")
    )
    if CC in changes and (not permitted or (cont and "bbr" not in permitted)):
        changes.pop(CC)
        module = False
        notes.append(
            "Политика разрешённых TCP-алгоритмов недоступна либо глобальна для хоста контейнера; пропускаю BBR."
        )
    if not modern:
        notes.append(
            "Для ядра до 4.20 автоматический переход на BBR отключён; qdisc не заменяется."
        )
    if module:
        notes.append(
            "При apply будет попытка загрузить имеющийся tcp_bbr с учётом blacklist; ядро/пакеты не устанавливаются."
        )
    return {
        "kernel": platform.release(),
        "container": cont,
        "ram_mib": mem,
        "registered_cc": sorted(avail),
        "allowed_cc": permitted,
        "current": now,
        "sysctl": changes,
        "module": module,
        "dns_action": dns,
        "notes": notes + [note],
        "interfaces_and_qdiscs": net_inventory(),
    }


def blob(p):
    need(not p.is_symlink(), f"Не обрабатываю ссылку: {p}")
    if not p.exists():
        return None
    need(p.is_file(), f"Необычный тип файла: {p}")
    return p.read_bytes()


def trusted_tree(directory):
    import stat

    for parent in (*reversed(directory.parents), directory):
        if not parent.exists():
            parent.mkdir(mode=0o755)
        if os.name == "posix":
            st = parent.lstat()
            need(
                stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                f"Небезопасный каталог: {parent}",
            )


def atomic(p, data, mode, *, exclusive=False):
    trusted_tree(p.parent)
    fd, name = tempfile.mkstemp(prefix=".vpsspeedup-", dir=p.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.chmod(name, mode)
            os.fsync(f.fileno())
        if exclusive:
            os.link(name, p)
        else:
            os.replace(name, p)
        if os.name == "posix":
            d = os.open(p.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(d)
            finally:
                os.close(d)
    finally:
        Path(name).unlink(missing_ok=True)


@contextlib.contextmanager
def locked():
    import fcntl
    import stat

    STATE.mkdir(mode=0o700, exist_ok=True)
    st = STATE.lstat()
    need(
        stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and st.st_mode & 0o077 == 0,
        "Каталог состояния должен быть root:0700",
    )
    fd = os.open(STATE / "lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Error("Уже идёт другая операция") from None
        yield
    finally:
        os.close(fd)


def new_file(p, data):
    atomic(p, data, 0o644, exclusive=True)


def save(st):
    atomic(STATE / "state.json", json.dumps(st, sort_keys=True).encode() + b"\n", 0o600)


def load():
    b = blob(STATE / "state.json")
    if b is None:
        return None
    try:
        s = json.loads(b)
    except ValueError as ex:
        raise Error("Повреждён журнал состояния") from ex
    need(
        s.get("version") == 1
        and set(s["after"]) == set(s["before"])
        and set(s["after"]) <= set(KEYS),
        "Неизвестный формат журнала",
    )
    return s


def managed(st):
    files = {}
    opts = st["opts"]
    if opts["persist"] and st["after"]:
        files[SYSCONF] = (
            "# Managed by vpsspeedup\n"
            + "".join(f"{k} = {v}\n" for k, v in sorted(st["after"].items()))
        ).encode()
    if st["dns"]:
        files[DNS_ETC if opts["persist"] else DNS_RUN] = DNS_BYTES
    return files


def undo(fault=False):
    st = load()
    need(st, "Нет сохранённого профиля")
    same = st["boot"] == boot()
    need(
        not same or namespace() == st["namespace"],
        "Другое сетевое пространство; откат отменён",
    )
    files = managed(st)
    old, after = st["before"], st["after"]
    for p, data in files.items():
        need(blob(p) in (None, data), f"{p} изменён вручную; не удаляю")
    restore = same or st["opts"]["persist"]
    if restore:
        check_cc_policy(st)
        for k, v in after.items():
            need(kval(k) in (v, old[k]), f"{k} изменён вручную; откат остановлен")
    dns = st["dns"]
    notify = bool(dns and st.get("dns_sent") and restore)
    if notify and not fault:
        need(
            stub_only(Path("/etc/resolv.conf").read_text())
            and dns_snapshot()[0] == dns["routes"],
            "DNS-топология изменилась; не перезагружаю резолвер автоматически",
        )
    # Retain the journal until every verified restoration has succeeded; retries tolerate partial progress.
    for p, data in files.items():
        if blob(p) == data:
            p.unlink()
    if restore:
        for k in reversed(list(after)):
            if kval(k) != old[k]:
                setval(k, old[k])
        restore_cc_policy(st)
    if notify:
        if (
            fault
            and dns["method"] == "restart"
            and cmd(["systemctl", "is-active", "--quiet", UNIT], check=False).returncode
            and not cmd(
                ["systemctl", "is-failed", "--quiet", UNIT], check=False
            ).returncode
        ):
            cmd(["systemctl", "start", UNIT], timeout=20)
        else:
            dns_reload(dns["method"])
        dns_verify(dns["routes"], st["opts"]["dns_probe"])
    (STATE / "state.json").unlink()
    return "restored"


def apply_plan(pl, opts):
    prior = load()
    if prior:
        need(
            prior["phase"] == "applied" and prior["opts"] == opts,
            "Сначала rollback ранее сохранённого профиля",
        )
        same = prior["boot"] == boot()
        need(
            (same and prior["namespace"] == namespace())
            or (not same and opts["persist"]),
            "После смены загрузки/namespace сначала выполни rollback",
        )
        need(
            all(kval(k) == v for k, v in prior["after"].items())
            and all(blob(k) == v for k, v in managed(prior).items()),
            "Состояние отличается от записанного. Автоперезапись запрещена.",
        )
        if prior["dns"]:
            need(
                cache_setting() == "yes"
                and stub_only(Path("/etc/resolv.conf").read_text()),
                "Политика кэширования изменилась",
            )
            dns_verify(prior["dns"]["routes"], opts["dns_probe"])
        check_cc_policy(prior)
        return "already-applied"
    changes = pl["sysctl"].copy()
    dns = pl["dns_action"]
    notes = pl["notes"]
    if not changes and not dns:
        return "no-change"
    for f in (SYSCONF, DNS_ETC, DNS_RUN):
        need(blob(f) is None, f"Найден чужой файл {f}; оставляю его как есть")
    before = {k: pl["current"][k] for k in changes}
    need(all(kval(k) == v for k, v in before.items()), "План устарел: sysctl изменён")
    if dns:
        need(
            cache_setting() == "no" and dns_snapshot()[0] == dns["routes"],
            "План DNS устарел",
        )
        dns_health(opts["dns_probe"])
    if CC in changes and "allowed_cc" in pl:
        need(
            allowed_cc() == pl["allowed_cc"],
            "Политика congestion control изменилась с момента плана",
        )
    if pl["module"]:
        r = cmd(["modprobe", "-b", "tcp_bbr"], check=False)
        if r.returncode or "bbr" not in kval(AVAIL).split():
            before.pop(CC, None)
            changes.pop(CC, None)
            notes.append("Модуль tcp_bbr недоступен или заблокирован; BBR пропущен.")
    if not changes and not dns:
        return "no-change"
    st = {
        "version": 1,
        "phase": "pending",
        "opts": opts,
        "before": before,
        "after": changes,
        "cc_policy": pl.get("allowed_cc") if CC in changes else None,
        "dns": dns,
        "dns_sent": False,
        "boot": boot(),
        "namespace": namespace(),
    }
    save(st)
    try:
        for k, v in changes.items():
            need(kval(k) == before[k], f"Перед записью изменился {k}")
            setval(k, v)
        for f, data in managed(st).items():
            need(blob(f) is None, f"Файл появился во время применения: {f}")
            new_file(f, data)
            need(blob(f) == data, f"Запись {f} не подтверждена")
        if dns:
            need(
                cache_setting() == "yes",
                "Другой drop-in перекрывает Cache=yes; конфигурация не активирована",
            )
            st["dns_sent"] = True
            save(st)
            dns_reload(dns["method"])
            dns_verify(dns["routes"], opts["dns_probe"])
        check_cc_policy(st)
        st["phase"] = "applied"
        save(st)
        return "applied"
    except BaseException as ex:
        try:
            undo(fault=True)
        except Exception as err:
            raise Error(
                f"Применение не завершено ({ex}); журнал сохранён, нужен rollback: {err}"
            ) from ex
        raise


def stats(values):
    if not values:
        return None
    seq = sorted(values)
    return {
        "p50": round(statistics.median(seq), 3),
        "p95": round(seq[math.ceil(0.95 * len(seq)) - 1], 3),
    }


def https_target(url):
    need(
        isinstance(url, str)
        and url.isascii()
        and not any(ord(c) < 33 or ord(c) == 127 for c in url)
        and not any(c in url for c in "?#{ }\\"),
        "Нужен публичный HTTPS URL без логина, query, fragment, управляющих символов и glob.",
    )
    try:
        u = urlsplit(url)
        host = u.hostname
        port = 443 if u.port is None else u.port
    except ValueError as ex:
        raise Error("Некорректный адрес HTTPS") from ex
    need(
        u.scheme == "https"
        and host
        and u.username is None
        and u.password is None
        and 0 < port < 65536,
        "Нужен HTTPS без учётных данных",
    )
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if host != "localhost":
            fqdn(host)
    # Brackets outside an IPv6 literal are not permitted, even with --globoff.
    need(
        "[" not in u.path and "]" not in u.path and "%" not in host, "Некорректный URL"
    )
    return host, port


def summarize_pairs(pairs, failed):
    news = [v for x in pairs for v in x if v["connects"]]
    warm = [b for _, b in pairs if b["connects"] == 0]

    def dist(rows, new):
        d = {
            "count": len(rows),
            "ttfb_ms": stats([r["first"] for r in rows]),
            "total_ms": stats([r["total"] for r in rows]),
        }
        if new:
            d.update(
                dns_ms=stats([r["dns"] for r in rows]),
                tcp_ms=stats([r["connect"] - r["dns"] for r in rows]),
                tls_ms=stats([r["app"] - r["connect"] for r in rows]),
            )
        return d

    return {
        "successful_pairs": len(pairs),
        "failed_pairs": failed,
        "repeat_reused": len(warm),
        "repeat_reconnected": len(pairs) - len(warm),
        "new_requests": dist(news, True),
        "reused_requests": dist(warm, False),
        "first_ttfb_ms": stats([a["first"] for a, b in pairs]),
        "repeat_ttfb_ms": stats([b["first"] for a, b in pairs]),
        "http_versions": sorted({v["http"] for p in pairs for v in p}),
    }


def measure(url, samples, ip, ca):
    host, port = https_target(url)
    need(1 <= samples <= 20, "Число пар: 1–20")
    need(shutil.which("curl"), "Нужен curl")
    args = [
        "curl",
        "-q",
        "--noproxy",
        "*",
        "--proto",
        "=https",
        "--globoff",
        "--head",
        "--silent",
        "--show-error",
        "--connect-timeout",
        "4",
        "--max-time",
        "8",
    ]
    if ip:
        addr = ipaddress.ip_address(ip)
        need(
            "%" not in ip and not addr.is_multicast and not addr.is_unspecified,
            "Нужен один unicast IP",
        )
        args += [
            "--resolve",
            f"{host}:{port}:" + ("[" + ip + "]" if addr.version == 6 else ip),
        ]
    if ca:
        need(Path(ca).is_file(), "Файл доверенного CA не найден")
        args += ["--cacert", ca]
    fmt = "VPS1\t%{num_connects}\t%{http_code}\t%{http_version}\t%{time_namelookup}\t%{time_connect}\t%{time_appconnect}\t%{time_starttransfer}\t%{time_total}\n"
    args += [
        "--write-out",
        fmt,
        "--output",
        os.devnull,
        "--url",
        url,
        "--output",
        os.devnull,
        "--url",
        url,
    ]
    pairs = []
    failed = 0
    for _ in range(samples):
        r = cmd(args, timeout=18, check=False)
        rows = []
        for line in r.stdout.decode("ascii", "replace").splitlines():
            f = line.split("\t")
            if len(f) != 9 or f[0] != "VPS1":
                continue
            try:
                row = {
                    "connects": int(f[1]),
                    "status": int(f[2]),
                    "http": f[3],
                    **dict(
                        zip(
                            ("dns", "connect", "app", "first", "total"),
                            (float(x) * 1000 for x in f[4:]),
                        )
                    ),
                }
            except ValueError:
                continue
            if (
                200 <= row["status"] < 300
                and row["connects"] in (0, 1)
                and row["first"] >= 0
            ):
                rows.append(row)
        if not r.returncode and len(rows) == 2 and rows[0]["connects"] == 1:
            pairs.append(rows)
        else:
            failed += 1
    result = summarize_pairs(pairs, failed)
    result["pairs_requested"] = samples
    return result


def local_socks(value):
    m = re.fullmatch(r"(\[[0-9a-fA-F:]+\]|[0-9.]+):([0-9]{1,5})", value)
    need(
        m,
        "SOCKS: нужен числовой loopback:порт без авторизации (например, 127.0.0.1:10808).",
    )
    try:
        addr = ipaddress.ip_address(m[1].strip("[]"))
    except ValueError:
        raise Error("Некорректный адрес локального SOCKS.") from None
    need(
        addr.is_loopback and 0 < int(m[2]) < 65536,
        "SOCKS разрешён только на loopback и с действительным портом.",
    )
    return "socks5h://" + value


def object_url(base, path):
    https_target(base)
    need(
        isinstance(path, str)
        and re.fullmatch(r"/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]+", path)
        and not any(x in (".", "..") for x in path.split("/")),
        "--file: нужен путь к публичному тестовому файлу на том же HTTPS-хосте, без query или токена.",
    )
    return "https://" + urlsplit(base).netloc + path


def check_object(status, headers, size):
    need(status in (200, 206), f"Файл не отдан: HTTP {status}.")
    need(
        headers.get("content-encoding", "identity").lower() == "identity"
        and "transfer-encoding" not in headers,
        "Нужен несжатый статический файл с известной длиной.",
    )
    need(
        headers.get("content-type", "").lower().split(";")[0].strip()
        not in ("text/html", "application/xhtml+xml"),
        "Страница не является тестовым файлом.",
    )
    need(
        headers.get("content-length") == str(size),
        "Длина ответа не соответствует --mib. Нужны Range или файл ровно такого размера.",
    )
    if status == 206:
        r = re.fullmatch(r"bytes 0-(\d+)/(\d+)", headers.get("content-range", ""), re.I)
        need(
            r and int(r[1]) == size - 1 and int(r[2]) >= size,
            "Сервер вернул неверный Content-Range.",
        )
    else:
        need("content-range" not in headers, "Неоднозначный полный ответ.")


def probe_args(url, family, socks, ip, ca):
    host, port = https_target(url)
    args = [
        "curl",
        "-q",
        "--silent",
        "--globoff",
        "--proto",
        "=https",
        "--connect-timeout",
        "3",
        "--http1.1",
    ]
    if socks:
        args += ["--noproxy", "", "--proxy", local_socks(socks)]
    else:
        args += ["--noproxy", "*"]
        if family in ("4", "6"):
            args += ["-" + family]
        if ip:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                raise Error("--resolve-ip: некорректный IP") from None
            need(
                "%" not in ip
                and not (addr.is_unspecified or addr.is_multicast)
                and (family == "auto" or str(addr.version) == family),
                "IP не соответствует семейству/назначению.",
            )
            # curl does not need a resolve override for a URL containing the same literal.
            try:
                literal = ipaddress.ip_address(host)
            except ValueError:
                literal = None
            if literal is None:
                args += [
                    "--resolve",
                    f"{host}:{port}:"
                    + ("[" + str(addr) + "]" if addr.version == 6 else str(addr)),
                ]
            else:
                need(
                    addr == literal,
                    "IP-литерал в URL отличается от закреплённого адреса.",
                )
    if ca:
        need(Path(ca).is_file(), "Не найден файл CA.")
        args += ["--cacert", ca]
    return args


def client_head(url, args, pinned=None):
    fmt = "%{http_code}\t%{remote_ip}\t%{time_namelookup}\t%{time_connect}\t%{time_starttransfer}"
    t = time.monotonic()
    row = {"start": t, "error": None, "tcp_ms": None, "ttfb_ms": None, "peer": None}
    try:
        r = cmd(
            [
                *args,
                "--max-time",
                "5",
                "--head",
                "--output",
                os.devnull,
                "--write-out",
                fmt,
                "--url",
                url,
            ],
            timeout=7,
            check=False,
        )
        if r.returncode:
            row["error"] = {
                5: "proxy_dns",
                6: "dns",
                7: "connect",
                28: "timeout",
                35: "tls",
                60: "certificate",
                97: "proxy",
            }.get(r.returncode, "curl_" + str(r.returncode))
        else:
            code, peer, dns, conn, first = r.stdout.decode("ascii").strip().split("\t")
            addr = ipaddress.ip_address(peer)
            if not 200 <= int(code) < 300:
                row["error"] = "http_" + code
            elif pinned and addr != ipaddress.ip_address(pinned):
                row["error"] = "unexpected_peer"
            else:
                tcp = (float(conn) - float(dns)) * 1000
                ms = float(first) * 1000
                need(
                    math.isfinite(ms) and math.isfinite(tcp) and ms >= 0 and tcp >= 0,
                    "Некорректные времена curl",
                )
                row.update(peer=str(addr), tcp_ms=tcp, ttfb_ms=ms)
    except (Error, ValueError, UnicodeError):
        row["error"] = "probe_failed"
    row["stop"] = time.monotonic()
    return row


def client_phase(events, proxied, window=None):
    from collections import Counter

    rows = [
        r
        for r in events
        if window is None or window[0] <= r["start"] <= r["stop"] <= window[1]
    ]
    good = [r for r in rows if not r["error"]]

    def spread(key):
        values = [r[key] for r in good]
        summary = stats(values)
        if summary is not None:
            summary["min"] = round(min(values), 3)
            steps = [
                abs(a[key] - b[key])
                for a, b in zip(rows, rows[1:])
                if not a["error"] and not b["error"]
            ]
            summary["median_abs_step_ms"] = (
                round(statistics.median(steps), 3) if steps else None
            )
        return summary

    errors = Counter(r["error"] for r in rows if r["error"])
    return {
        "probes": len(rows),
        "successful": len(good),
        "failed": len(rows) - len(good),
        "errors": dict(errors),
        "outside_window": len(events) - len(rows),
        "tcp_connect_ms": None if proxied else spread("tcp_ms"),
        "https_ttfb_ms": spread("ttfb_ms"),
    }


def object_headers(stream):
    # Read only allowlisted response headers. Never log cookies or arbitrary error bodies.
    total = 0
    whitelisted = {
        "content-length",
        "content-range",
        "content-type",
        "content-encoding",
        "transfer-encoding",
    }

    def line():
        nonlocal total
        s = stream.readline(8193)
        total += len(s)
        need(
            s.endswith(b"\n") and len(s) <= 8192 and total <= 32768,
            "Нет корректных заголовков у тестового файла.",
        )
        return s.rstrip(b"\r\n")

    for _ in range(3):
        match = re.fullmatch(rb"HTTP/(?:1\.[01]|2|3) (\d{3})(?: .*?)?", line())
        need(match, "Не получен HTTP-ответ файла.")
        hdr = {}
        while True:
            s = line()
            if not s:
                break
            k, sep, val = s.partition(b":")
            need(sep, "Некорректный HTTP-заголовок.")
            key = k.decode("ascii").lower()
            if key in whitelisted:
                need(key not in hdr, "Дублирующийся заголовок тестового файла.")
                hdr[key] = val.strip().decode("ascii")
        status = int(match[1])
        if status >= 200:
            return status, hdr
    raise Error("Слишком много предварительных ответов.")


def read_download(url, args, size, ready, done):
    received = 0
    first = None
    last = None
    proc = None
    started = time.monotonic()
    result = {"status": "failed", "bytes": 0}
    try:
        # Application-level read bound also applies to curl versions that cannot cap unknown-length bodies.
        proc = subprocess.Popen(
            [
                *args,
                "--max-time",
                "30",
                "--range",
                f"0-{size - 1}",
                "--max-filesize",
                str(size),
                "--header",
                "Accept-Encoding: identity",
                "--include",
                "--no-buffer",
                "--output",
                "-",
                "--url",
                url,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={k: v for k, v in os.environ.items() if k != "SSLKEYLOGFILE"},
        )
        stream = proc.stdout
        assert stream is not None
        read_chunk = getattr(stream, "read1", stream.read)
        status, hdr = object_headers(stream)
        check_object(status, hdr, size)
        while True:
            buf = read_chunk(min(65536, size - received + 1))
            if not buf:
                break
            received += len(buf)
            last = time.monotonic()
            need(received <= size, "Превышен лимит тестового файла.")
            if first is None:
                first = last
                ready.set()
        rc = proc.wait(timeout=3)
        if rc == 28 and received < size:
            result["status"] = "partial_timeout"
        else:
            need(
                rc == 0 and received == size,
                "Загрузка не завершилась или длина отличается от запрошенной.",
            )
            result["status"] = "complete"
    except (Error, OSError, UnicodeError, ValueError, subprocess.TimeoutExpired) as ex:
        result["reason"] = (
            str(ex) if isinstance(ex, Error) else "Ошибка чтения тестового файла."
        )
    finally:
        done.set()
        ready.set()
        if proc is not None:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            if proc.stdout:
                proc.stdout.close()
    result.update(
        bytes=received, requested_bytes=size, end_to_end_mbps=None, body_seconds=None
    )
    if first is not None and last is not None:
        result["body_seconds"] = round(last - first, 4)
        if result["status"] == "complete":
            result["end_to_end_mbps"] = round(
                received * 8 / 1e6 / max(last - started, 1e-6), 3
            )
    return result, (first, last) if first is not None and last is not None else None


def client_path(url, file, mib, samples, interval, family, socks, ip, ca):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    need(shutil.which("curl"), "Нужен curl.")
    https_target(url)
    need(
        3 <= samples <= 30 and 0.15 <= interval <= 5 and mib in (1, 4, 8, 16, 32, 64),
        "Допустимы 3–30 проб, интервал 0.15–5 с и 1/4/8/16/32/64 МиБ.",
    )
    need(
        not socks or (family == "auto" and not ip),
        "Для socks5h адрес назначения разрешает прокси. Не задавай --family или --resolve-ip.",
    )
    need(
        not ip or family != "both",
        "Закреплённый IP нельзя сравнивать с обоими семействами.",
    )
    target = object_url(url, file) if file else None
    test_id = hashlib.sha256(
        json.dumps(
            [url, file, mib if file else None, samples, interval, family, socks, ip],
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    report = {
        "schema": "vpsspeedup.client/1",
        "test_id": test_id,
        "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "samples_requested": samples,
        "interval_seconds": interval,
        "mode": "local-socks5h" if socks else "direct-no-application-proxy",
        "protocol": "HTTPS over TCP, HTTP/1.1",
        "download_direction": "origin_to_client",
        "paths": {},
    }
    for fam in ("4", "6") if family == "both" else (family,):
        cfg = probe_args(url, fam, socks, ip, ca)
        proxy_peer = urlsplit(local_socks(socks)).hostname if socks else None
        discover = client_head(url, cfg, proxy_peer or ip)
        path = {
            "status": "unreachable",
            "discovery_error": discover["error"],
            "idle": None,
            "loaded": None,
            "download": None,
            "delta_p95_ms": None,
        }
        report["paths"][fam] = path
        if discover["error"]:
            continue
        pinned = None if socks else discover["peer"]
        if (
            pinned
            and fam in ("4", "6")
            and str(ipaddress.ip_address(pinned).version) != fam
        ):
            path["discovery_error"] = "unexpected_address_family"
            continue
        cfg = probe_args(url, fam, socks, pinned, ca)
        fake = bool(
            pinned
            and ipaddress.ip_address(pinned) in ipaddress.ip_network("198.18.0.0/15")
        )
        if pinned:
            path["pinned_ip"] = pinned
            path["address_family"] = ipaddress.ip_address(pinned).version
            if fake:
                path["notice"] = (
                    "Возможен TUN fake-IP; измерение TCP до виртуального адреса не является RTT до VPS."
                )
        idle = []
        for i in range(samples):
            if i:
                time.sleep(interval)
            idle.append(client_head(url, cfg, proxy_peer or pinned))
        path["idle"] = client_phase(idle, bool(socks) or fake)
        path["status"] = "partial" if path["idle"]["failed"] else "ok"
        if not target:
            continue
        ready = threading.Event()
        done = threading.Event()
        events = []
        with ThreadPoolExecutor(max_workers=1) as pool:
            transfer = pool.submit(
                read_download, target, cfg, mib * 1024 * 1024, ready, done
            )
            ready.wait(32)
            while not done.is_set() and len(events) < samples:
                events.append(client_head(url, cfg, proxy_peer or pinned))
                if done.wait(interval):
                    break
            dl, window = transfer.result()
        path["download"] = dl
        if dl["status"] != "complete":
            path["status"] = "partial"
        if window and dl["status"] in ("complete", "partial_timeout"):
            loaded = client_phase(events, bool(socks) or fake, window)
            path["loaded"] = loaded
            if loaded["failed"]:
                path["status"] = "partial"
            if min(path["idle"]["successful"], loaded["successful"]) >= 3:
                path["delta_p95_ms"] = {}
                for k in ("tcp_connect_ms", "https_ttfb_ms"):
                    if loaded[k] is not None:
                        path["delta_p95_ms"][k] = round(
                            loaded[k]["p95"] - path["idle"][k]["p95"], 3
                        )
            else:
                path["loaded_note"] = (
                    "Недостаточно проб целиком внутри передачи для сравнения p95."
                )
    return report


def save_report(path, report):
    # No clobber and UTF-8, including Windows PowerShell 5.1.
    with open(
        path,
        "x",
        encoding="utf-8",
        newline="\n",
        opener=lambda p, f: os.open(p, f, 0o600),
    ) as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
        f.write("\n")


def get_report(path):
    p = Path(path)
    need(p.is_file(), "Нет файла отчёта.")
    with p.open("rb") as f:
        b = f.read(131073)
    need(len(b) <= 131072, "Отчёт слишком большой.")
    return json.loads(b)


def client_compare(one, two):
    need(
        isinstance(one, dict)
        and isinstance(two, dict)
        and one.get("schema") == two.get("schema") == "vpsspeedup.client/1"
        and one.get("test_id")
        and one["test_id"] == two.get("test_id")
        and one.get("mode") == two.get("mode"),
        "Для A/B нужны два отчёта с одинаковым origin, путём, режимом и параметрами замера.",
    )
    need(
        isinstance(one.get("paths"), dict)
        and isinstance(two.get("paths"), dict)
        and one["paths"].keys() == two["paths"].keys(),
        "Наборы путей различаются.",
    )

    def diff(a, b):
        return {
            "before": a,
            "after": b,
            "delta_after_minus_before": round(b - a, 3)
            if a is not None and b is not None
            else None,
        }

    result = {"mode": one["mode"], "paths": {}}
    for k, a in one["paths"].items():
        b = two["paths"][k]
        need(isinstance(a, dict) and isinstance(b, dict), "Повреждён отчёт пути.")
        row: dict = {"status": "comparable"}
        result["paths"][k] = row
        if (
            a.get("pinned_ip")
            and b.get("pinned_ip")
            and a["pinned_ip"] != b["pinned_ip"]
        ):
            row["status"] = "different_peer"
            continue
        if not a.get("idle") or not b.get("idle"):
            row.update(
                status="unreachable_in_at_least_one_run",
                before=a.get("discovery_error"),
                after=b.get("discovery_error"),
            )
            continue
        for phase in ("idle", "loaded"):
            x, y = a.get(phase), b.get(phase)
            if not x or not y:
                row[phase] = None
                continue
            entry = row[phase] = {
                "failed_over_probes": [
                    [x["failed"], x["probes"]],
                    [y["failed"], y["probes"]],
                ]
            }
            for field in ("tcp_connect_ms", "https_ttfb_ms"):

                def p95(s):
                    return (
                        s[field]["p95"]
                        if s["successful"] >= 3 and s.get(field)
                        else None
                    )

                entry["p95_" + field] = diff(p95(x), p95(y))

        def rate(route):
            d = route.get("download")
            return d["end_to_end_mbps"] if d and d["status"] == "complete" else None

        row["download_mbps"] = diff(rate(a), rate(b))
        row["download_status"] = [
            (r.get("download") or {}).get("status") for r in (a, b)
        ]
        if a.get("status") != "ok" or b.get("status") != "ok":
            row["status"] = "partial_do_not_ignore_failures"
    return result


def ss_sockets(text, available):
    sockets = {}
    for line in text.splitlines():
        cookie = re.search(r"\bsk:([a-fA-F0-9]+)\b", line)
        acked = re.search(r"\bbytes_acked:(\d+)", line)
        if not cookie or not acked:
            continue
        rtt = re.search(r"\brtt:([0-9]+(?:\.[0-9]+)?)/", line)
        ret = re.search(r"\bbytes_retrans:(\d+)", line)
        sockets[cookie[1]] = {
            "acked": int(acked[1]),
            "retrans": int(ret[1]) if ret else None,
            "rtt": float(rtt[1]) if rtt else None,
            "cc": next((x for x in line.split() if x in available), None),
        }
    return sockets


def socket_deltas(frames, elapsed):
    ids = set()
    algs = set()
    acked = 0
    ret = []
    rtts = []
    for a, b in zip(frames, frames[1:]):
        for sid in a.keys() & b.keys():
            x, y = a[sid], b[sid]
            delta = y["acked"] - x["acked"]
            if delta <= 0:
                continue
            ids.add(sid)
            acked += delta
            if y["rtt"] is not None:
                rtts.append(y["rtt"])
            if y["cc"]:
                algs.add(y["cc"])
            if (
                y["retrans"] is not None
                and x["retrans"] is not None
                and y["retrans"] >= x["retrans"]
            ):
                ret.append(y["retrans"] - x["retrans"])
    return {
        "status": "observed" if ids else "no_matched_sending_sockets",
        "seconds": round(elapsed, 3),
        "sending_sockets": len(ids),
        "acked_bytes_observed": acked,
        "observed_tcp_mbps": round(acked * 8 / elapsed / 1e6, 3)
        if ids and elapsed > 0
        else None,
        "sender_rtt_ms": stats(rtts),
        "retransmitted_bytes_observed": sum(ret) if ret else None,
        "congestion_algorithms": sorted(algs),
    }


def observe(port, seconds, peer):
    need(1 <= port <= 65535 and 2 <= seconds <= 30, "Порт 1–65535, интервал 2–30 с.")
    expr = f"sport = :{port}"
    if peer:
        addr = ipaddress.ip_address(peer)
        need(
            "%" not in peer and not addr.is_multicast and not addr.is_unspecified,
            "Нужен один адрес клиента.",
        )
        expr += " and dst " + str(addr)
    available = set((optional(AVAIL) or "").split())
    frames = []
    t = time.monotonic()
    for i in range(seconds + 1):
        if i:
            time.sleep(max(0, t + i - time.monotonic()))
        frames.append(
            ss_sockets(
                out(["ss", "-HtnieO", "state", "established", "( " + expr + " )"]),
                available,
            )
        )
    return socket_deltas(frames, time.monotonic() - t)


def packet_search(cap, probe):
    need(128 <= cap <= 9000, "Предел зонда: 128–9000 байт")
    n = 0
    timeouts = 0

    def one(size):
        nonlocal n, timeouts
        n += 1
        result = probe(size)
        if result == "timeout":
            timeouts += 1
        return result == "reply"

    if not one(128):
        return {
            "status": "inconclusive",
            "largest_confirmed_ip_bytes": None,
            "probe_cap": cap,
            "probes": n,
            "timeouts": timeouts,
        }
    lo, hi = 128, cap
    if one(hi):
        lo = hi
    else:
        while hi - lo > 1 and n < 16:
            mid = (lo + hi) // 2
            if one(mid):
                lo = mid
            else:
                hi = mid
    return {
        "status": "at-probe-ceiling" if lo == cap else "lower-bound",
        "largest_confirmed_ip_bytes": lo,
        "probe_cap": cap,
        "probes": n,
        "timeouts": timeouts,
    }


def mtu_probe(ip, ceiling):
    addr = ipaddress.ip_address(ip)
    need(
        "%" not in ip
        and not (addr.is_multicast or addr.is_unspecified)
        and ip != "255.255.255.255",
        "Нужен один unicast IP",
    )
    need(128 <= ceiling <= 9000, "--ceiling: 128–9000")
    family = "-" + str(addr.version)
    route = json.loads(out(["ip", "-j", family, "route", "get", ip]))[0]
    dev = route.get("dev")
    need(isinstance(dev, str) and dev and not dev.startswith("-"), "Маршрут не найден")
    link = int(json.loads(out(["ip", "-j", "link", "show", "dev", dev]))[0]["mtu"])
    cap = min(ceiling, link)
    header = 28 if addr.version == 4 else 48

    def probe(size):
        r = cmd(
            [
                "ping",
                family,
                "-n",
                "-c",
                "1",
                "-W",
                "1",
                "-w",
                "2",
                "-M",
                "do",
                "-s",
                str(size - header),
                ip,
            ],
            timeout=4,
            check=False,
        )
        msg = (r.stdout + r.stderr).lower()
        if not r.returncode:
            return "reply"
        if any(
            tok in msg
            for tok in (b"message too long", b"frag needed", b"packet too big")
        ):
            return "too-big"
        need(
            not any(
                tok in msg
                for tok in (
                    b"operation not permitted",
                    b"permission denied",
                    b"invalid option",
                    b"unknown option",
                )
            ),
            "Нужен Linux iputils ping с доступом к ICMP / -M do",
        )
        return "timeout"

    result = packet_search(cap, probe)
    result.update(interface=dev, link_mtu=link, ip_family=addr.version)
    return result


def dns_servers(name, n, servers):
    fqdn(name)
    need(
        1 <= len(servers) <= 3 and len(set(servers)) == len(servers) and 2 <= n <= 8,
        "1–3 различных DNS-сервера, 2–8 запросов на каждый",
    )
    for s in servers:
        try:
            addr = ipaddress.ip_address(s)
        except ValueError:
            raise Error("Адрес DNS должен быть числовым") from None
        need(
            "%" not in s
            and not addr.is_multicast
            and not addr.is_unspecified
            and s != "255.255.255.255",
            "Нужен unicast IP DNS-сервера",
        )
    need(shutil.which("dig"), "Для сравнения конкретных DNS установи dnsutils (dig).")
    samples = {s: [] for s in servers}
    for i in range(n):
        # Rotate the first server to avoid always warming in the same order.
        for s in servers[i % len(servers) :] + servers[: i % len(servers)]:
            r = cmd(
                [
                    "dig",
                    "-r",
                    "@" + s,
                    "-q",
                    name + ".",
                    "-t",
                    "A",
                    "+nosearch",
                    "+time=2",
                    "+tries=1",
                    "+noall",
                    "+comments",
                    "+stats",
                ],
                timeout=5,
                check=False,
            )
            m = re.search(rb";; Query time: (\d+) msec", r.stdout)
            ok = (
                not r.returncode
                and m
                and b"status: NOERROR," in r.stdout
                and re.search(rb"\bANSWER: [1-9]\d*", r.stdout)
            )
            samples[s].append(int(m[1]) if ok else None)
    rows = {}
    for s, series in samples.items():
        valid = [x for x in series if x is not None]
        rows[s] = {
            "first_ms": series[0],
            "p50_ms": statistics.median(valid) if valid else None,
            "failed": n - len(valid),
            "samples": n,
        }
    return {
        "servers": rows,
        "failed": sum(x["failed"] for x in rows.values()),
        "scope": "same public name; no changes to DNS servers",
    }


def dns_bench(name, n):
    fqdn(name)
    need(2 <= n <= 20, "Нужно 2–20 запросов")
    times = []
    fails = 0
    for _ in range(n):
        start = time.perf_counter_ns()
        r = cmd(["getent", "ahosts", name], timeout=8, check=False)
        if r.returncode or not r.stdout:
            times.append(None)
            fails += 1
        else:
            times.append(round((time.perf_counter_ns() - start) / 1e6, 3))
    return {
        "first_ms": times[0],
        "repeats_ms": stats([x for x in times[1:] if x is not None]),
        "failed": fails,
        "samples": n,
        "scope": "OS resolver, including getent process; cache not flushed",
    }


def options(a):
    return {
        "bbr": not a.no_bbr,
        "pmtu": not a.no_pmtu,
        "dns": not a.no_dns,
        "tune": not a.no_tune,
        "restart_dns": a.restart_dns,
        "dns_probe": fqdn(a.dns_probe),
        "tfo": a.tfo,
        "persist": a.persist,
        "allow_container": a.allow_container,
    }


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    s = p.add_subparsers(dest="action", required=True)
    for name in ("plan", "apply"):
        q = s.add_parser(
            name,
            help="Показать изменения"
            if name == "plan"
            else "Применить и проверить обнаруженные настройки",
        )
        q.add_argument("--no-bbr", action="store_true")
        q.add_argument("--no-pmtu", action="store_true")
        q.add_argument("--no-dns", action="store_true")
        q.add_argument(
            "--no-tune",
            action="store_true",
            help="Не менять TCP-буферы, slow_start_after_idle, notsent_lowat, backlog и keepalive",
        )
        q.add_argument(
            "--restart-dns",
            action="store_true",
            help="Разрешить restart только простого resolved без настроек отдельных каналов, если невозможен reload",
        )
        q.add_argument(
            "--dns-probe",
            default="example.org",
            help="Имя для проверки до/после изменения DNS",
        )
        q.add_argument(
            "--tfo",
            action="store_true",
            help="Разрешить серверный TCP Fast Open для явно поддерживающих его приложений",
        )
        q.add_argument(
            "--persist",
            action="store_true",
            help="Добавить собственные drop-in для сохранения после reboot",
        )
        q.add_argument(
            "--allow-container",
            action="store_true",
            help="Только если точно известно, что контейнер изолирован",
        )
    s.add_parser("rollback")
    s.add_parser("status")
    m = s.add_parser("measure")
    m.add_argument("url")
    m.add_argument("--pairs", type=int, default=5)
    m.add_argument("--resolve-ip")
    m.add_argument("--ca", help="Доверенный CA для частного стенда")
    c = s.add_parser(
        "client",
        help="Маршрут со стороны реального клиента: простой, отдача, задержка под нагрузкой",
    )
    c.add_argument("url", help="Свой HTTPS URL с ответом 2xx на HEAD")
    c.add_argument(
        "--file", help="Путь к несжатому статическому файлу на том же origin"
    )
    c.add_argument("--mib", type=int, default=16, choices=(1, 4, 8, 16, 32, 64))
    c.add_argument("--samples", type=int, default=7)
    c.add_argument("--interval", type=float, default=0.25)
    c.add_argument("--family", choices=("auto", "4", "6", "both"), default="auto")
    c.add_argument(
        "--socks", help="Уже запущенный локальный SOCKS5, например 127.0.0.1:10808"
    )
    c.add_argument("--resolve-ip")
    c.add_argument("--ca")
    c.add_argument(
        "--save",
        metavar="NEW.json",
        help="Сохранить UTF-8 отчёт; существующий файл не заменяется",
    )
    c = s.add_parser("compare", help="Сравнить два клиентских отчёта")
    c.add_argument("before")
    c.add_argument("after")
    c = s.add_parser(
        "observe",
        help="Наблюдать фактический TCP RTT и алгоритм отправляющего сокета сервера",
    )
    c.add_argument("--port", type=int, default=443)
    c.add_argument("--seconds", type=int, default=10)
    c.add_argument("--peer", help="Необязательный точный IP клиента")
    m = s.add_parser("mtu")
    m.add_argument("ip")
    m.add_argument("--ceiling", type=int, default=9000)
    m = s.add_parser("dns-test")
    m.add_argument("name")
    m.add_argument("--samples", type=int, default=5)
    m.add_argument(
        "--server",
        action="append",
        help="Сравнить до трёх явно заданных DNS (dig), не назначая их системе",
    )
    return p


def show(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    a = parser().parse_args(argv or ["plan"])
    if sys.platform == "linux":
        os.environ["PATH"] = (
            "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"
        )
    if a.action == "client":
        if a.save:
            need(
                not os.path.lexists(a.save) and Path(a.save).parent.is_dir(),
                "Для --save выбери новое имя в существующем каталоге.",
            )
        result = client_path(
            a.url,
            a.file,
            a.mib,
            a.samples,
            a.interval,
            a.family,
            a.socks,
            a.resolve_ip,
            a.ca,
        )
        if a.save:
            save_report(a.save, result)
        show(result)
        return 0 if all(p["status"] == "ok" for p in result["paths"].values()) else 2
    if a.action == "compare":
        try:
            r = client_compare(get_report(a.before), get_report(a.after))
        except (KeyError, TypeError, AttributeError) as ex:
            raise Error("Повреждён формат клиентского отчёта.") from ex
        show(r)
        return 0
    if a.action == "measure":
        m = measure(a.url, a.pairs, a.resolve_ip, a.ca)
        show(m)
        return 2 if m["failed_pairs"] else 0
    need(
        sys.platform == "linux",
        "Команда ожидает Linux. Клиентский measure доступен и с других ОС.",
    )
    if a.action == "observe":
        show(observe(a.port, a.seconds, a.peer))
        return 0
    if a.action == "mtu":
        m = mtu_probe(a.ip, a.ceiling)
        show(m)
        return 2 if m["status"] == "inconclusive" else 0
    if a.action == "dns-test":
        m = (
            dns_servers(a.name, a.samples, a.server)
            if a.server
            else dns_bench(a.name, a.samples)
        )
        show(m)
        return 2 if m["failed"] else 0
    if a.action == "plan":
        show(create_plan(options(a)))
        return 0
    if a.action == "status":
        result = {
            "kernel": platform.release(),
            "sysctl": {k: optional(k) for k in KEYS},
            "registered_cc": (optional(AVAIL) or "").split(),
            "interfaces_and_qdiscs": net_inventory(),
            "dns": dns_info(False)[1],
        }
        if os.geteuid() == 0:
            st = load()
            result["saved_profile"] = (
                None
                if not st
                else {
                    "phase": st["phase"],
                    "before": st["before"],
                    "after": st["after"],
                    "persistent": st["opts"]["persist"],
                }
            )
        show(result)
        return 0
    need(os.geteuid() == 0, "Для изменения нужны root-права (sudo).")
    os.umask(0o022)
    need(
        namespace() == os.readlink("/proc/1/ns/net"),
        "Не применяй настройки хоста из вторичного netns. Для измерений это ограничение не нужно.",
    )

    def stop(*_):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGTERM, stop)
    if a.action == "apply" and in_container() and not a.allow_container:
        raise Error(
            "Обнаружен контейнер; без --allow-container настройки и журнал не создаются."
        )
    with locked():
        if a.action == "rollback":
            show({"result": undo()})
            return 0
        opt = options(a)
        pl = create_plan(opt)
        need(
            not pl["container"] or opt["allow_container"],
            "Обнаружен контейнер. Изменения запрещены без --allow-container; сначала проверь изоляцию сети и файлов.",
        )
        result = apply_plan(pl, opt)
        current = load()
        show(
            {
                "result": result,
                "verified_sysctl": current["after"] if current else {},
                "dns_change": current["dns"]["method"]
                if current and current["dns"]
                else None,
                "notes": pl["notes"],
            }
        )
        return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Error, OSError, ValueError, KeyboardInterrupt) as e:
        print("Ошибка:", e, file=sys.stderr)
        sys.exit(1)
