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
AVAIL = "net.ipv4.tcp_available_congestion_control"
ALLOWED = "net.ipv4.tcp_allowed_congestion_control"
KEYS = (CC, PMTU, TFO)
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
    return Path("/proc/sys", *k.split(".")).read_text().strip()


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
        k in KEYS and bool(re.fullmatch(r"[A-Za-z0-9_-]{1,32}", v)),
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
    if a.action == "measure":
        m = measure(a.url, a.pairs, a.resolve_ip, a.ca)
        show(m)
        return 2 if m["failed_pairs"] else 0
    need(
        sys.platform == "linux",
        "Команда ожидает Linux. Клиентский measure доступен и с других ОС.",
    )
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
