"""Общее ядро сервера HIDS: используется консольной (agent.py) и графической (agent_gui.py) версиями.

Здесь находятся: настройки, пароль администратора, общий секрет клиентов, защищённый журнал,
реестр политики (белый/чёрный список), обработка подключений monitor.exe и honeypot.
При импорте модуль ничего не создаёт и не читает: всё делает init().
"""
import os
import json
import time
import hmac
import socket
import secrets
import hashlib
import logging
import threading
from datetime import datetime
from collections import defaultdict, deque

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import crypto_utils
from crypto_utils import GENESIS_HASH, iter_log_records, decrypt_log

BASE_DIR = crypto_utils.BASE_DIR
LOG_FILE = crypto_utils.LOG_FILE
CONFIG_FILE = os.path.join(BASE_DIR, "hids_config.json")
PASSWORD_FILE = os.path.join(BASE_DIR, "admin_password.hash")
SECRET_FILE = os.path.join(BASE_DIR, "hids_secret.key")
POLICY_FILE = os.path.join(BASE_DIR, "policy_registry.json")
SERVER_LOG_FILE = os.path.join(BASE_DIR, "hids_server.log")

PROTOCOL_VERSION = "1.1"
AUTH_TIMEOUT_SEC = 5
MAX_LINE_BYTES = 64 * 1024
PASSWORD_MIN_LEN = 8
PBKDF2_ITERATIONS = 300_000

DEFAULT_CONFIG = {
    "server_host": "0.0.0.0",
    "ipc_port": 5555,
    "honey_port": 9999,
    "honeypot_threshold": 5,
    "honeypot_window_sec": 5,
    "honeypot_cooldown_sec": 60,
    "max_incident_queue": 500,
    "max_log_size_mb": 100,
    "max_events_per_10s": 200,
    "sound_alerts": True,
}

KNOWN_RISKS = {"CRITICAL", "HIGH", "MEDIUM", "BLOCKED_TERMINATED", "BLOCKED_ALERT_ONLY"}
CLIENT_EVENT_TYPES = {"PROCESS_ANOMALY", "PROCESS_BASELINE"}
# Чем меньше число, тем раньше инцидент вытесняется из переполненной очереди
RISK_PRIORITY = {"BLOCKED_TERMINATED": 0, "MEDIUM": 1, "HIGH": 2, "BLOCKED_ALERT_ONLY": 2, "CRITICAL": 3}

config = dict(DEFAULT_CONFIG)
logger = logging.getLogger("hids")

hooks = {"incident": None, "log": None, "hosts": None, "notify": None}

stats = {
    "events_total": 0,
    "scans_detected": 0,
    "neutralized": 0,
    "log_errors": 0,
    "dropped_events": 0,
    "rejected_clients": 0,
    "started_at": time.time(),
}
_event_times = deque(maxlen=20000)
stats_lock = threading.Lock()

secure_log = None
policy = None
_shared_secret = b""


# ---------------------------------------------------------------- вспомогательное

def notify(level: str, text: str):
    """level: info | warn | error | alert"""
    log_level = {"info": logging.INFO, "warn": logging.WARNING, "error": logging.ERROR,
                 "alert": logging.WARNING}.get(level, logging.INFO)
    logger.log(log_level, text)
    cb = hooks.get("notify")
    if cb:
        try:
            cb(level, text)
            return
        except Exception:
            pass
    print(f"[{level.upper()}] {text}")


def _call_hook(name, *args):
    cb = hooks.get(name)
    if cb:
        try:
            cb(*args)
        except Exception as e:
            logger.exception("Ошибка обработчика %s: %s", name, e)


def validate_sha256(hash_str) -> bool:
    """Строка из ровно 64 шестнадцатеричных символов."""
    if not isinstance(hash_str, str) or len(hash_str) != 64:
        return False
    return all(c in "0123456789abcdefABCDEF" for c in hash_str)


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _atomic_write_json(path: str, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def play_alert_sound():
    if not config.get("sound_alerts"):
        return
    try:
        import winsound
        winsound.MessageBeep(winsound.MB_ICONHAND)
    except Exception:
        pass


# ---------------------------------------------------------------- настройки

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                user_cfg = json.load(f)
            for k, v in user_cfg.items():
                if k in DEFAULT_CONFIG and type(v) is type(DEFAULT_CONFIG[k]):
                    config[k] = v
                elif k in DEFAULT_CONFIG:
                    print(f"[!] hids_config.json: неверный тип параметра '{k}', используется {DEFAULT_CONFIG[k]!r}")
        except (OSError, ValueError) as e:
            print(f"[!] Не удалось прочитать {CONFIG_FILE}: {e}. Используются настройки по умолчанию.")
    for key, env in (("ipc_port", "HIDS_IPC_PORT"), ("honey_port", "HIDS_HONEY_PORT")):
        val = os.environ.get(env)
        if val:
            if val.isdigit() and 0 < int(val) < 65536:
                config[key] = int(val)
            else:
                print(f"[!] Переменная {env}={val!r} некорректна, используется порт {config[key]}")


def _setup_file_logging():
    if logger.handlers:
        return
    logger.setLevel(logging.INFO)
    handler = logging.FileHandler(SERVER_LOG_FILE, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(handler)
    logger.propagate = False


# ---------------------------------------------------------------- пароль администратора

def password_is_set() -> bool:
    return os.path.exists(PASSWORD_FILE)


def set_admin_password(pwd: str):
    if len(pwd) < PASSWORD_MIN_LEN:
        raise ValueError(f"Пароль должен содержать минимум {PASSWORD_MIN_LEN} символов")
    salt = os.urandom(32)
    digest = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    line = f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}\n"
    tmp = PASSWORD_FILE + ".tmp"
    with open(tmp, "w", encoding="ascii") as f:
        f.write(line)
    os.replace(tmp, PASSWORD_FILE)


def verify_admin_password(pwd: str) -> bool:
    try:
        with open(PASSWORD_FILE, "r", encoding="ascii") as f:
            algo, iters, salt_hex, hash_hex = f.read().strip().split("$")
        if algo != "pbkdf2_sha256":
            raise ValueError("неизвестный алгоритм")
        digest = hashlib.pbkdf2_hmac("sha256", pwd.encode("utf-8"), bytes.fromhex(salt_hex), int(iters))
    except (OSError, ValueError) as e:
        raise RuntimeError(f"Файл пароля {PASSWORD_FILE} повреждён: {e}. "
                           f"Удалите его, чтобы задать пароль заново.") from e
    return hmac.compare_digest(digest.hex(), hash_hex)


# ---------------------------------------------------------------- общий секрет клиентов

def load_shared_secret() -> bytes:
    """HIDS_SECRET из окружения, иначе hids_secret.key (создаётся при первом запуске)."""
    env_secret = os.environ.get("HIDS_SECRET", "").strip()
    if env_secret:
        if len(env_secret) < 16:
            raise RuntimeError("HIDS_SECRET слишком короткий: нужно минимум 16 символов")
        return env_secret.encode("utf-8")
    if not os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "w", encoding="ascii") as f:
            f.write(secrets.token_hex(32) + "\n")
        notify("warn", f"Создан общий секрет клиентов: {SECRET_FILE}. Скопируйте этот файл рядом с monitor.exe "
                       f"на каждом защищаемом хосте (или задайте переменную HIDS_SECRET).")
    with open(SECRET_FILE, "r", encoding="ascii") as f:
        value = f.read().strip()
    if len(value) < 16:
        raise RuntimeError(f"Секрет в {SECRET_FILE} слишком короткий (минимум 16 символов)")
    return value.encode("utf-8")


def _hmac_hex(*parts: str) -> str:
    return hmac.new(_shared_secret, "|".join(parts).encode("utf-8"), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- защищённый журнал

class SecureLog:
    """Журнал AES-256-GCM с цепочкой prev_hash и ротацией по размеру.

    Nonce = 8 случайных байт (на каждый запуск) + 4-байтный счётчик, поэтому внутри
    одного запуска повтор невозможен, а между запусками нужна коллизия 64-битного префикса.
    """

    def __init__(self, key: bytes, path: str = LOG_FILE, max_size_bytes: int = 100 * 1024 * 1024):
        self.aesgcm = AESGCM(key)
        self.path = path
        self.max_size = max_size_bytes
        self.lock = threading.Lock()
        self.last_hash = GENESIS_HASH
        self._nonce_prefix = os.urandom(8)
        self._nonce_counter = 0
        self._pending_rotation = None
        self._init_chain()

    def _next_nonce(self) -> bytes:
        if self._nonce_counter >= 2 ** 32:
            self._nonce_prefix = os.urandom(8)
            self._nonce_counter = 0
        nonce = self._nonce_prefix + self._nonce_counter.to_bytes(4, "big")
        self._nonce_counter += 1
        return nonce

    def _init_chain(self):
        if not os.path.exists(self.path) or os.path.getsize(self.path) == 0:
            return
        last = None
        truncated = False
        for rec in iter_log_records(self.path, with_data=False):
            if rec.truncated:
                truncated = True
                break
            last = rec
        if last is not None:
            with open(self.path, "rb") as f:
                f.seek(last.offset)
                f.read(f.read(1)[0])
                data = f.read(int.from_bytes(f.read(4), "big"))
            self.last_hash = hashlib.sha256(data).hexdigest()
        if truncated:
            self._archive("повреждён конец файла (неполная запись)")
            notify("warn", "Журнал имел неполную последнюю запись. Файл сохранён в архив, начат новый журнал.")

    def _archive(self, reason: str) -> str:
        base = os.path.join(os.path.dirname(self.path), "secure_events_" + datetime.now().strftime("%Y%m%d_%H%M%S"))
        archive, n = base + ".log.enc", 1
        while os.path.exists(archive):
            archive, n = f"{base}_{n}.log.enc", n + 1
        os.replace(self.path, archive)
        self._pending_rotation = {
            "event_type": "LOG_ROTATED",
            "risk": "INFO",
            "archived_file": os.path.basename(archive),
            "archived_last_hash": self.last_hash,
            "reason": reason,
        }
        self.last_hash = GENESIS_HASH
        return archive

    def _append(self, payload: dict) -> dict:
        record = dict(payload)
        record["timestamp"] = now_str()
        record["prev_hash"] = self.last_hash
        raw_json = json.dumps(record, ensure_ascii=False).encode("utf-8")
        nonce = self._next_nonce()
        encrypted = self.aesgcm.encrypt(nonce, raw_json, None)
        with open(self.path, "ab") as f:
            f.write(len(nonce).to_bytes(1, "big") + nonce + len(encrypted).to_bytes(4, "big") + encrypted)
        self.last_hash = hashlib.sha256(encrypted).hexdigest()
        return record

    def write(self, payload: dict):
        """Записать событие. Возвращает сохранённую запись или None при ошибке."""
        with self.lock:
            try:
                if os.path.exists(self.path) and os.path.getsize(self.path) >= self.max_size:
                    archive = self._archive(f"достигнут размер {self.max_size // (1024 * 1024)} МБ")
                    notify("info", f"Журнал архивирован в {os.path.basename(archive)}, начат новый файл.")
                if self._pending_rotation:
                    self._append(self._pending_rotation)
                    self._pending_rotation = None
                return self._append(payload)
            except Exception as e:
                with stats_lock:
                    stats["log_errors"] += 1
                notify("error", f"ОШИБКА ЗАПИСИ В ЖУРНАЛ: {e}. Событие не сохранено: {payload.get('event_type', 'N/A')}")
                return None


def read_log_records(path: str = None):
    """Расшифровать журнал целиком (список словарей из crypto_utils.decrypt_log)."""
    path = path or LOG_FILE
    if not os.path.exists(path):
        return []
    with secure_log.lock:
        return list(decrypt_log(secure_log.aesgcm, path))


def record_matches(rec: dict, risk: str = None, text: str = None) -> bool:
    ev = rec.get("event") or {}
    if risk and str(ev.get("risk", "")).upper() != risk.upper():
        return False
    if text:
        haystack = json.dumps(ev, ensure_ascii=False).lower()
        if text.lower() not in haystack:
            return False
    return True


# ---------------------------------------------------------------- реестр политики

class PolicyRegistry:
    """Решения администратора (разрешённые/заблокированные хэши), сохраняются в policy_registry.json."""

    def __init__(self, path: str = POLICY_FILE):
        self.path = path
        self.lock = threading.Lock()
        self.allowed = {}
        self.blocked = {}
        self._load()

    def _load(self):
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            self.allowed = {h.lower(): v for h, v in data.get("allowed", {}).items() if validate_sha256(h)}
            self.blocked = {h.lower(): v for h, v in data.get("blocked", {}).items()
                            if validate_sha256(h) and v.get("mode") in ("kill", "alert")}
        except (OSError, ValueError, AttributeError) as e:
            notify("error", f"Не удалось прочитать {self.path}: {e}. Реестр политики пуст.")

    def _save(self):
        try:
            _atomic_write_json(self.path, {"allowed": self.allowed, "blocked": self.blocked})
        except OSError as e:
            notify("error", f"Не удалось сохранить {self.path}: {e}")

    @staticmethod
    def make_info(event: dict = None, **extra) -> dict:
        event = event or {}
        info = {
            "name": event.get("name", "N/A"),
            "path": event.get("path", "N/A"),
            "host": event.get("client_name", event.get("hostname", "ADMIN")),
            "time": now_str(),
        }
        info.update(extra)
        return info

    def allow(self, h: str, info: dict):
        with self.lock:
            prev = self.blocked.pop(h, None) or self.allowed.get(h) or {}
            merged = {**prev, **{k: v for k, v in info.items() if v != "N/A" or k not in prev}}
            merged.pop("mode", None)
            self.allowed[h] = merged
            self._save()

    def block(self, h: str, mode: str, info: dict):
        with self.lock:
            prev = self.allowed.pop(h, None) or self.blocked.get(h) or {}
            merged = {**prev, **{k: v for k, v in info.items() if v != "N/A" or k not in prev}}
            merged["mode"] = mode
            self.blocked[h] = merged
            self._save()

    def remove(self, h: str):
        with self.lock:
            self.allowed.pop(h, None)
            self.blocked.pop(h, None)
            self._save()

    def is_allowed(self, h: str) -> bool:
        with self.lock:
            return h in self.allowed

    def snapshot(self):
        with self.lock:
            return dict(self.allowed), {h: dict(v) for h, v in self.blocked.items()}

    def sync_commands(self):
        allowed, blocked = self.snapshot()
        cmds = [{"action": "ALLOW_HASH", "sha256": h} for h in allowed]
        cmds += [{"action": "BLOCK_HASH", "sha256": h, "mode": v["mode"]} for h, v in blocked.items()]
        return cmds


# ---------------------------------------------------------------- подключённые хосты

class Endpoint:
    def __init__(self, sock, ip, hostname, version):
        self.sock = sock
        self.ip = ip
        self.hostname = hostname
        self.version = version
        self.connected_at = now_str()
        self.send_lock = threading.Lock()


connected_endpoints = {}   # sock -> Endpoint (только прошедшие аутентификацию)
endpoints_lock = threading.Lock()
host_stats = {}            # hostname -> {"ip", "status", "connected_at", "last_seen", "events", "version"}


def list_endpoints():
    with endpoints_lock:
        return list(connected_endpoints.values())


def host_stats_snapshot():
    with endpoints_lock:
        return {k: dict(v) for k, v in host_stats.items()}


def _send_line(ep: Endpoint, msg: bytes) -> bool:
    try:
        with ep.send_lock:
            ep.sock.sendall(msg)
        return True
    except OSError:
        return False


def _drop_endpoints(dead):
    if not dead:
        return
    with endpoints_lock:
        for ep in dead:
            if connected_endpoints.pop(ep.sock, None) is not None:
                hs = host_stats.get(ep.hostname)
                if hs:
                    hs["status"] = "OFFLINE"
                    hs["last_seen"] = now_str()
    for ep in dead:
        try:
            ep.sock.close()
        except OSError:
            pass
    _call_hook("hosts")


def broadcast_command(cmd_dict: dict, target_host: str = None) -> int:
    """Отправить команду всем хостам или только хосту target_host. Возвращает число получателей."""
    msg = (json.dumps(cmd_dict) + "\n").encode("utf-8")
    targets = [ep for ep in list_endpoints() if target_host is None or ep.hostname == target_host]
    dead = [ep for ep in targets if not _send_line(ep, msg)]
    _drop_endpoints(dead)
    return len(targets) - len(dead)


def send_kill(pid: int, host: str = None, sha256: str = None, start_time=None) -> int:
    cmd = {"action": "KILL", "pid": int(pid)}
    if sha256 and validate_sha256(sha256):
        cmd["sha256"] = sha256.lower()
    if isinstance(start_time, int) and start_time > 0:
        cmd["start_time"] = start_time
    return broadcast_command(cmd, target_host=host)


# ---------------------------------------------------------------- действия администратора

def apply_allow(h: str, event: dict = None) -> int:
    h = h.lower()
    policy.allow(h, PolicyRegistry.make_info(event))
    return broadcast_command({"action": "ALLOW_HASH", "sha256": h})


def apply_block(h: str, mode: str, event: dict = None) -> int:
    h = h.lower()
    if mode not in ("kill", "alert"):
        raise ValueError("mode должен быть kill или alert")
    policy.block(h, mode, PolicyRegistry.make_info(event))
    return broadcast_command({"action": "BLOCK_HASH", "sha256": h, "mode": mode})


def apply_remove(h: str) -> int:
    h = h.lower()
    policy.remove(h)
    return broadcast_command({"action": "REMOVE_HASH", "sha256": h})


def kill_incident_process(event: dict) -> int:
    """Закрыть процесс только на том хосте, откуда пришёл инцидент, с проверкой хэша и времени запуска."""
    with stats_lock:
        stats["neutralized"] += 1
    return send_kill(event.get("pid", 0), host=event.get("client_name"),
                     sha256=event.get("sha256"), start_time=event.get("start_time"))


# ---------------------------------------------------------------- очередь инцидентов

incident_queue = deque()
queued_keys = set()
queue_lock = threading.Lock()


def _incident_key(event):
    return event.get("client_name"), event.get("pid"), event.get("sha256")


def enqueue_incident(event: dict):
    """Добавить инцидент. Возвращает (добавлен, вытесненный_инцидент_или_None)."""
    evicted = None
    with queue_lock:
        key = _incident_key(event)
        if key in queued_keys:
            return False, None
        if len(incident_queue) >= config["max_incident_queue"]:
            lowest_idx, lowest_prio = None, None
            for i, ev in enumerate(incident_queue):
                prio = RISK_PRIORITY.get(ev.get("risk"), 2)
                if lowest_prio is None or prio < lowest_prio:
                    lowest_idx, lowest_prio = i, prio
            evicted = incident_queue[lowest_idx]
            del incident_queue[lowest_idx]
            queued_keys.discard(_incident_key(evicted))
        queued_keys.add(key)
        incident_queue.append(event)
    if evicted is not None:
        notify("warn", f"Очередь переполнена ({config['max_incident_queue']}). Удалён старый инцидент: "
                       f"{evicted.get('name')} [{evicted.get('risk')}] (он сохранён в журнале)")
    return True, evicted


def pop_incident():
    with queue_lock:
        if not incident_queue:
            return None
        ev = incident_queue.popleft()
        queued_keys.discard(_incident_key(ev))
        return ev


def return_incident(event: dict):
    with queue_lock:
        incident_queue.appendleft(event)
        queued_keys.add(_incident_key(event))


def queue_len() -> int:
    with queue_lock:
        return len(incident_queue)


def queue_snapshot(limit: int = None):
    with queue_lock:
        items = list(incident_queue)
    return items[:limit] if limit else items


# ---------------------------------------------------------------- статистика

def _count_event(hostname: str = None):
    now = time.time()
    with stats_lock:
        stats["events_total"] += 1
        _event_times.append(now)
    if hostname:
        with endpoints_lock:
            hs = host_stats.get(hostname)
            if hs:
                hs["events"] += 1
                hs["last_event"] = now_str()


def events_last_minute() -> int:
    cutoff = time.time() - 60
    with stats_lock:
        return sum(1 for t in _event_times if t >= cutoff)


def uptime_str() -> str:
    sec = int(time.time() - stats["started_at"])
    return f"{sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"


# ---------------------------------------------------------------- приём событий от monitor.exe

class _LineReader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def readline(self):
        """Вернуть строку без '\\n' или None при закрытии соединения. socket.timeout пробрасывается."""
        while b"\n" not in self.buf:
            if len(self.buf) > MAX_LINE_BYTES:
                raise ValueError("слишком длинное сообщение")
            data = self.sock.recv(4096)
            if not data:
                return None
            self.buf += data
        line, self.buf = self.buf.split(b"\n", 1)
        if len(line) > MAX_LINE_BYTES:
            raise ValueError("слишком длинное сообщение")
        return line.decode("utf-8", errors="replace").strip()


def _clean_str(value, max_len: int) -> str:
    s = str(value) if value is not None else ""
    s = "".join(ch for ch in s if ch.isprintable())
    return s[:max_len]


def _authenticate(conn, addr, reader):
    """Взаимная проверка по общему секрету (HMAC-SHA256). Возвращает (hostname, version) или None."""
    ip = addr[0]

    def reject(reason):
        with stats_lock:
            stats["rejected_clients"] += 1
        notify("warn", f"Отклонено подключение от {ip}: {reason}")
        try:
            conn.sendall(b'{"type": "AUTH_FAIL"}\n')
        except OSError:
            pass
        return None

    try:
        conn.settimeout(AUTH_TIMEOUT_SEC)
        line = reader.readline()
        if not line:
            return reject("соединение закрыто до аутентификации")
        hello = json.loads(line)
        client_nonce = hello.get("client_nonce") if isinstance(hello, dict) else None
        if not isinstance(hello, dict) or hello.get("type") != "HELLO" or not isinstance(client_nonce, str) \
                or len(client_nonce) != 32 or not all(c in "0123456789abcdef" for c in client_nonce):
            return reject("нет корректного приветствия HELLO (клиент без аутентификации?)")
        hostname = _clean_str(hello.get("hostname"), 64) or f"ENDPOINT_{ip}"
        version = _clean_str(hello.get("protocol_version", "0.0"), 16)

        server_nonce = secrets.token_hex(16)
        challenge = {
            "type": "CHALLENGE",
            "protocol_version": PROTOCOL_VERSION,
            "server_nonce": server_nonce,
            "server_proof": _hmac_hex("SERVER", client_nonce, server_nonce),
        }
        conn.sendall((json.dumps(challenge) + "\n").encode("utf-8"))

        line = reader.readline()
        if not line:
            return reject("соединение закрыто во время аутентификации")
        auth = json.loads(line)
        proof = auth.get("proof") if isinstance(auth, dict) else None
        expected = _hmac_hex("CLIENT", client_nonce, server_nonce)
        if not isinstance(proof, str) or not hmac.compare_digest(proof.lower(), expected):
            return reject("неверный секрет")
    except socket.timeout:
        return reject(f"не прошёл аутентификацию за {AUTH_TIMEOUT_SEC} с")
    except (ValueError, OSError) as e:
        return reject(f"ошибка протокола аутентификации ({e})")

    if version != PROTOCOL_VERSION:
        notify("warn", f"Хост {hostname} использует протокол {version}, сервер — {PROTOCOL_VERSION}. "
                       f"Возможна несовместимость, обновите клиент или сервер.")
    conn.sendall(b'{"type": "AUTH_OK"}\n')
    return hostname, version


def _validate_event(event):
    if not isinstance(event, dict) or event.get("event_type") not in CLIENT_EVENT_TYPES:
        return None
    pid = event.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return None
    if not validate_sha256(event.get("sha256")):
        return None
    clean = {
        "event_type": event["event_type"],
        "hostname": _clean_str(event.get("hostname"), 64),
        "pid": pid,
        "name": _clean_str(event.get("name"), 260),
        "path": _clean_str(event.get("path"), 1024),
        "sha256": event["sha256"].lower(),
        "risk": event.get("risk") if event.get("risk") in KNOWN_RISKS else "HIGH",
    }
    st = event.get("start_time")
    if isinstance(st, int) and not isinstance(st, bool) and st > 0:
        clean["start_time"] = st
    if event["event_type"] == "PROCESS_BASELINE":
        clean["pre_existing"] = True
        inst = event.get("instances")
        if isinstance(inst, int) and inst > 0:
            clean["instances"] = inst
    return clean


def _process_event(ep: Endpoint, event: dict):
    event["client_name"] = ep.hostname
    record = secure_log.write(event)
    _count_event(ep.hostname)
    shown = record or event
    _call_hook("log", shown)
    if event.get("risk") == "CRITICAL":
        play_alert_sound()
    if policy.is_allowed(event["sha256"]):
        return
    added, _ = enqueue_incident(event)
    if added:
        _call_hook("incident", event, queue_len())


def handle_endpoint(conn, addr):
    reader = _LineReader(conn)
    result = _authenticate(conn, addr, reader)
    if result is None:
        try:
            conn.close()
        except OSError:
            pass
        return
    hostname, version = result
    ep = Endpoint(conn, addr[0], hostname, version)
    with endpoints_lock:
        connected_endpoints[conn] = ep
        hs = host_stats.setdefault(hostname, {"events": 0, "last_event": "-"})
        hs.update({"ip": addr[0], "status": "ONLINE", "connected_at": ep.connected_at,
                   "last_seen": ep.connected_at, "version": version})
    notify("info", f"Хост {hostname} ({addr[0]}) подключён и прошёл аутентификацию")
    _call_hook("hosts")

    for cmd in policy.sync_commands():
        if not _send_line(ep, (json.dumps(cmd) + "\n").encode("utf-8")):
            break

    window_start, window_count, warned = time.time(), 0, False
    limit = config["max_events_per_10s"]
    try:
        conn.settimeout(10)
        while True:
            try:
                line = reader.readline()
            except socket.timeout:
                continue
            if line is None:
                break
            if not line:
                continue
            with endpoints_lock:
                host_stats[hostname]["last_seen"] = now_str()
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if isinstance(msg, dict) and msg.get("type") == "PING":
                continue
            event = _validate_event(msg)
            if event is None:
                logger.warning("Некорректное сообщение от %s: %.200s", hostname, line)
                continue

            now = time.time()
            if now - window_start >= 10:
                window_start, window_count, warned = now, 0, False
            window_count += 1
            if window_count > limit:
                with stats_lock:
                    stats["dropped_events"] += 1
                if not warned:
                    warned = True
                    notify("warn", f"Хост {hostname} превысил лимит {limit} событий за 10 с, лишние события отброшены")
                continue
            _process_event(ep, event)
    except (ValueError, OSError):
        pass
    finally:
        _drop_endpoints([ep])
        notify("info", f"Хост {hostname} отключился")


def _accept_loop(server):
    while True:
        try:
            conn, addr = server.accept()
        except OSError as e:
            notify("error", f"Ошибка accept() на порту {config['ipc_port']}: {e}")
            time.sleep(1)
            continue
        threading.Thread(target=handle_endpoint, args=(conn, addr), daemon=True).start()


# ---------------------------------------------------------------- honeypot

def _honeypot_loop(server):
    history = defaultdict(list)
    alerted = {}
    window = config["honeypot_window_sec"]
    threshold = config["honeypot_threshold"]
    cooldown = config["honeypot_cooldown_sec"]
    while True:
        try:
            client, addr = server.accept()
        except OSError:
            time.sleep(0.5)
            continue
        try:
            client.close()
        except OSError:
            pass
        ip = addr[0]
        now = time.time()
        for other in [k for k, v in history.items() if not v or now - v[-1] >= window]:
            history.pop(other, None)
        for other in [k for k, t in alerted.items() if now - t > cooldown]:
            alerted.pop(other, None)
        history[ip] = [t for t in history[ip] if now - t < window]
        history[ip].append(now)

        if len(history[ip]) >= threshold and ip not in alerted:
            alerted[ip] = now
            alert = {
                "event_type": "NETWORK_SCAN_DETECTED",
                "attacker_ip": ip,
                "target_port": config["honey_port"],
                "frequency": f"{len(history[ip])} req/{window}s",
                "risk": "CRITICAL",
            }
            with stats_lock:
                stats["scans_detected"] += 1
            record = secure_log.write(alert)
            _count_event()
            play_alert_sound()
            _call_hook("log", record or alert)


# ---------------------------------------------------------------- запуск

def init():
    """Загрузить настройки, ключи, журнал и политику. Вызывать один раз при старте UI."""
    global secure_log, policy, _shared_secret
    _setup_file_logging()
    load_config()
    _shared_secret = load_shared_secret()
    key = crypto_utils.get_or_create_dpapi_key()
    secure_log = SecureLog(key, LOG_FILE, config["max_log_size_mb"] * 1024 * 1024)
    policy = PolicyRegistry()


def start_services():
    """Открыть порт управления (ошибка -> исключение) и honeypot (ошибка -> предупреждение)."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server.bind((config["server_host"], config["ipc_port"]))
    except OSError as e:
        server.close()
        raise RuntimeError(f"Порт управления {config['ipc_port']} занят или недоступен: {e}") from e
    server.listen(100)
    threading.Thread(target=_accept_loop, args=(server,), daemon=True).start()
    notify("info", f"Сервер управления активен на порту {config['ipc_port']}")

    honey = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        honey.bind((config["server_host"], config["honey_port"]))
        honey.listen(10)
        threading.Thread(target=_honeypot_loop, args=(honey,), daemon=True).start()
        notify("info", f"Honeypot активен на порту {config['honey_port']}")
    except OSError as e:
        honey.close()
        notify("warn", f"Honeypot не запущен: порт {config['honey_port']} недоступен ({e})")
