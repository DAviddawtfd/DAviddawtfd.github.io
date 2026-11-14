"""Общие функции DPAPI и формат зашифрованного журнала.

Модуль не выполняет побочных действий при импорте: ключ создаётся или читается
только при явном вызове функций. Поэтому read_logs.py можно запускать
параллельно с agent.py / agent_gui.py.
"""
import os
import json
import ctypes
import hashlib
from collections import namedtuple
from ctypes import wintypes

from cryptography.exceptions import InvalidTag

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DPAPI_KEY_FILE = os.path.join(BASE_DIR, "secret.key.dpapi")
LOG_FILE = os.path.join(BASE_DIR, "secure_events.log.enc")
GENESIS_HASH = "GENESIS_ROOT_HASH_0000000000000000000000000000000000000000000"


class DATA_BLOB(ctypes.Structure):
    _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_char))]


def dpapi_encrypt(data: bytes) -> bytes:
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    if ctypes.windll.crypt32.CryptProtectData(ctypes.byref(blob_in), "HIDS_MasterKey", None, None, None, 0,
                                              ctypes.byref(blob_out)):
        res = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)
        return res
    raise RuntimeError("DPAPI Protect failed")


def dpapi_decrypt(data: bytes) -> bytes:
    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    if ctypes.windll.crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0,
                                                ctypes.byref(blob_out)):
        res = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)
        return res
    raise RuntimeError("DPAPI Unprotect failed")


def load_master_key() -> bytes:
    """Прочитать существующий мастер-ключ. Ключ не создаётся."""
    with open(DPAPI_KEY_FILE, "rb") as f:
        return dpapi_decrypt(f.read())


def get_or_create_dpapi_key() -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not os.path.exists(DPAPI_KEY_FILE):
        raw_key = AESGCM.generate_key(bit_length=256)
        enc_key = dpapi_encrypt(raw_key)
        with open(DPAPI_KEY_FILE, "wb") as f:
            f.write(enc_key)
        print(f"[+] Мастер-ключ сгенерирован и защищен в Windows DPAPI: {DPAPI_KEY_FILE}")
        return raw_key
    return load_master_key()


# Формат записи: [1 байт длина nonce][nonce][4 байта длина шифротекста][шифротекст+тег GCM]
LogRecord = namedtuple("LogRecord", "offset nonce data truncated")


def iter_log_records(path: str, with_data: bool = True):
    """Перебрать записи журнала. Последняя запись с truncated=True означает обрезанный хвост файла.

    При with_data=False шифротекст не читается (быстрый проход по большому файлу), data=None.
    """
    file_size = os.path.getsize(path)
    with open(path, "rb") as f:
        while True:
            offset = f.tell()
            n_b = f.read(1)
            if not n_b:
                return
            n_len = n_b[0]
            nonce = f.read(n_len)
            len_b = f.read(4)
            if len(nonce) != n_len or len(len_b) != 4:
                yield LogRecord(offset, None, None, True)
                return
            d_len = int.from_bytes(len_b, 'big')
            if with_data:
                data = f.read(d_len)
                if len(data) != d_len:
                    yield LogRecord(offset, None, None, True)
                    return
            else:
                if f.tell() + d_len > file_size:
                    yield LogRecord(offset, None, None, True)
                    return
                f.seek(d_len, os.SEEK_CUR)
                data = None
            yield LogRecord(offset, nonce, data, False)


def decrypt_log(aesgcm, path: str = LOG_FILE):
    """Расшифровать журнал и проверить цепочку prev_hash.

    Возвращает словари: {"index", "status", "event"}; status: OK | BROKEN_CHAIN | INVALID_TAG | TRUNCATED.
    """
    expected_prev_hash = GENESIS_HASH
    for idx, rec in enumerate(iter_log_records(path), start=1):
        if rec.truncated:
            yield {"index": idx, "status": "TRUNCATED", "event": None}
            return
        try:
            event = json.loads(aesgcm.decrypt(rec.nonce, rec.data, None).decode('utf-8'))
            if not isinstance(event, dict):
                raise ValueError("record is not an object")
            status = "OK" if event.get("prev_hash") == expected_prev_hash else "BROKEN_CHAIN"
        except (InvalidTag, ValueError):
            event, status = None, "INVALID_TAG"
        expected_prev_hash = hashlib.sha256(rec.data).hexdigest()
        yield {"index": idx, "status": status, "event": event}


EXPORT_FIELDS = ["index", "status", "timestamp", "event_type", "client_name", "hostname", "attacker_ip",
                 "risk", "pid", "start_time", "name", "path", "sha256", "frequency", "target_port",
                 "pre_existing", "prev_hash"]


def export_records(records, out_path: str) -> int:
    """Сохранить расшифрованные записи (из decrypt_log) в .csv или .json. Возвращает число записей."""
    import csv
    rows = []
    for r in records:
        row = {"index": r["index"], "status": r["status"]}
        row.update(r["event"] or {})
        rows.append(row)
    if out_path.lower().endswith(".json"):
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(rows, f, ensure_ascii=False, indent=2)
    else:
        with open(out_path, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=EXPORT_FIELDS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
    return len(rows)
