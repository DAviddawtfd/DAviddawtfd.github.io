"""Криминалистический просмотр зашифрованного журнала.

Использование:
  python read_logs.py                         - текущий журнал
  python read_logs.py secure_events_X.log.enc - архивный журнал
  python read_logs.py --risk CRITICAL --search notepad --export out.csv
"""
import os
import argparse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_utils import DPAPI_KEY_FILE, LOG_FILE, load_master_key, decrypt_log, export_records

STATUS = {
    "OK": "\033[92mVALID (CHAIN OK)\033[0m",
    "BROKEN_CHAIN": "\033[91mBROKEN CHAIN!\033[0m",
}


def details(event: dict) -> str:
    ev_type = event.get("event_type")
    text = f"[{event.get('risk', 'INFO')}] "
    if ev_type in ("PROCESS_ANOMALY", "PROCESS_BASELINE"):
        text += f"PID: {event.get('pid')} | {event.get('name')} | SHA-256: {str(event.get('sha256', ''))[:14]}..."
    elif ev_type == "NETWORK_SCAN_DETECTED":
        text += f"IP: {event.get('attacker_ip')} | {event.get('frequency')}"
    elif ev_type == "LOG_ROTATED":
        text += f"продолжение журнала {event.get('archived_file')}"
    return text


def matches(event: dict, risk, search) -> bool:
    if risk and str(event.get("risk", "")).upper() != risk.upper():
        return False
    if search and search.lower() not in str(event).lower():
        return False
    return True


def verify_and_read_logs(path, risk=None, search=None, export=None):
    if not os.path.exists(DPAPI_KEY_FILE):
        print("[-] Ключ DPAPI еще не создан. Сначала запустите agent.py!")
        return
    if not os.path.exists(path):
        print(f"\n[i] Журнал {path} не найден или пуст.")
        print("    1. Запустите agent.py и monitor.exe")
        print("    2. Запустите любую программу (например charmap), чтобы появилась тревога.")
        print("    3. После этого снова запустите read_logs.py!\n")
        return

    aesgcm = AESGCM(load_master_key())
    records = list(decrypt_log(aesgcm, path))

    if export:
        n = export_records(records, export)
        print(f"[+] Выгружено записей: {n} -> {os.path.abspath(export)}")
        return

    print(f"[*] Криминалистическая верификация цепочки блоков (Hash Chain): {path}\n")
    print(f"{'ВРЕМЯ':<20} | {'ИСТОЧНИК':<18} | {'СОБЫТИЕ':<22} | {'ЦЕЛОСТНОСТЬ':<18} | ДЕТАЛИ")
    print("-" * 120)
    problems = 0
    for rec in records:
        if rec["status"] == "INVALID_TAG":
            problems += 1
            print(f"[!] ЗАПИСЬ #{rec['index']}: \033[91mПОДДЕЛКА! (INVALID TAG - БАЙТЫ ИЗМЕНЕНЫ)\033[0m")
            continue
        if rec["status"] == "TRUNCATED":
            problems += 1
            print(f"[!] ЗАПИСЬ #{rec['index']}: \033[91mФАЙЛ ОБРЕЗАН (неполная запись в конце)\033[0m")
            continue
        if rec["status"] == "BROKEN_CHAIN":
            problems += 1
        event = rec["event"]
        if not matches(event, risk, search):
            continue
        host = event.get("client_name", event.get("hostname", event.get("attacker_ip", "LOCAL")))
        print(f"{event.get('timestamp', 'N/A'):<20} | {str(host):<18} | {event.get('event_type', 'N/A'):<22} | "
              f"{STATUS[rec['status']]:<26} | {details(event)}")
    print("-" * 120)
    print(f"Всего записей: {len(records)}. Нарушений целостности: {problems}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Просмотр защищённого журнала HIDS")
    parser.add_argument("file", nargs="?", default=LOG_FILE, help="файл журнала (по умолчанию текущий)")
    parser.add_argument("--risk", help="показать только этот уровень риска (CRITICAL, HIGH, MEDIUM...)")
    parser.add_argument("--search", help="поиск подстроки (имя, хэш, путь, IP)")
    parser.add_argument("--export", help="выгрузить в .csv или .json вместо вывода на экран")
    args = parser.parse_args()
    verify_and_read_logs(args.file, args.risk, args.search, args.export)
