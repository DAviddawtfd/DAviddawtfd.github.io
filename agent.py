"""Консольный сервер HIDS / Light-EDR (CLI). Логика сервера находится в hids_core.py."""
import os
import sys
import time
import getpass
import threading

import hids_core as core
from crypto_utils import export_records

print_lock = threading.Lock()

STATUS_TEXT = {
    "OK": "OK",
    "BROKEN_CHAIN": "\033[91mBROKEN\033[0m",
    "INVALID_TAG": "\033[91mПОДДЕЛКА\033[0m",
    "TRUNCATED": "\033[91mОБРЕЗАН\033[0m",
}


def say(text: str):
    with print_lock:
        print(text, flush=True)


def on_notify(level, text):
    color = {"warn": "\033[93m", "error": "\033[91m", "alert": "\033[91m"}.get(level, "")
    say(f"\n{color}[{level.upper()}]\033[0m {text}" if color else f"\n[*] {text}")


def on_incident(event, q_len):
    say(f"\n\033[93m[!] Поступил инцидент с {event.get('client_name')} ({event.get('name')}) "
        f"[{event.get('risk')}]. Всего в очереди: {q_len}\033[0m\nНажмите Enter для разбора > ")


# ---------------------------------------------------------------- пароль

def first_run_password():
    print("\n" + "=" * 60)
    print("  ПЕРВЫЙ ЗАПУСК: Создание пароля администратора")
    print("=" * 60)
    while True:
        pwd1 = getpass.getpass(f"Новый пароль (минимум {core.PASSWORD_MIN_LEN} символов): ")
        if len(pwd1) < core.PASSWORD_MIN_LEN:
            print("[-] Пароль слишком короткий!")
            continue
        if getpass.getpass("Повторите пароль: ") != pwd1:
            print("[-] Пароли не совпадают!")
            continue
        core.set_admin_password(pwd1)
        print(f"[+] Пароль сохранён в {core.PASSWORD_FILE}\n")
        return


def authenticate_admin() -> bool:
    print("\n" + "=" * 65)
    print("  КОНСОЛЬ ЦЕНТРАЛИЗОВАННОГО УПРАВЛЕНИЯ ИБ (EDR 2.0)")
    print("  ДОСТУП ТОЛЬКО ДЛЯ АДМИНИСТРАТОРА БЕЗОПАСНОСТИ")
    print("=" * 65)
    for attempt in range(1, 4):
        pwd = getpass.getpass(f"Введите пароль администратора (Попытка {attempt}/3): ")
        if core.verify_admin_password(pwd):
            print("\033[92m[+] Доступ разрешен! Административная сессия активна.\033[0m")
            core.logger.info("Успешный вход администратора (CLI)")
            return True
        print("\033[91m[-] Ошибка аутентификации: неверный пароль!\033[0m")
        core.logger.warning("Неверный пароль администратора (CLI), попытка %d", attempt)
        time.sleep(1)
    return False


# ---------------------------------------------------------------- журнал

def describe(ev: dict) -> str:
    t = ev.get("event_type")
    if t in ("PROCESS_ANOMALY", "PROCESS_BASELINE"):
        return f"PID {ev.get('pid')} | {ev.get('name')} | {str(ev.get('sha256', ''))[:14]}..."
    if t == "NETWORK_SCAN_DETECTED":
        return f"IP {ev.get('attacker_ip')} | {ev.get('frequency')}"
    if t == "LOG_ROTATED":
        return f"предыдущий журнал: {ev.get('archived_file')}"
    return str(ev.get("name", "N/A"))


def view_decrypted_logs(risk=None, text=None):
    records = core.read_log_records()
    if not records:
        print("[-] Журнал пуст.")
        return
    shown = 0
    print("\n" + "=" * 120)
    print(f"{'ВРЕМЯ':<20} | {'ИСТОЧНИК':<18} | {'СОБЫТИЕ':<22} | {'РИСК':<20} | {'ЦЕПЬ':<8} | ДЕТАЛИ")
    print("-" * 120)
    for rec in records:
        ev = rec["event"]
        if ev is None:
            print(f"[!] ЗАПИСЬ #{rec['index']}: {STATUS_TEXT[rec['status']]} — байты изменены или файл повреждён")
            continue
        if not core.record_matches(rec, risk, text):
            continue
        shown += 1
        host = ev.get("client_name", ev.get("hostname", ev.get("attacker_ip", "LOCAL")))
        print(f"{ev.get('timestamp', 'N/A'):<20} | {str(host):<18} | {ev.get('event_type', 'N/A'):<22} | "
              f"{ev.get('risk', 'INFO'):<20} | {STATUS_TEXT[rec['status']]:<8} | {describe(ev)}")
    print("=" * 120)
    print(f"Показано записей: {shown} из {len(records)}\n")


# ---------------------------------------------------------------- очередь

def ask_hash_ok(h: str) -> bool:
    if core.validate_sha256(h):
        return True
    print(f"\033[91m[-] ОШИБКА: '{h}' не является корректным SHA-256 хэшем!\033[0m")
    print("    SHA-256 должен содержать ровно 64 шестнадцатеричных символа (0-9, a-f).")
    return False


def process_incident_queue():
    while True:
        event = core.pop_incident()
        if event is None:
            print("\n\033[92m[+] Все инциденты успешно разобраны! Очередь пуста.\033[0m\n")
            return
        remaining = core.queue_len()
        name = event.get("name", "N/A")
        pid = event.get("pid", 0)
        sha256 = event.get("sha256", "")
        kind = " (запущен ДО старта monitor.exe)" if event.get("pre_existing") else ""

        print("\n" + "=" * 75)
        print(f"  \033[91m[РАССМОТРЕНИЕ ИНЦИДЕНТА]\033[0m  Уровень риска: \033[91m{event.get('risk')}\033[0m{kind}")
        print(f"  Хост:        {event.get('client_name')}")
        print(f"  Программа:   \033[96m{name}\033[0m (PID: {pid})")
        print(f"  Путь:        {event.get('path', 'N/A')}")
        print(f"  Хэш SHA-256: {sha256}")
        print("-" * 75)
        print(f"  \033[93m>>> Осталось еще в очереди на рассмотрение: {remaining} шт. <<<\033[0m")
        print("-" * 75)
        print("    1 - Заблокировать навсегда и ЗАКРЫТЬ (kill + block)")
        print("    2 - Просто ЗАКРЫТЬ процесс сейчас (разово, без блокировки хэша)")
        print("    3 - Заблокировать в режиме НАДЗОРА (alert only, не закрывать)")
        print("    4 - РАЗРЕШИТЬ программу (добавить в белый список)")
        print("    5 - ПРОПУСТИТЬ этот инцидент")
        print("    6 - Выйти в главное меню")
        print("=" * 75)

        decision = input("Ваше решение (1-6) > ").strip()
        if decision == "1":
            core.apply_block(sha256, "kill", event)
            core.kill_incident_process(event)
            print(f"\033[92m[✓] {name}: директива закрытия отправлена, хэш заблокирован навсегда.\033[0m")
        elif decision == "2":
            core.kill_incident_process(event)
            print(f"\033[92m[✓] {name} (PID {pid}): директива закрытия отправлена на {event.get('client_name')}.\033[0m")
        elif decision == "3":
            core.apply_block(sha256, "alert", event)
            print(f"\033[92m[✓] Для {name} установлен режим надзора (alert).\033[0m")
        elif decision == "4":
            core.apply_allow(sha256, event)
            print(f"\033[92m[✓] Хэш {name} добавлен в доверенный список на всех хостах.\033[0m")
        elif decision == "5":
            print(f"[i] Инцидент с {name} пропущен.")
        elif decision == "6":
            core.return_incident(event)
            print("[*] Выход из разбора очереди...")
            return
        else:
            core.return_incident(event)
            print("[!] Неверный выбор, инцидент оставлен в очереди.")


# ---------------------------------------------------------------- команды

HELP = """
Директивы администратора:
  review                       - поочередный разбор накопившихся инцидентов
  list                         - активные хосты и статистика по ним
  stats                        - метрики сервера
  kill <PID> [HOST]            - завершить процесс (на одном хосте или на всех)
  block <HASH> [kill/alert]    - заблокировать хэш
  allow <HASH>                 - разрешить хэш
  remove <HASH>                - убрать хэш из обоих списков
  policy                       - показать сохранённую политику
  logs [RISK] [/текст]         - журнал; фильтр по риску и поиск, напр.: logs CRITICAL /notepad
  export <файл.csv|файл.json>  - выгрузить расшифрованный журнал
  help                         - эта справка
  exit                         - завершить работу консоли
"""


def cmd_list():
    hs = core.host_stats_snapshot()
    online = [e.hostname for e in core.list_endpoints()]
    print(f"\n[+] Активных узлов: {len(online)}")
    if not hs:
        print("  (ни один хост ещё не подключался)\n")
        return
    print(f"  {'ХОСТ':<22} {'IP':<16} {'СТАТУС':<9} {'СОБЫТИЙ':<8} {'ПОСЛ. АКТИВНОСТЬ':<20} ПРОТОКОЛ")
    for name, s in sorted(hs.items()):
        print(f"  {name:<22} {s.get('ip', '-'):<16} {s.get('status'):<9} {s.get('events', 0):<8} "
              f"{s.get('last_seen', '-'):<20} {s.get('version', '-')}")
    print()


def cmd_stats():
    s = core.stats
    print(f"\n  Время работы:            {core.uptime_str()}")
    print(f"  Событий всего:           {s['events_total']}  (за последнюю минуту: {core.events_last_minute()})")
    print(f"  Обнаружено сканирований: {s['scans_detected']}")
    print(f"  Директив закрытия:       {s['neutralized']}")
    print(f"  Инцидентов в очереди:    {core.queue_len()}")
    print(f"  Отброшено (флуд):        {s['dropped_events']}")
    print(f"  Отклонено подключений:   {s['rejected_clients']}")
    print(f"  Ошибок записи журнала:   {s['log_errors']}\n")


def cmd_policy():
    allowed, blocked = core.policy.snapshot()
    print(f"\n  Разрешено: {len(allowed)}")
    for h, i in allowed.items():
        print(f"    {h[:16]}...  {i.get('name', 'N/A')}")
    print(f"  Заблокировано: {len(blocked)}")
    for h, i in blocked.items():
        print(f"    {h[:16]}...  [{i['mode']}]  {i.get('name', 'N/A')}")
    print()


def cmd_logs(args):
    risk, text = None, None
    rest = " ".join(args)
    if "/" in rest:
        rest, text = rest.split("/", 1)
        text = text.strip() or None
    if rest.strip():
        risk = rest.strip().upper()
    view_decrypted_logs(risk, text)


def admin_control_panel():
    print(HELP)
    while True:
        try:
            q_count = core.queue_len()
            prompt = f"Admin [Инцидентов в очереди: {q_count}] > " if q_count else "Admin > "
            cmd = input(prompt).strip()

            if (not cmd and q_count) or cmd.lower() in ("review", "r"):
                process_incident_queue()
                continue
            if not cmd:
                continue

            parts = cmd.split()
            action = parts[0].lower()

            if action == "list":
                cmd_list()
            elif action == "stats":
                cmd_stats()
            elif action == "policy":
                cmd_policy()
            elif action == "help":
                print(HELP)
            elif action == "kill" and len(parts) > 1:
                if not parts[1].isdigit() or int(parts[1]) <= 4:
                    print("\033[91m[-] PID должен быть целым числом больше 4\033[0m")
                    continue
                host = parts[2] if len(parts) > 2 else None
                n = core.send_kill(int(parts[1]), host=host)
                with core.stats_lock:
                    core.stats["neutralized"] += 1
                print(f"[+] Директива на закрытие PID {parts[1]} отправлена на хостов: {n}")
            elif action == "block" and len(parts) > 1:
                h = parts[1].lower()
                if not ask_hash_ok(h):
                    continue
                mode = parts[2].lower() if len(parts) > 2 else "kill"
                if mode not in ("kill", "alert"):
                    print("\033[91m[-] Режим должен быть kill или alert\033[0m")
                    continue
                n = core.apply_block(h, mode)
                print(f"[+] Хэш {h[:16]}... заблокирован в режиме [{mode.upper()}] (отправлено хостам: {n})")
            elif action == "allow" and len(parts) > 1:
                h = parts[1].lower()
                if not ask_hash_ok(h):
                    continue
                n = core.apply_allow(h)
                print(f"[+] Хэш {h[:16]}... РАЗРЕШЕН (отправлено хостам: {n})")
            elif action == "remove" and len(parts) > 1:
                h = parts[1].lower()
                if not ask_hash_ok(h):
                    continue
                n = core.apply_remove(h)
                print(f"[+] Хэш {h[:16]}... удалён из политики (отправлено хостам: {n})")
            elif action == "logs":
                cmd_logs(parts[1:])
            elif action == "export" and len(parts) > 1:
                out = parts[1]
                n = export_records(core.read_log_records(), out)
                print(f"[+] Выгружено записей: {n} -> {os.path.abspath(out)}")
            elif action == "exit":
                print("[*] Завершение сессии администратора...")
                core.logger.info("Сервер остановлен администратором")
                sys.stdout.flush()
                os._exit(0)
            else:
                print("Неизвестная команда или не хватает аргументов. Введите help.")
        except (EOFError, KeyboardInterrupt):
            print("\n[*] Завершение работы...")
            sys.stdout.flush()
            os._exit(0)
        except Exception as e:
            print(f"[-] Ошибка: {e}")
            core.logger.exception("Ошибка в консоли администратора")


def main():
    try:
        core.init()
    except Exception as e:
        print(f"\033[91m[!] Не удалось инициализировать сервер: {e}\033[0m")
        sys.exit(1)

    if not core.password_is_set():
        first_run_password()
    try:
        if not authenticate_admin():
            sys.exit(1)
    except RuntimeError as e:
        print(f"\033[91m[!] {e}\033[0m")
        sys.exit(1)

    core.hooks["notify"] = on_notify
    core.hooks["incident"] = on_incident
    try:
        core.start_services()
    except RuntimeError as e:
        print(f"\033[91m[!] {e}\033[0m")
        sys.exit(1)
    time.sleep(0.3)
    admin_control_panel()


if __name__ == "__main__":
    main()
