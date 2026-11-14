"""
HIDS/Light-EDR - Система обнаружения вторжений для Windows
Точка входа: подсказка, какой компонент запускать.
"""


def print_menu():
    print("=" * 64)
    print("  HIDS / Light-EDR - Система обнаружения вторжений")
    print("=" * 64)
    print("\nКомпоненты:")
    print("  agent.py       - консольный сервер управления (CLI)")
    print("  agent_gui.py   - сервер управления с графическим интерфейсом")
    print("  read_logs.py   - проверка и просмотр зашифрованного журнала")
    print("  monitor.exe    - агент на защищаемом хосте Windows")
    print("\nЗапуск:")
    print("  python agent.py                  консольный сервер")
    print("  python agent_gui.py              графический сервер")
    print("  python read_logs.py --help       просмотр журнала, фильтры, экспорт")
    print("  monitor.exe [IP] [--interval МС] агент (нужен hids_secret.key)")
    print("\nПодробности: README.md")
    print("=" * 64)


if __name__ == "__main__":
    print_menu()
