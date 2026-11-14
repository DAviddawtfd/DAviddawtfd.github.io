"""Графическая консоль HIDS / Light-EDR (GUI). Логика сервера находится в hids_core.py."""
import os
import sys
import queue
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

import hids_core as core
from crypto_utils import export_records

gui_event_queue = queue.Queue()

core.hooks["incident"] = lambda ev, n: gui_event_queue.put({"type": "NEW_INCIDENT"})
core.hooks["log"] = lambda rec: gui_event_queue.put({"type": "LOG_ENTRY", "data": rec})
core.hooks["hosts"] = lambda: gui_event_queue.put({"type": "UPDATE_HOSTS"})
core.hooks["notify"] = lambda level, text: gui_event_queue.put({"type": "NOTIFY", "level": level, "text": text})


def create_btn(parent, text, bg, fg, hover_bg, cmd, font=("Segoe UI", 9, "bold"), padx=12, pady=6):
    btn = tk.Button(parent, text=text, font=font, bg=bg, fg=fg, activebackground=hover_bg,
                    activeforeground=fg, relief="flat", cursor="hand2", padx=padx, pady=pady, command=cmd)
    btn.bind("<Enter>", lambda e: btn.config(bg=hover_bg))
    btn.bind("<Leave>", lambda e: btn.config(bg=bg))
    return btn


def hash_is_valid_or_warn(h) -> bool:
    if core.validate_sha256(h):
        return True
    messagebox.showerror("Ошибка", f"Некорректный SHA-256 хэш: {h}\n\n"
                                   f"Нужно ровно 64 шестнадцатеричных символа (0-9, a-f).")
    return False


class LoginWindow(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.parent = parent
        self.setup_mode = not core.password_is_set()
        self.title("SOC Authentication Portal")
        self.geometry("450x380" if self.setup_mode else "450x320")
        self.configure(bg="#0a0e17")
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        self.attempts = 3

        card = tk.Frame(self, bg="#111827", highlightthickness=1, highlightbackground="#1f2937", padx=25, pady=25)
        card.place(relx=0.5, rely=0.5, anchor="center", width=390, height=330 if self.setup_mode else 270)

        tk.Label(card, text="🛡 EDR SECURITY ACCESS", font=("Segoe UI", 14, "bold"), fg="#06b6d4", bg="#111827").pack(
            pady=(0, 4))
        subtitle = "Первый запуск: создайте пароль администратора" if self.setup_mode \
            else "Авторизация администратора безопасности"
        tk.Label(card, text=subtitle, font=("Segoe UI", 8), fg="#64748b", bg="#111827").pack(pady=(0, 15))

        info = f"Новый пароль (минимум {core.PASSWORD_MIN_LEN} символов):" if self.setup_mode \
            else f"Мастер-пароль доступа (Осталось: {self.attempts}):"
        self.lbl_info = tk.Label(card, text=info, font=("Segoe UI", 9), fg="#94a3b8", bg="#111827")
        self.lbl_info.pack(anchor="w")

        self.entry_pwd = self._entry(card)
        self.entry_pwd.focus()
        self.entry_pwd2 = None
        if self.setup_mode:
            tk.Label(card, text="Повторите пароль:", font=("Segoe UI", 9), fg="#94a3b8", bg="#111827").pack(anchor="w")
            self.entry_pwd2 = self._entry(card)

        btn_text = "СОЗДАТЬ ПАРОЛЬ И ВОЙТИ" if self.setup_mode else "ВОЙТИ В СИСТЕМУ"
        create_btn(card, btn_text, "#0284c7", "#ffffff", "#0369a1", self.check_password,
                   font=("Segoe UI", 10, "bold"), pady=8).pack(fill="x")

    def _entry(self, parent):
        e = tk.Entry(parent, show="●", font=("Consolas", 12), bg="#0b0f19", fg="#f8fafc",
                     insertbackground="#06b6d4", relief="flat", highlightthickness=1, highlightbackground="#334155")
        e.pack(fill="x", pady=(6, 15), ipady=4)
        e.bind("<Return>", lambda ev: self.check_password())
        return e

    def check_password(self):
        entered = self.entry_pwd.get()
        if self.setup_mode:
            if len(entered) < core.PASSWORD_MIN_LEN:
                self.lbl_info.config(text=f"Слишком короткий! Минимум {core.PASSWORD_MIN_LEN} символов:", fg="#f43f5e")
                return
            if entered != self.entry_pwd2.get():
                self.lbl_info.config(text="Пароли не совпадают! Введите снова:", fg="#f43f5e")
                self.entry_pwd2.delete(0, tk.END)
                return
            core.set_admin_password(entered)
            core.logger.info("Создан пароль администратора (GUI)")
            self.success()
            return

        try:
            ok = core.verify_admin_password(entered)
        except RuntimeError as e:
            messagebox.showerror("Ошибка", str(e))
            sys.exit(1)
        if ok:
            core.logger.info("Успешный вход администратора (GUI)")
            self.success()
            return
        core.logger.warning("Неверный пароль администратора (GUI)")
        self.attempts -= 1
        if self.attempts <= 0:
            messagebox.showerror("Доступ закрыт", "Превышено число попыток.")
            sys.exit(0)
        self.lbl_info.config(text=f"Неверный пароль! Осталось: {self.attempts}", fg="#f43f5e")
        self.entry_pwd.delete(0, tk.END)

    def success(self):
        self.destroy()
        self.parent.on_login()

    def on_close(self):
        sys.exit(0)


class SOCDashboard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.withdraw()
        self.title("Центральная консоль мониторинга и реагирования — Enterprise EDR / HIDS 2.0")
        self.geometry("1200x800")
        self.minsize(1080, 700)
        self.configure(bg="#0a0e17")

        self.current_incident = None
        self.log_rows = []

        self.setup_ui()
        self.login_dialog = LoginWindow(self)

    def on_login(self):
        try:
            core.start_services()
        except RuntimeError as e:
            messagebox.showerror("Ошибка запуска", str(e))
            sys.exit(1)
        self.deiconify()
        self.refresh_blocked_table()
        self.refresh_allowed_table()
        self.load_existing_log()
        self.after(100, self.poll_gui_events)
        self.after(1000, self.update_status_bar)

    # ------------------------------------------------------------ разметка

    def setup_ui(self):
        header = tk.Frame(self, bg="#111827", height=50, highlightthickness=1, highlightbackground="#1f2937")
        header.pack(fill="x", side="top")

        left_hdr = tk.Frame(header, bg="#111827")
        left_hdr.pack(side="left", padx=16, pady=8)
        tk.Label(left_hdr, text="🛡 EDR SECURITY CENTER", font=("Segoe UI", 13, "bold"), fg="#06b6d4",
                 bg="#111827").pack(side="left")
        tk.Label(left_hdr, text=" | ПАНЕЛЬ УПРАВЛЕНИЯ", font=("Segoe UI", 9, "bold"), fg="#64748b", bg="#111827").pack(
            side="left", padx=6)

        right_hdr = tk.Frame(header, bg="#111827")
        right_hdr.pack(side="right", padx=16)
        tk.Label(right_hdr, text="● СЕРВЕР АКТИВЕН", font=("Segoe UI", 9, "bold"), fg="#10b981", bg="#111827").pack(
            side="left", padx=10)

        kpi_bar = tk.Frame(self, bg="#0a0e17")
        kpi_bar.pack(fill="x", padx=16, pady=(10, 8))

        self.card_hosts = self.create_kpi_card(kpi_bar, "ХОСТОВ ОНЛАЙН", "0", "#10b981")
        self.card_queue = self.create_kpi_card(kpi_bar, "НА ПРОВЕРКЕ", "0", "#f59e0b")
        self.card_blocked = self.create_kpi_card(kpi_bar, "ЗАБЛОКИРОВАНО", "0", "#ef4444")
        self.card_allowed = self.create_kpi_card(kpi_bar, "РАЗРЕШЕНО", "0", "#38bdf8")
        self.card_rate = self.create_kpi_card(kpi_bar, "СОБЫТИЙ / МИН", "0", "#a78bfa")

        self.status_bar = tk.Label(self, text="", font=("Segoe UI", 8), fg="#64748b", bg="#0a0e17", anchor="w")
        self.status_bar.pack(fill="x", side="bottom", padx=18, pady=(0, 4))

        tabs_container = tk.Frame(self, bg="#0a0e17")
        tabs_container.pack(fill="both", expand=True, padx=16, pady=(0, 6))

        self.style_notebook()
        self.notebook = ttk.Notebook(tabs_container)
        self.notebook.pack(fill="both", expand=True)

        self.tab_triage = tk.Frame(self.notebook, bg="#0a0e17")
        self.tab_blocked = tk.Frame(self.notebook, bg="#0a0e17")
        self.tab_allowed = tk.Frame(self.notebook, bg="#0a0e17")
        self.tab_log = tk.Frame(self.notebook, bg="#0a0e17")
        self.tab_hosts = tk.Frame(self.notebook, bg="#0a0e17")

        self.notebook.add(self.tab_triage, text=" 🔍  На проверке (Triage Queue) ")
        self.notebook.add(self.tab_blocked, text=" 🚫  Заблокированные программы ")
        self.notebook.add(self.tab_allowed, text=" ✅  Разрешенные программы ")
        self.notebook.add(self.tab_log, text=" 📜  Журнал аудита ")
        self.notebook.add(self.tab_hosts, text=" 💻  Защищаемые хосты ")

        self.setup_triage_tab()
        self.setup_blocked_tab()
        self.setup_allowed_tab()
        self.setup_log_tab()
        self.setup_hosts_tab()

    def style_notebook(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background="#0a0e17", borderwidth=0)
        style.configure("TNotebook.Tab", background="#111827", foreground="#94a3b8", font=("Segoe UI", 9, "bold"),
                        padding=[14, 8])
        style.map("TNotebook.Tab", background=[("selected", "#0284c7")], foreground=[("selected", "#ffffff")])

        style.configure("Treeview", background="#0b0f19", foreground="#f8fafc", fieldbackground="#0b0f19",
                        font=("Segoe UI", 9), rowheight=28, borderwidth=0)
        style.map("Treeview", background=[("selected", "#0369a1")])
        style.configure("Treeview.Heading", background="#1e293b", foreground="#38bdf8", font=("Segoe UI", 9, "bold"),
                        relief="flat", padding=[8, 6])

    def create_kpi_card(self, parent, title, value, val_color):
        card = tk.Frame(parent, bg="#111827", highlightthickness=1, highlightbackground="#1f2937", padx=16, pady=8)
        card.pack(side="left", fill="both", expand=True, padx=4)
        tk.Label(card, text=title, font=("Segoe UI", 8, "bold"), fg="#64748b", bg="#111827").pack(anchor="w")
        val_lbl = tk.Label(card, text=value, font=("Segoe UI", 15, "bold"), fg=val_color, bg="#111827")
        val_lbl.pack(anchor="w", pady=(2, 0))
        return val_lbl

    def setup_triage_tab(self):
        self.hero_card = tk.Frame(self.tab_triage, bg="#111827", highlightthickness=2, highlightbackground="#38bdf8",
                                  padx=20, pady=16)
        self.hero_card.pack(fill="x", pady=10)

        card_top = tk.Frame(self.hero_card, bg="#111827")
        card_top.pack(fill="x", pady=(0, 10))

        tk.Label(card_top, text="ФАЙЛ, НАХОДЯЩИЙСЯ НА ПРОВЕРКЕ ПРЯМО СЕЙЧАС", font=("Segoe UI", 10, "bold"),
                 fg="#94a3b8", bg="#111827").pack(side="left")
        self.badge_status = tk.Label(card_top, text="ОЖИДАНИЕ УГРОЗ", font=("Segoe UI", 9, "bold"), fg="#10b981",
                                     bg="#064e3b", padx=10, pady=2)
        self.badge_status.pack(side="right")

        info_box = tk.Frame(self.hero_card, bg="#111827")
        info_box.pack(fill="x")

        self.val_proc = self.create_info_row(info_box, "Процесс (PID):", 0)
        self.val_host = self.create_info_row(info_box, "Компьютер (Хост):", 1)
        self.val_path = self.create_info_row(info_box, "Путь на диске:", 2)

        tk.Label(info_box, text="Хэш SHA-256:", font=("Segoe UI", 9, "bold"), fg="#64748b", bg="#111827", width=18,
                 anchor="w").grid(row=3, column=0, sticky="w", pady=3)
        h_frame = tk.Frame(info_box, bg="#111827")
        h_frame.grid(row=3, column=1, sticky="w", pady=3)

        self.val_hash = tk.Label(h_frame, text="-", font=("Consolas", 10, "bold"), fg="#38bdf8", bg="#111827")
        self.val_hash.pack(side="left")

        self.btn_copy = create_btn(h_frame, "📋 Копировать", "#1f2937", "#94a3b8", "#334155", self.copy_hash,
                                   font=("Segoe UI", 8, "bold"), padx=8, pady=1)
        self.btn_copy.pack(side="left", padx=10)

        self.lbl_triage_queue_counter = tk.Label(self.hero_card, text="Очередь инцидентов пуста. Все файлы проверены.",
                                                 font=("Segoe UI", 9, "bold"), fg="#10b981", bg="#111827")
        self.lbl_triage_queue_counter.pack(anchor="w", pady=(12, 10))

        action_bar = tk.Frame(self.hero_card, bg="#111827")
        action_bar.pack(fill="x")

        self.btn_kill_block = create_btn(action_bar, "✖ ПОЛНАЯ БЛОКИРОВКА (Закрыть и заблокировать)", "#b91c1c",
                                         "#ffffff", "#dc2626", self.triage_kill_block)
        self.btn_kill_block.pack(side="left", padx=(0, 6))

        self.btn_alert_only = create_btn(action_bar, "👁 ТОЛЬКО УВЕДОМЛЕНИЕ (Оставить работать под надзором)", "#b45309",
                                         "#ffffff", "#d97706", self.triage_alert_only)
        self.btn_alert_only.pack(side="left", padx=6)

        self.btn_allow = create_btn(action_bar, "✔ РАЗРЕШИТЬ (Внести в белый список)", "#15803d", "#ffffff", "#16a34a",
                                    self.triage_allow)
        self.btn_allow.pack(side="left", padx=6)

        self.btn_skip = create_btn(action_bar, "↷ Пропустить", "#334155", "#cbd5e1", "#475569", self.triage_skip)
        self.btn_skip.pack(side="left", padx=6)

        self.toggle_triage_buttons(False)

        queue_preview_frame = tk.Frame(self.tab_triage, bg="#111827", highlightthickness=1,
                                       highlightbackground="#1f2937", padx=14, pady=10)
        queue_preview_frame.pack(fill="both", expand=True)

        tk.Label(queue_preview_frame, text="ОЖИДАЮТ ПРОВЕРКИ В ОЧЕРЕДИ", font=("Segoe UI", 9, "bold"), fg="#64748b",
                 bg="#111827").pack(anchor="w", pady=(0, 6))

        q_cols = ("host", "proc", "pid", "risk", "path")
        self.tree_queue = ttk.Treeview(queue_preview_frame, columns=q_cols, show="headings", height=6)
        self.tree_queue.heading("host", text="ХОСТ")
        self.tree_queue.heading("proc", text="ПРОГРАММА")
        self.tree_queue.heading("pid", text="PID")
        self.tree_queue.heading("risk", text="УРОВЕНЬ РИСКА")
        self.tree_queue.heading("path", text="ПУТЬ ФАЙЛА")

        self.tree_queue.column("host", width=140, anchor="center")
        self.tree_queue.column("proc", width=160)
        self.tree_queue.column("pid", width=80, anchor="center")
        self.tree_queue.column("risk", width=120, anchor="center")
        self.tree_queue.column("path", width=550)
        self.tree_queue.pack(fill="both", expand=True)

    def setup_blocked_tab(self):
        container = tk.Frame(self.tab_blocked, bg="#111827", highlightthickness=1, highlightbackground="#1f2937",
                             padx=14, pady=12)
        container.pack(fill="both", expand=True, pady=10)

        header_box = tk.Frame(container, bg="#111827")
        header_box.pack(fill="x", pady=(0, 10))

        tk.Label(header_box, text="РЕЕСТР ЗАБЛОКИРОВАННЫХ ПРОГРАММ", font=("Segoe UI", 11, "bold"), fg="#ef4444",
                 bg="#111827").pack(side="left")
        tk.Label(header_box, text="Выберите программу в таблице для смены режима или разблокировки",
                 font=("Segoe UI", 9), fg="#64748b", bg="#111827").pack(side="right")

        b_cols = ("name", "mode", "sha256", "path", "host", "time")
        self.tree_blocked = ttk.Treeview(container, columns=b_cols, show="headings", selectmode="browse")
        self.tree_blocked.heading("name", text="ПРОГРАММА")
        self.tree_blocked.heading("mode", text="ТЕКУЩИЙ РЕЖИМ")
        self.tree_blocked.heading("sha256", text="ХЭШ SHA-256")
        self.tree_blocked.heading("path", text="ПУТЬ")
        self.tree_blocked.heading("host", text="ИСТОЧНИК")
        self.tree_blocked.heading("time", text="ВРЕМЯ БЛОКИРОВКИ")

        self.tree_blocked.column("name", width=150)
        self.tree_blocked.column("mode", width=180, anchor="center")
        self.tree_blocked.column("sha256", width=220)
        self.tree_blocked.column("path", width=300)
        self.tree_blocked.column("host", width=120, anchor="center")
        self.tree_blocked.column("time", width=130, anchor="center")

        self.tree_blocked.pack(fill="both", expand=True)

        btn_ctrl = tk.Frame(container, bg="#111827")
        btn_ctrl.pack(fill="x", pady=(10, 0))

        create_btn(btn_ctrl, "🔄 Сменить режим (Полная блокировка ⇄ Только уведомление)", "#0284c7", "#ffffff",
                   "#0369a1", self.toggle_blocked_mode).pack(side="left", padx=4)
        create_btn(btn_ctrl, "✔ Разрешить выбранную (Перенести в 'Разрешенные')", "#15803d", "#ffffff", "#16a34a",
                   self.move_blocked_to_allowed).pack(side="left", padx=4)
        create_btn(btn_ctrl, "🗑 Удалить из черного списка", "#475569", "#ffffff", "#334155",
                   self.delete_blocked_entry).pack(side="left", padx=4)

    def setup_allowed_tab(self):
        container = tk.Frame(self.tab_allowed, bg="#111827", highlightthickness=1, highlightbackground="#1f2937",
                             padx=14, pady=12)
        container.pack(fill="both", expand=True, pady=10)

        header_box = tk.Frame(container, bg="#111827")
        header_box.pack(fill="x", pady=(0, 10))

        tk.Label(header_box, text="РЕЕСТР РАЗРЕШЕННЫХ ПРОГРАММ (БЕЛЫЙ СПИСОК)", font=("Segoe UI", 11, "bold"),
                 fg="#10b981", bg="#111827").pack(side="left")
        tk.Label(header_box, text="Доверенные бинарные файлы, запуск которых не вызывает тревогу", font=("Segoe UI", 9),
                 fg="#64748b", bg="#111827").pack(side="right")

        a_cols = ("name", "sha256", "path", "host", "time")
        self.tree_allowed = ttk.Treeview(container, columns=a_cols, show="headings", selectmode="browse")
        self.tree_allowed.heading("name", text="ПРОГРАММА")
        self.tree_allowed.heading("sha256", text="ХЭШ SHA-256")
        self.tree_allowed.heading("path", text="ПУТЬ")
        self.tree_allowed.heading("host", text="ИСТОЧНИК")
        self.tree_allowed.heading("time", text="ВРЕМЯ ДОБАВЛЕНИЯ")

        self.tree_allowed.column("name", width=180)
        self.tree_allowed.column("sha256", width=250)
        self.tree_allowed.column("path", width=350)
        self.tree_allowed.column("host", width=130, anchor="center")
        self.tree_allowed.column("time", width=140, anchor="center")

        self.tree_allowed.pack(fill="both", expand=True)

        btn_ctrl = tk.Frame(container, bg="#111827")
        btn_ctrl.pack(fill="x", pady=(10, 0))

        create_btn(btn_ctrl, "🚫 Заблокировать выбранную (Перенести в 'Заблокированные')", "#b91c1c", "#ffffff",
                   "#dc2626", self.move_allowed_to_blocked).pack(side="left", padx=4)
        create_btn(btn_ctrl, "🗑 Отозвать доверие (Удалить)", "#475569", "#ffffff", "#334155",
                   self.delete_allowed_entry).pack(side="left", padx=4)

    def setup_log_tab(self):
        container = tk.Frame(self.tab_log, bg="#111827", highlightthickness=1, highlightbackground="#1f2937", padx=10,
                             pady=10)
        container.pack(fill="both", expand=True, pady=10)

        filter_bar = tk.Frame(container, bg="#111827")
        filter_bar.pack(fill="x", pady=(0, 8))
        tk.Label(filter_bar, text="Риск:", font=("Segoe UI", 9, "bold"), fg="#94a3b8", bg="#111827").pack(side="left")
        self.log_risk = ttk.Combobox(filter_bar, state="readonly", width=22,
                                     values=["ВСЕ", "CRITICAL", "HIGH", "MEDIUM", "BLOCKED_TERMINATED",
                                             "BLOCKED_ALERT_ONLY", "INFO"])
        self.log_risk.current(0)
        self.log_risk.pack(side="left", padx=(4, 12))
        self.log_risk.bind("<<ComboboxSelected>>", lambda e: self.render_log())

        tk.Label(filter_bar, text="Поиск:", font=("Segoe UI", 9, "bold"), fg="#94a3b8", bg="#111827").pack(side="left")
        self.log_search = tk.Entry(filter_bar, font=("Consolas", 10), bg="#0b0f19", fg="#f8fafc",
                                   insertbackground="#06b6d4", relief="flat", width=40)
        self.log_search.pack(side="left", padx=4, ipady=3)
        self.log_search.bind("<KeyRelease>", lambda e: self.render_log())

        create_btn(filter_bar, "💾 Экспорт (CSV/JSON)", "#0284c7", "#ffffff", "#0369a1", self.export_log,
                   pady=3).pack(side="right", padx=4)
        create_btn(filter_bar, "🔐 Проверить целостность", "#334155", "#ffffff", "#475569", self.verify_log,
                   pady=3).pack(side="right", padx=4)

        table = tk.Frame(container, bg="#111827")
        table.pack(fill="both", expand=True)
        cols = ("time", "host", "event", "risk", "details")
        self.tree_log = ttk.Treeview(table, columns=cols, show="headings", selectmode="browse")
        self.tree_log.heading("time", text="ВРЕМЯ")
        self.tree_log.heading("host", text="ИСТОЧНИК")
        self.tree_log.heading("event", text="СОБЫТИЕ")
        self.tree_log.heading("risk", text="СТАТУС / РИСК")
        self.tree_log.heading("details", text="ДЕТАЛИ ИНЦИДЕНТА")

        self.tree_log.column("time", width=140, anchor="center")
        self.tree_log.column("host", width=140, anchor="center")
        self.tree_log.column("event", width=170, anchor="center")
        self.tree_log.column("risk", width=140, anchor="center")
        self.tree_log.column("details", width=530)

        sb = ttk.Scrollbar(table, orient="vertical", command=self.tree_log.yview)
        self.tree_log.configure(yscrollcommand=sb.set)
        self.tree_log.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    def setup_hosts_tab(self):
        container = tk.Frame(self.tab_hosts, bg="#111827", highlightthickness=1, highlightbackground="#1f2937", padx=10,
                             pady=10)
        container.pack(fill="both", expand=True, pady=10)

        cols = ("name", "ip", "status", "events", "last", "since", "ver")
        self.tree_hosts = ttk.Treeview(container, columns=cols, show="headings")
        for col, text, width in (("name", "СЕТЕВОЕ ИМЯ ХОСТА (HOSTNAME)", 230), ("ip", "IP", 130),
                                 ("status", "СТАТУС МОНИТОРИНГА", 160), ("events", "СОБЫТИЙ", 90),
                                 ("last", "ПОСЛЕДНЯЯ АКТИВНОСТЬ", 160), ("since", "ПОДКЛЮЧЁН С", 160),
                                 ("ver", "ПРОТОКОЛ", 90)):
            self.tree_hosts.heading(col, text=text)
            self.tree_hosts.column(col, width=width, anchor="w" if col == "name" else "center")
        self.tree_hosts.tag_configure("offline", foreground="#64748b")
        self.tree_hosts.pack(fill="both", expand=True)

    def create_info_row(self, parent, title, row_idx):
        tk.Label(parent, text=title, font=("Segoe UI", 9, "bold"), fg="#64748b", bg="#111827", width=18,
                 anchor="w").grid(row=row_idx, column=0, sticky="w", pady=3)
        val = tk.Label(parent, text="-", font=("Segoe UI", 9), fg="#f8fafc", bg="#111827", anchor="w")
        val.grid(row=row_idx, column=1, sticky="w", pady=3)
        return val

    # ------------------------------------------------------------ очередь инцидентов

    def toggle_triage_buttons(self, state):
        s = "normal" if state else "disabled"
        for btn in (self.btn_kill_block, self.btn_alert_only, self.btn_allow, self.btn_skip):
            btn.config(state=s)

    def copy_hash(self):
        h = self.val_hash.cget("text")
        if h and h != "-":
            self.clipboard_clear()
            self.clipboard_append(h)
            self.update()
            self.btn_copy.config(text="✓ Скопировано", fg="#10b981")
            self.after(1400, lambda: self.btn_copy.config(text="📋 Копировать", fg="#94a3b8"))

    def load_next_incident(self):
        ev = core.pop_incident()
        self.current_incident = ev
        if ev is None:
            self.val_proc.config(text="-")
            self.val_host.config(text="-")
            self.val_path.config(text="-")
            self.val_hash.config(text="-")
            self.badge_status.config(text="ОЧЕРЕДЬ ЧИСТА", fg="#10b981", bg="#064e3b")
            self.hero_card.config(highlightbackground="#1f2937")
            self.lbl_triage_queue_counter.config(
                text="Все инциденты успешно проверены и распределены по категориям.", fg="#10b981")
            self.card_queue.config(text="0", fg="#10b981")
            self.toggle_triage_buttons(False)
            self.update_queue_preview()
            return

        remaining = core.queue_len()
        self.val_host.config(text=ev.get("client_name", ev.get("hostname", "UNKNOWN")))
        self.val_proc.config(text=f"{ev.get('name', 'N/A')}  (PID: {ev.get('pid', 0)})")
        self.val_path.config(text=ev.get("path", "N/A"))
        self.val_hash.config(text=ev.get("sha256", "N/A"))

        r = ev.get("risk", "HIGH")
        prefix = "ЗАПУЩЕН ДО МОНИТОРА" if ev.get("pre_existing") else "НОВЫЙ ФАЙЛ"
        if r == "CRITICAL":
            self.badge_status.config(text=f"{prefix}: CRITICAL RISK", fg="#ffffff", bg="#e11d48")
            self.hero_card.config(highlightbackground="#e11d48")
        else:
            self.badge_status.config(text=f"{prefix}: {r}", fg="#ffffff", bg="#d97706")
            self.hero_card.config(highlightbackground="#38bdf8")

        self.update_queue_counter(remaining)
        self.toggle_triage_buttons(True)
        self.update_queue_preview()

    def update_queue_counter(self, remaining):
        self.lbl_triage_queue_counter.config(
            text=f"⚡ Требуется решение администратора | В очереди ожидает еще: {remaining} шт.", fg="#f59e0b")
        self.card_queue.config(text=str(remaining + 1), fg="#f59e0b")

    def update_queue_preview(self):
        for item in self.tree_queue.get_children():
            self.tree_queue.delete(item)
        for ev in core.queue_snapshot(8):
            self.tree_queue.insert("", "end", values=(
                ev.get("client_name", "HOST"),
                ev.get("name", "N/A"),
                ev.get("pid", 0),
                ev.get("risk", "HIGH"),
                ev.get("path", "N/A")
            ))

    def _current_hash(self):
        if not self.current_incident:
            return None
        h = self.current_incident.get("sha256")
        return h if hash_is_valid_or_warn(h) else None

    def triage_kill_block(self):
        h = self._current_hash()
        if not h:
            return
        core.apply_block(h, "kill", self.current_incident)
        core.kill_incident_process(self.current_incident)
        self.after_policy_change()
        self.load_next_incident()

    def triage_alert_only(self):
        h = self._current_hash()
        if not h:
            return
        core.apply_block(h, "alert", self.current_incident)
        self.after_policy_change()
        self.load_next_incident()

    def triage_allow(self):
        h = self._current_hash()
        if not h:
            return
        core.apply_allow(h, self.current_incident)
        self.after_policy_change()
        self.load_next_incident()

    def triage_skip(self):
        self.load_next_incident()

    # ------------------------------------------------------------ реестры

    def after_policy_change(self):
        self.refresh_blocked_table()
        self.refresh_allowed_table()

    def refresh_blocked_table(self):
        for item in self.tree_blocked.get_children():
            self.tree_blocked.delete(item)
        _, blocked = core.policy.snapshot()
        for h, info in blocked.items():
            mode_desc = "🔴 Полная блокировка (Kill)" if info["mode"] == "kill" else "🟡 Только уведомление (Alert)"
            self.tree_blocked.insert("", "end", iid=h, values=(
                info.get("name", "N/A"), mode_desc, h, info.get("path", "N/A"),
                info.get("host", "N/A"), info.get("time", "-")))
        self.card_blocked.config(text=str(len(blocked)))

    def refresh_allowed_table(self):
        for item in self.tree_allowed.get_children():
            self.tree_allowed.delete(item)
        allowed, _ = core.policy.snapshot()
        for h, info in allowed.items():
            self.tree_allowed.insert("", "end", iid=h, values=(
                info.get("name", "N/A"), h, info.get("path", "N/A"),
                info.get("host", "N/A"), info.get("time", "-")))
        self.card_allowed.config(text=str(len(allowed)))

    def _selected(self, tree, message=None):
        selected = tree.selection()
        if not selected:
            if message:
                messagebox.showinfo("Выбор", message)
            return None
        h = selected[0]
        return h if hash_is_valid_or_warn(h) else None

    def toggle_blocked_mode(self):
        h = self._selected(self.tree_blocked, "Выберите программу в таблице заблокированных.")
        if not h:
            return
        _, blocked = core.policy.snapshot()
        if h in blocked:
            new_mode = "alert" if blocked[h]["mode"] == "kill" else "kill"
            core.apply_block(h, new_mode)
            self.after_policy_change()

    def move_blocked_to_allowed(self):
        h = self._selected(self.tree_blocked, "Выберите программу в таблице заблокированных.")
        if h:
            core.apply_allow(h)
            self.after_policy_change()

    def delete_blocked_entry(self):
        h = self._selected(self.tree_blocked, "Выберите программу в таблице заблокированных.")
        if h:
            core.apply_remove(h)
            self.after_policy_change()

    def move_allowed_to_blocked(self):
        h = self._selected(self.tree_allowed, "Выберите программу в таблице разрешенных.")
        if h:
            core.apply_block(h, "kill")
            self.after_policy_change()

    def delete_allowed_entry(self):
        h = self._selected(self.tree_allowed, "Выберите программу в таблице разрешенных.")
        if h:
            core.apply_remove(h)
            self.after_policy_change()

    # ------------------------------------------------------------ события

    def poll_gui_events(self):
        processed = 0
        while processed < 500:
            try:
                item = gui_event_queue.get_nowait()
            except queue.Empty:
                break
            processed += 1
            t = item.get("type")
            if t == "NEW_INCIDENT":
                if not self.current_incident:
                    self.load_next_incident()
                else:
                    self.update_queue_counter(core.queue_len())
                    self.update_queue_preview()
            elif t == "UPDATE_HOSTS":
                self.update_hosts_table()
            elif t == "LOG_ENTRY":
                self.add_log_row(item.get("data"))
            elif t == "NOTIFY":
                self.status_bar.config(text=f"[{item['level'].upper()}] {item['text']}",
                                       fg="#f59e0b" if item["level"] in ("warn", "error", "alert") else "#64748b")
        self.after(100, self.poll_gui_events)

    def update_status_bar(self):
        self.card_rate.config(text=str(core.events_last_minute()))
        self.update_hosts_table()
        self.after(5000, self.update_status_bar)

    def update_hosts_table(self):
        for item in self.tree_hosts.get_children():
            self.tree_hosts.delete(item)
        hs = core.host_stats_snapshot()
        online = 0
        for name, s in sorted(hs.items()):
            is_online = s.get("status") == "ONLINE"
            online += is_online
            self.tree_hosts.insert("", "end", tags=() if is_online else ("offline",), values=(
                name, s.get("ip", "-"), "🟢 ПОД ЗАЩИТОЙ" if is_online else "⚪ ОТКЛЮЧЁН",
                s.get("events", 0), s.get("last_seen", "-"), s.get("connected_at", "-"), s.get("version", "-")))
        self.card_hosts.config(text=str(online))

    # ------------------------------------------------------------ журнал

    @staticmethod
    def log_values(ev):
        host = ev.get("client_name", ev.get("hostname", ev.get("attacker_ip", "LOCAL")))
        det = ev.get("name") or ev.get("frequency") or ev.get("archived_file") or str(ev.get("sha256", "N/A"))[:16]
        if ev.get("path"):
            det = f"{det} | {ev['path']}"
        return ev.get("timestamp", "-"), host, ev.get("event_type", "INFO"), ev.get("risk", "INFO"), det

    def load_existing_log(self):
        try:
            records = core.read_log_records()
        except Exception as e:
            messagebox.showerror("Журнал", f"Не удалось прочитать журнал: {e}")
            return
        self.log_rows = [r["event"] for r in records if r["event"]][-2000:]
        self.render_log()

    def _passes_filter(self, ev):
        risk = self.log_risk.get()
        rec = {"event": ev}
        return core.record_matches(rec, None if risk == "ВСЕ" else risk, self.log_search.get().strip() or None)

    def render_log(self):
        for item in self.tree_log.get_children():
            self.tree_log.delete(item)
        for ev in reversed(self.log_rows):
            if self._passes_filter(ev):
                self.tree_log.insert("", "end", values=self.log_values(ev))

    def add_log_row(self, ev):
        if not ev:
            return
        self.log_rows.append(ev)
        if len(self.log_rows) > 2000:
            self.log_rows = self.log_rows[-2000:]
            self.render_log()
            return
        if self._passes_filter(ev):
            self.tree_log.insert("", 0, values=self.log_values(ev))

    def export_log(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                                            filetypes=[("CSV", "*.csv"), ("JSON", "*.json")],
                                            initialfile="hids_events.csv")
        if not path:
            return
        try:
            n = export_records(core.read_log_records(), path)
            messagebox.showinfo("Экспорт", f"Выгружено записей: {n}\n{path}")
        except Exception as e:
            messagebox.showerror("Экспорт", f"Ошибка экспорта: {e}")

    def verify_log(self):
        records = core.read_log_records()
        bad = [r for r in records if r["status"] != "OK"]
        if not records:
            messagebox.showinfo("Целостность", "Журнал пуст.")
        elif not bad:
            messagebox.showinfo("Целостность", f"Все {len(records)} записей целы, цепочка prev_hash не нарушена.")
        else:
            lines = "\n".join(f"#{r['index']}: {r['status']}" for r in bad[:15])
            messagebox.showwarning("Целостность", f"Нарушений: {len(bad)} из {len(records)}\n\n{lines}")


if __name__ == "__main__":
    try:
        core.init()
    except Exception as e:
        print(f"[!] Не удалось инициализировать сервер: {e}")
        sys.exit(1)
    app = SOCDashboard()
    app.mainloop()
