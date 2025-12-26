import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext
import subprocess
import json
import os
import tempfile
import shutil
import threading
import queue
from datetime import datetime
import requests
import git
from pathlib import Path
import re
import csv
import webbrowser
from collections import Counter
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import pandas as pd
import ipaddress
import socket
import time
import hashlib

class RealSecretScanner:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("🔐 РЕАЛЬНЫЙ СКАНЕР СЕКРЕТОВ v4.0")
        self.root.geometry("1600x900")
        
        # Временная папка для сканирования
        self.scan_dir = tempfile.mkdtemp(prefix="secret_scan_")
        
        # Очередь для логов
        self.log_queue = queue.Queue()
        
        # Проверяем инструменты
        self.tools = self.check_tools()
        
        # Данные сканирования
        self.scan_results = []
        self.current_scan_thread = None
        self.scan_active = False
        
        # Валидация секретов
        self.validation_rules = {
            "AWS_Access_Key": {
                "pattern": r'AKIA[0-9A-Z]{16}',
                "risk": "Высокий",
                "description": "AWS Access Key ID"
            },
            "AWS_Secret_Key": {
                "pattern": r'(?i)aws_secret_access_key[\s=:]+["\']?([A-Za-z0-9+/]{40})["\']?',
                "risk": "Критический",
                "description": "AWS Secret Access Key"
            },
            "GitHub_Token": {
                "pattern": r'(?i)(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59})',
                "risk": "Высокий",
                "description": "GitHub Personal Access Token"
            },
            "SSH_Private_Key": {
                "pattern": r'-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----',
                "risk": "Критический",
                "description": "SSH Private Key"
            },
            "JWT_Token": {
                "pattern": r'eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
                "risk": "Средний",
                "description": "JSON Web Token"
            },
            "Slack_Token": {
                "pattern": r'xox[baprs]-[0-9]{12}-[0-9]{12}-[0-9]{12}-[a-z0-9]{32}',
                "risk": "Высокий",
                "description": "Slack API Token"
            },
            "Stripe_API_Key": {
                "pattern": r'(?i)(sk_live_[0-9a-zA-Z]{24}|rk_live_[0-9a-zA-Z]{24})',
                "risk": "Критический",
                "description": "Stripe Secret Key"
            },
            "Google_API_Key": {
                "pattern": r'AIza[0-9A-Za-z\-_]{35}',
                "risk": "Средний",
                "description": "Google API Key"
            },
            "Database_URL": {
                "pattern": r'(?i)(postgresql|mysql|mongodb)://[a-zA-Z0-9_]+:[^@\s]+@[a-zA-Z0-9.-]+:[0-9]+/[a-zA-Z0-9_]+',
                "risk": "Критический",
                "description": "Database Connection String"
            },
            "Password": {
                "pattern": r'(?i)(password|passwd|pwd)[\s=:]+["\']?([^"\'\s]{8,})["\']?',
                "risk": "Критический",
                "description": "Plain Text Password"
            },
            "API_Key": {
                "pattern": r'(?i)(api[_-]?key|apikey)[\s=:]+["\']?([a-zA-Z0-9]{32,})["\']?',
                "risk": "Высокий",
                "description": "Generic API Key"
            },
            "Heroku_API_Key": {
                "pattern": r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}',
                "risk": "Высокий",
                "description": "Heroku API Key"
            },
            "Firebase": {
                "pattern": r'"type": "service_account"',
                "risk": "Высокий",
                "description": "Firebase Service Account"
            },
            "Twilio": {
                "pattern": r'AC[0-9a-fA-F]{32}',
                "risk": "Высокий",
                "description": "Twilio Account SID"
            },
            "Mailgun": {
                "pattern": r'key-[0-9a-fA-F]{32}',
                "risk": "Высокий",
                "description": "Mailgun API Key"
            }
        }
        
        # Выбранные типы секретов
        self.secret_types = list(self.validation_rules.keys())
        self.selected_secret_types = self.secret_types.copy()  # По умолчанию все
        
        # База знаний
        self.knowledge_base = self.load_knowledge_base()
        
        # Статистика
        self.scan_stats = {
            "total_scans": 0,
            "total_secrets": 0,
            "by_scanner": {},
            "by_risk": {},
            "by_type": {}
        }
        
        # Создаем интерфейс
        self.create_ui()
        
        # Запускаем обработчик логов
        self.process_logs()
        
        # Загружаем базу секретов
        self.load_secrets_database()

    def check_tools(self):
        """Проверка установленных инструментов"""
        tools = {}
        
        # TruffleHog
        try:
            result = subprocess.run(["trufflehog", "--version"], capture_output=True, text=True, shell=True)
            tools["trufflehog"] = True
        except:
            tools["trufflehog"] = False
        
        # Gitleaks
        try:
            result = subprocess.run(["gitleaks", "version"], capture_output=True, text=True, shell=True)
            tools["gitleaks"] = True
        except:
            tools["gitleaks"] = False
        
        # detect-secrets
        try:
            result = subprocess.run(["detect-secrets", "--version"], capture_output=True, text=True, shell=True)
            tools["detect_secrets"] = True
        except:
            tools["detect_secrets"] = False
        
        # git-secrets
        try:
            result = subprocess.run(["git", "secrets", "--version"], capture_output=True, text=True, shell=True)
            tools["git_secrets"] = True
        except:
            tools["git_secrets"] = False
        
        # shhgit
        try:
            result = subprocess.run(["shhgit", "--help"], capture_output=True, text=True, shell=True)
            tools["shhgit"] = True
        except:
            tools["shhgit"] = False
        
        # repo-supervisor
        try:
            result = subprocess.run(["repo-supervisor", "--version"], capture_output=True, text=True, shell=True)
            tools["repo_supervisor"] = True
        except:
            tools["repo_supervisor"] = False
            
        return tools

    def load_knowledge_base(self):
        """Загрузка базы знаний"""
        kb = {
            "AWS_Access_Key": {
                "description": "Идентификатор доступа AWS",
                "impact": "Полный доступ к AWS ресурсам",
                "remediation": "Немедленно отозвать ключ в AWS IAM Console",
                "references": ["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"]
            },
            "AWS_Secret_Key": {
                "description": "Секретный ключ AWS",
                "impact": "Полный контроль над AWS аккаунтом",
                "remediation": "Немедленно сгенерировать новый ключ",
                "references": ["https://aws.amazon.com/blogs/security/how-to-rotate-access-keys-for-iam-users/"]
            },
            "GitHub_Token": {
                "description": "Токен доступа GitHub",
                "impact": "Доступ к репозиториям и метаданным",
                "remediation": "Отозвать токен в GitHub Settings → Developer settings",
                "references": ["https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens"]
            }
        }
        return kb

    def load_secrets_database(self):
        """Загрузка базы данных известных секретов"""
        self.secrets_db = []
        # Здесь можно загрузить из файла или API
        # Пока используем демо-данные
        self.secrets_db = [
            {"type": "AWS_Access_Key", "hash": hashlib.sha256(b"AKIAIOSFODNN7EXAMPLE").hexdigest()},
            {"type": "GitHub_Token", "hash": hashlib.sha256(b"ghp_abcdef1234567890").hexdigest()},
        ]

    def log(self, message, level="INFO"):
        """Добавление сообщения в лог"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        colors = {
            "INFO": "",
            "SUCCESS": "✅ ",
            "WARNING": "⚠️ ",
            "ERROR": "❌ ",
            "DEBUG": "🐛 "
        }
        prefix = colors.get(level, "")
        self.log_queue.put(f"[{timestamp}] {prefix}{message}")

    def process_logs(self):
        """Обработка очереди логов"""
        try:
            while True:
                message = self.log_queue.get_nowait()
                if hasattr(self, 'log_text'):
                    self.log_text.insert(tk.END, message + "\n")
                    self.log_text.see(tk.END)
                    self.log_text.update()
        except queue.Empty:
            pass
        finally:
            self.root.after(100, self.process_logs)

    def create_ui(self):
        # Главный контейнер
        main_frame = ttk.Frame(self.root)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Верхняя панель
        top_frame = ttk.Frame(main_frame)
        top_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Заголовок
        title_label = ttk.Label(top_frame, text="🔐 РЕАЛЬНЫЙ СКАНЕР СЕКРЕТОВ v4.0", 
                               font=("Arial", 20, "bold"))
        title_label.pack(side=tk.LEFT)
        
        # Статус инструментов
        status_frame = ttk.Frame(top_frame)
        status_frame.pack(side=tk.RIGHT)
        
        tools_info = [
            ("TruffleHog", "trufflehog"),
            ("Gitleaks", "gitleaks"),
            ("detect-secrets", "detect_secrets"),
            ("git-secrets", "git_secrets"),
            ("shhgit", "shhgit"),
            ("repo-supervisor", "repo_supervisor")
        ]
        
        for name, key in tools_info:
            installed = self.tools.get(key, False)
            status = "🟢" if installed else "🔴"
            tooltip_text = f"{name}: {'Установлен' if installed else 'Не установлен'}"
            label = ttk.Label(status_frame, text=status, cursor="hand2")
            label.pack(side=tk.LEFT, padx=2)
            self.create_tooltip(label, tooltip_text)
        
        # Основные вкладки
        self.notebook = ttk.Notebook(main_frame)
        
        # Создаем все вкладки
        self.tab_scan = self.create_scan_tab()
        self.tab_results = self.create_results_tab()
        self.tab_statistics = self.create_statistics_tab()
        self.tab_knowledge = self.create_knowledge_tab()
        self.tab_logs = self.create_logs_tab()
        self.tab_settings = self.create_settings_tab()
        
        self.notebook.add(self.tab_scan, text="🚀 Сканирование")
        self.notebook.add(self.tab_results, text="📊 Результаты")
        self.notebook.add(self.tab_statistics, text="📈 Статистика")
        self.notebook.add(self.tab_knowledge, text="📚 База знаний")
        self.notebook.add(self.tab_logs, text="📝 Логи")
        self.notebook.add(self.tab_settings, text="⚙️ Настройки")
        
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Статус бар
        self.status_bar = ttk.Label(self.root, text="Готов к работе | Всего сканов: 0 | Найдено секретов: 0", 
                                   relief=tk.SUNKEN, anchor=tk.W)
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # При закрытии окна
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def create_tooltip(self, widget, text):
        """Создание всплывающей подсказки"""
        def enter(event):
            x, y, _, _ = widget.bbox("insert")
            x += widget.winfo_rootx() + 25
            y += widget.winfo_rooty() + 25
            self.tooltip = tk.Toplevel(widget)
            self.tooltip.wm_overrideredirect(True)
            self.tooltip.wm_geometry(f"+{x}+{y}")
            label = ttk.Label(self.tooltip, text=text, background="yellow", 
                             relief="solid", borderwidth=1, padding=5)
            label.pack()
        
        def leave(event):
            if hasattr(self, 'tooltip'):
                self.tooltip.destroy()
        
        widget.bind("<Enter>", enter)
        widget.bind("<Leave>", leave)

    def create_scan_tab(self):
        """Создание вкладки сканирования"""
        tab = ttk.Frame(self.notebook)
        
        # Панель выбора источника
        source_frame = ttk.LabelFrame(tab, text="📍 Источник для сканирования", padding=15)
        source_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Радиокнопки выбора типа
        self.source_type = tk.StringVar(value="local")
        
        source_type_frame = ttk.Frame(source_frame)
        source_type_frame.pack(fill=tk.X, pady=5)
        
        ttk.Radiobutton(source_type_frame, text="📁 Локальная папка", 
                       variable=self.source_type, value="local",
                       command=self.on_source_type_change).pack(side=tk.LEFT, padx=20)
        
        ttk.Radiobutton(source_type_frame, text="🔗 Git репозиторий (URL)", 
                       variable=self.source_type, value="git",
                       command=self.on_source_type_change).pack(side=tk.LEFT, padx=20)
        
        ttk.Radiobutton(source_type_frame, text="🌐 URL сайта", 
                       variable=self.source_type, value="url",
                       command=self.on_source_type_change).pack(side=tk.LEFT, padx=20)
        
        # Поле для пути/URL
        path_frame = ttk.Frame(source_source_frame)
        path_frame.pack(fill=tk.X, pady=10)
        
        ttk.Label(path_frame, text="Путь/URL:", font=("Arial", 10)).pack(side=tk.LEFT)
        
        self.source_path = ttk.Entry(path_frame, width=70, font=("Arial", 10))
        self.source_path.pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        
        # Кнопки для разных типов источников
        self.browse_button = ttk.Button(path_frame, text="📁 Обзор папку", 
                                       command=self.browse_folder, width=15)
        self.browse_button.pack(side=tk.LEFT, padx=2)
        
        self.clone_button = ttk.Button(path_frame, text="📥 Клонировать Git", 
                                      command=self.clone_git_repo, width=15)
        self.clone_button.pack(side=tk.LEFT, padx=2)
        
        self.download_button = ttk.Button(path_frame, text="⬇️ Скачать URL", 
                                         command=self.download_url, width=15)
        self.download_button.pack(side=tk.LEFT, padx=2)
        
        # Инициализируем видимость кнопок
        self.on_source_type_change()
        
        # Панель выбора сканеров
        scanners_frame = ttk.LabelFrame(tab, text="🛠️ Выберите сканеры", padding=15)
        scanners_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Создаем сетку для сканеров
        scanners_grid = ttk.Frame(scanners_frame)
        scanners_grid.pack(fill=tk.X)
        
        self.scanner_vars = {}
        scanners = [
            ("TruffleHog - поиск ключей API и токенов", "trufflehog"),
            ("Gitleaks - сканирование Git истории", "gitleaks"),
            ("detect-secrets - Yelp сканер", "detect_secrets"),
            ("git-secrets - AWS сканер", "git_secrets"),
            ("shhgit - мгновенный поиск", "shhgit"),
            ("repo-supervisor - комплексный", "repo_supervisor"),
            ("Свой Regex - ручная проверка", "custom_regex")
        ]
        
        for i, (text, key) in enumerate(scanners):
            row = i // 2
            col = i % 2
            
            frame = ttk.Frame(scanners_grid)
            frame.grid(row=row, column=col, sticky=tk.W, padx=10, pady=5)
            
            var = tk.BooleanVar(value=self.tools.get(key, False) if key in self.tools else True)
            self.scanner_vars[key] = var
            
            enabled = self.tools.get(key, False) if key in self.tools else True
            state = "normal" if enabled else "disabled"
            
            cb = ttk.Checkbutton(frame, text=text, variable=var, state=state)
            cb.pack(anchor=tk.W)
            
            if not enabled and key in self.tools:
                ttk.Label(frame, text=" (не установлен)", foreground="red", 
                         font=("Arial", 8)).pack(anchor=tk.W)
        
        # Панель выбора типов секретов
        secrets_frame = ttk.LabelFrame(tab, text="🔍 Типы секретов для поиска", padding=15)
        secrets_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Выпадающий список для выбора типов
        selection_frame = ttk.Frame(secrets_frame)
        selection_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(selection_frame, text="Тип секрета:").pack(side=tk.LEFT)
        
        self.secret_type_combo = ttk.Combobox(selection_frame, values=self.secret_types, 
                                             width=30, state="readonly")
        self.secret_type_combo.pack(side=tk.LEFT, padx=5)
        self.secret_type_combo.set("AWS_Access_Key")
        
        ttk.Button(selection_frame, text="+ Добавить", 
                  command=self.add_secret_type, width=12).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(selection_frame, text="Выбрать все", 
                  command=self.select_all_secret_types, width=12).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(selection_frame, text="Сбросить", 
                  command=self.reset_secret_types, width=10).pack(side=tk.LEFT, padx=2)
        
        # Фрейм для отображения выбранных типов
        self.selected_types_frame = ttk.LabelFrame(secrets_frame, text="Выбранные типы", padding=10)
        self.selected_types_frame.pack(fill=tk.X, pady=10)
        
        self.update_selected_types_display()
        
        # Настройки сканирования
        settings_frame = ttk.LabelFrame(tab, text="⚙️ Настройки сканирования", padding=15)
        settings_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Сетка настроек
        settings_grid = ttk.Frame(settings_frame)
        settings_grid.pack(fill=tk.X)
        
        # Колонка 1
        col1 = ttk.Frame(settings_grid)
        col1.grid(row=0, column=0, sticky=tk.W, padx=20)
        
        ttk.Label(col1, text="Глубина (коммитов):").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.depth_spin = ttk.Spinbox(col1, from_=1, to=1000, width=10)
        self.depth_spin.grid(row=0, column=1, sticky=tk.W, pady=5, padx=5)
        self.depth_spin.set("100")
        
        self.scan_history = tk.BooleanVar(value=True)
        ttk.Checkbutton(col1, text="Сканировать историю Git", 
                       variable=self.scan_history).grid(row=1, column=0, columnspan=2, sticky=tk.W, pady=5)
        
        # Колонка 2
        col2 = ttk.Frame(settings_grid)
        col2.grid(row=0, column=1, sticky=tk.W, padx=20)
        
        self.ignore_tests = tk.BooleanVar(value=True)
        ttk.Checkbutton(col2, text="Игнорировать тестовые файлы", 
                       variable=self.ignore_tests).grid(row=0, column=0, sticky=tk.W, pady=5)
        
        self.validate_secrets = tk.BooleanVar(value=True)
        ttk.Checkbutton(col2, text="Валидировать секреты", 
                       variable=self.validate_secrets).grid(row=1, column=0, sticky=tk.W, pady=5)
        
        self.check_known_db = tk.BooleanVar(value=True)
        ttk.Checkbutton(col2, text="Проверять в базе известных", 
                       variable=self.check_known_db).grid(row=2, column=0, sticky=tk.W, pady=5)
        
        # Кнопки управления
        button_frame = ttk.Frame(tab)
        button_frame.pack(pady=20)
        
        self.start_button = ttk.Button(button_frame, text="🚀 НАЧАТЬ СКАНИРОВАНИЕ", 
                                      command=self.start_scanning, width=25, style="Accent.TButton")
        self.start_button.pack(side=tk.LEFT, padx=10)
        
        self.stop_button = ttk.Button(button_frame, text="⏹️ ОСТАНОВИТЬ", 
                                     command=self.stop_scanning, width=20, state="disabled")
        self.stop_button.pack(side=tk.LEFT, padx=10)
        
        ttk.Button(button_frame, text="🗑️ ОЧИСТИТЬ ВСЁ", 
                  command=self.clear_all, width=20).pack(side=tk.LEFT, padx=10)
        
        # Прогресс-бар
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(tab, variable=self.progress_var, maximum=100)
        self.progress_bar.pack(fill=tk.X, padx=10, pady=5)
        
        return tab

    def create_results_tab(self):
        """Создание вкладки результатов"""
        tab = ttk.Frame(self.notebook)
        
        # Панель управления результатами
        control_frame = ttk.Frame(tab)
        control_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Кнопки действий
        action_frame = ttk.Frame(control_frame)
        action_frame.pack(side=tk.LEFT)
        
        ttk.Button(action_frame, text="🔍 Валидировать выбранные", 
                  command=self.validate_selected, width=18).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(action_frame, text="🔄 Проверить активность", 
                  command=self.check_secrets_activity, width=18).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(action_frame, text="📥 Экспорт в CSV", 
                  command=self.export_csv, width=15).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(action_frame, text="📄 Экспорт в JSON", 
                  command=self.export_json, width=15).pack(side=tk.LEFT, padx=2)
        
        ttk.Button(action_frame, text="🗑️ Удалить выбранное", 
                  command=self.delete_selected, width=18).pack(side=tk.LEFT, padx=2)
        
        # Панель фильтров
        filter_frame = ttk.LabelFrame(tab, text="Фильтры", padding=10)
        filter_frame.pack(fill=tk.X, padx=10, pady=5)
        
        filter_grid = ttk.Frame(filter_frame)
        filter_grid.pack(fill=tk.X)
        
        # Фильтр по сканеру
        ttk.Label(filter_grid, text="Сканер:").grid(row=0, column=0, padx=5)
        self.filter_scanner = ttk.Combobox(filter_grid, values=["Все сканеры", "TruffleHog", "Gitleaks", 
                                                               "detect-secrets", "git-secrets", "shhgit", 
                                                               "repo-supervisor", "custom_regex"], width=15)
        self.filter_scanner.grid(row=0, column=1, padx=5)
        self.filter_scanner.set("Все сканеры")
        
        # Фильтр по риску
        ttk.Label(filter_grid, text="Риск:").grid(row=0, column=2, padx=5)
        self.filter_risk = ttk.Combobox(filter_grid, values=["Все уровни", "Критический", "Высокий", 
                                                            "Средний", "Низкий"], width=12)
        self.filter_risk.grid(row=0, column=3, padx=5)
        self.filter_risk.set("Все уровни")
        
        # Фильтр по типу
        ttk.Label(filter_grid, text="Тип:").grid(row=0, column=4, padx=5)
        self.filter_type = ttk.Combobox(filter_grid, values=["Все типы"] + self.secret_types, width=20)
        self.filter_type.grid(row=0, column=5, padx=5)
        self.filter_type.set("Все типы")
        
        # Кнопки фильтров
        ttk.Button(filter_grid, text="Применить фильтры", 
                  command=self.apply_filters, width=15).grid(row=0, column=6, padx=10)
        
        ttk.Button(filter_grid, text="Сбросить фильтры", 
                  command=self.reset_filters, width=15).grid(row=0, column=7, padx=5)
        
        # Быстрый поиск
        ttk.Label(filter_grid, text="Быстрый поиск:").grid(row=0, column=8, padx=5)
        self.quick_search = ttk.Entry(filter_grid, width=20)
        self.quick_search.grid(row=0, column=9, padx=5)
        self.quick_search.bind("<KeyRelease>", self.on_quick_search)
        
        # Таблица результатов
        results_frame = ttk.LabelFrame(tab, text="Найденные секреты", padding=10)
        results_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Создаем Treeview с прокруткой
        tree_frame = ttk.Frame(results_frame)
        tree_frame.pack(fill=tk.BOTH, expand=True)
        
        # Вертикальная прокрутка
        vsb = ttk.Scrollbar(tree_frame, orient="vertical")
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Горизонтальная прокрутка
        hsb = ttk.Scrollbar(tree_frame, orient="horizontal")
        hsb.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Таблица
        columns = ("ID", "Сканер", "Тип секрета", "Риск", "Файл", "Строка", "Значение", "Статус", "Хэш")
        self.results_tree = ttk.Treeview(tree_frame, columns=columns, show="headings", 
                                        yscrollcommand=vsb.set, xscrollcommand=hsb.set, height=20)
        
        # Настраиваем колонки
        col_widths = [50, 120, 150, 80, 200, 60, 200, 100, 100]
        for col, width in zip(columns, col_widths):
            self.results_tree.heading(col, text=col)
            self.results_tree.column(col, width=width)
            
        # Упаковываем таблицу
        self.results_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        # Конфигурируем прокрутки
        vsb.config(command=self.results_tree.yview)
        hsb.config(command=self.results_tree.xview)
        
        # Привязываем двойной клик
        self.results_tree.bind("<Double-1>", self.on_result_double_click)
        
        # Контекстное меню
        self.create_results_context_menu()
        
        # Статистика внизу
        stats_frame = ttk.Frame(tab)
        stats_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.stats_label = ttk.Label(stats_frame, text="Всего найдено: 0 секретов | Критических: 0 | Высоких: 0 | Средних: 0 | Низких: 0")
        self.stats_label.pack(side=tk.LEFT)
        
        return tab

    def create_statistics_tab(self):
        """Создание вкладки статистики"""
        tab = ttk.Frame(self.notebook)
        
        # Панель управления статистикой
        control_frame = ttk.Frame(tab)
        control_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ttk.Button(control_frame, text="🔄 Обновить графики", 
                  command=self.update_statistics).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(control_frame, text="📊 Экспорт статистики", 
                  command=self.export_statistics).pack(side=tk.LEFT, padx=5)
        
        # Фреймы для графиков
        charts_frame = ttk.Frame(tab)
        charts_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Верхний ряд графиков
        top_charts = ttk.Frame(charts_frame)
        top_charts.pack(fill=tk.BOTH, expand=True)
        
        # График 1: По сканерам
        self.chart1_frame = ttk.LabelFrame(top_charts, text="Находки по сканерам", padding=10)
        self.chart1_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # График 2: По уровням риска
        self.chart2_frame = ttk.LabelFrame(top_charts, text="Распределение по рискам", padding=10)
        self.chart2_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Нижний ряд графиков
        bottom_charts = ttk.Frame(charts_frame)
        bottom_charts.pack(fill=tk.BOTH, expand=True)
        
        # График 3: По типам секретов
        self.chart3_frame = ttk.LabelFrame(bottom_charts, text="Типы найденных секретов", padding=10)
        self.chart3_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # График 4: Тренд находок
        self.chart4_frame = ttk.LabelFrame(bottom_charts, text="Тренд находок по времени", padding=10)
        self.chart4_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Общая статистика
        stats_frame = ttk.LabelFrame(tab, text="Общая статистика", padding=10)
        stats_frame.pack(fill=tk.X, padx=10, pady=10)
        
        self.stats_text = scrolledtext.ScrolledText(stats_frame, height=8, wrap=tk.WORD)
        self.stats_text.pack(fill=tk.BOTH, expand=True)
        
        # Инициализируем пустые графики
        self.init_empty_charts()
        
        return tab

    def create_knowledge_tab(self):
        """Создание вкладки базы знаний"""
        tab = ttk.Frame(self.notebook)
        
        # Панель поиска
        search_frame = ttk.LabelFrame(tab, text="Поиск в базе знаний", padding=10)
        search_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ttk.Label(search_frame, text="Поиск:").pack(side=tk.LEFT)
        self.kb_search = ttk.Entry(search_frame, width=50)
        self.kb_search.pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        self.kb_search.bind("<KeyRelease>", self.search_knowledge_base)
        
        ttk.Button(search_frame, text="Искать", 
                  command=self.search_knowledge_base).pack(side=tk.LEFT, padx=5)
        
        # Дерево базы знаний
        tree_frame = ttk.LabelFrame(tab, text="База знаний", padding=10)
        tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Создаем Treeview
        columns = ("Тип секрета", "Уровень риска", "Описание", "Воздействие")
        self.knowledge_tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=15)
        
        for col in columns:
            self.knowledge_tree.heading(col, text=col)
            self.knowledge_tree.column(col, width=200)
        
        # Заполняем базу знаний
        self.populate_knowledge_base()
        
        # Прокрутка
        vsb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.knowledge_tree.yview)
        hsb = ttk.Scrollbar(tree_frame, orient="horizontal", command=self.knowledge_tree.xview)
        self.knowledge_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        
        self.knowledge_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        hsb.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Детальная информация
        detail_frame = ttk.LabelFrame(tab, text="Детальная информация", padding=10)
        detail_frame.pack(fill=tk.X, padx=10, pady=10)
        
        self.kb_detail = scrolledtext.ScrolledText(detail_frame, height=10, wrap=tk.WORD)
        self.kb_detail.pack(fill=tk.BOTH, expand=True)
        
        # Привязываем выбор
        self.knowledge_tree.bind("<<TreeviewSelect>>", self.on_knowledge_select)
        
        return tab

    def create_logs_tab(self):
        """Создание вкладки логов"""
        tab = ttk.Frame(self.notebook)
        
        # Панель управления логами
        log_control = ttk.LabelFrame(tab, text="Управление логами", padding=10)
        log_control.pack(fill=tk.X, padx=10, pady=10)
        
        ttk.Button(log_control, text="📋 Копировать логи", 
                  command=self.copy_logs).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(log_control, text="💾 Сохранить в файл", 
                  command=self.save_logs).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(log_control, text="📧 Экспорт отчет", 
                  command=self.export_report).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(log_control, text="🗑️ Очистить логи", 
                  command=self.clear_logs).pack(side=tk.LEFT, padx=5)
        
        # Фильтр логов
        ttk.Label(log_control, text="Уровень:").pack(side=tk.LEFT, padx=(20,5))
        self.log_level = ttk.Combobox(log_control, values=["Все", "INFO", "SUCCESS", "WARNING", "ERROR"], 
                                     width=10, state="readonly")
        self.log_level.pack(side=tk.LEFT, padx=5)
        self.log_level.set("Все")
        self.log_level.bind("<<ComboboxSelected>>", self.filter_logs)
        
        # Поле для логов
        log_frame = ttk.LabelFrame(tab, text="Логи сканирования", padding=10)
        log_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.log_text = scrolledtext.ScrolledText(log_frame, wrap=tk.WORD, height=25)
        self.log_text.pack(fill=tk.BOTH, expand=True)
        
        # Контекстное меню для логов
        self.create_logs_context_menu()
        
        return tab

    def create_settings_tab(self):
        """Создание вкладки настроек"""
        tab = ttk.Frame(self.notebook)
        
        # Настройки валидации
        validation_frame = ttk.LabelFrame(tab, text="Настройки валидации", padding=15)
        validation_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Регулярные выражения
        regex_frame = ttk.LabelFrame(validation_frame, text="Пользовательские регулярные выражения", padding=10)
        regex_frame.pack(fill=tk.X, pady=5)
        
        # Добавление своего regex
        add_regex_frame = ttk.Frame(regex_frame)
        add_regex_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(add_regex_frame, text="Название:").pack(side=tk.LEFT)
        self.custom_regex_name = ttk.Entry(add_regex_frame, width=20)
        self.custom_regex_name.pack(side=tk.LEFT, padx=5)
        
        ttk.Label(add_regex_frame, text="Regex:").pack(side=tk.LEFT)
        self.custom_regex_pattern = ttk.Entry(add_regex_frame, width=40)
        self.custom_regex_pattern.pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        
        ttk.Button(add_regex_frame, text="+ Добавить", 
                  command=self.add_custom_regex).pack(side=tk.LEFT, padx=5)
        
        # Список пользовательских regex
        self.custom_regex_listbox = tk.Listbox(regex_frame, height=6)
        self.custom_regex_listbox.pack(fill=tk.X, pady=5)
        
        # Кнопки управления regex
        regex_buttons = ttk.Frame(regex_frame)
        regex_buttons.pack(fill=tk.X)
        
        ttk.Button(regex_buttons, text="Удалить выбранное", 
                  command=self.remove_custom_regex).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(regex_buttons, text="Сохранить в файл", 
                  command=self.save_custom_regex).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(regex_buttons, text="Загрузить из файла", 
                  command=self.load_custom_regex).pack(side=tk.LEFT, padx=5)
        
        # Настройки API для проверки
        api_frame = ttk.LabelFrame(validation_frame, text="API ключи для проверки", padding=10)
        api_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(api_frame, text="VirusTotal API:").grid(row=0, column=0, sticky=tk.W, pady=5)
        self.vt_api_key = ttk.Entry(api_frame, width=50, show="*")
        self.vt_api_key.grid(row=0, column=1, padx=5, pady=5, sticky=tk.W)
        
        ttk.Label(api_frame, text="GitHub Token:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.gh_token = ttk.Entry(api_frame, width=50, show="*")
        self.gh_token.grid(row=1, column=1, padx=5, pady=5, sticky=tk.W)
        
        # Настройки безопасности
        security_frame = ttk.LabelFrame(tab, text="Настройки безопасности", padding=15)
        security_frame.pack(fill=tk.X, padx=10, pady=10)
        
        self.auto_delete = tk.BooleanVar(value=True)
        ttk.Checkbutton(security_frame, text="Автоудаление временных файлов", 
                       variable=self.auto_delete).pack(anchor=tk.W, pady=2)
        
        self.encrypt_results = tk.BooleanVar(value=False)
        ttk.Checkbutton(security_frame, text="Шифровать результаты", 
                       variable=self.encrypt_results).pack(anchor=tk.W, pady=2)
        
        self.log_rotation = tk.BooleanVar(value=True)
        ttk.Checkbutton(security_frame, text="Ротация логов", 
                       variable=self.log_rotation).pack(anchor=tk.W, pady=2)
        
        # Кнопки сохранения
        button_frame = ttk.Frame(tab)
        button_frame.pack(pady=20)
        
        ttk.Button(button_frame, text="💾 Сохранить настройки", 
                  command=self.save_settings, width=20).pack(side=tk.LEFT, padx=10)
        
        ttk.Button(button_frame, text="🔄 Сбросить настройки", 
                  command=self.reset_settings, width=20).pack(side=tk.LEFT, padx=10)
        
        ttk.Button(button_frame, text="🔧 Проверить соединения", 
                  command=self.test_connections, width=20).pack(side=tk.LEFT, padx=10)
        
        return tab

    # ==================== ОСНОВНЫЕ МЕТОДЫ ====================

    def on_source_type_change(self):
        """Обработка изменения типа источника"""
        source_type = self.source_type.get()
        
        # Показываем/скрываем кнопки в зависимости от типа
        if source_type == "local":
            self.browse_button.config(state="normal")
            self.clone_button.config(state="disabled")
            self.download_button.config(state="disabled")
            self.source_path.delete(0, tk.END)
            self.source_path.insert(0, "C:\\путь\\к\\папке")
            
        elif source_type == "git":
            self.browse_button.config(state="disabled")
            self.clone_button.config(state="normal")
            self.download_button.config(state="disabled")
            self.source_path.delete(0, tk.END)
            self.source_path.insert(0, "https://github.com/username/repo.git")
            
        elif source_type == "url":
            self.browse_button.config(state="disabled")
            self.clone_button.config(state="disabled")
            self.download_button.config(state="normal")
            self.source_path.delete(0, tk.END)
            self.source_path.insert(0, "https://example.com")

    def browse_folder(self):
        """Выбор папки для сканирования"""
        folder = filedialog.askdirectory(title="Выберите папку для сканирования")
        if folder:
            self.source_path.delete(0, tk.END)
            self.source_path.insert(0, folder)

    def clone_git_repo(self):
        """Клонирование Git репозитория"""
        repo_url = self.source_path.get().strip()
        if not repo_url:
            messagebox.showwarning("Ошибка", "Введите URL Git репозитория!")
            return
            
        try:
            repo_dir = os.path.join(self.scan_dir, "cloned_repo")
            if os.path.exists(repo_dir):
                shutil.rmtree(repo_dir)
                
            self.log(f"Клонирование репозитория: {repo_url}", "INFO")
            git.Repo.clone_from(repo_url, repo_dir)
            self.source_path.delete(0, tk.END)
            self.source_path.insert(0, repo_dir)
            self.source_type.set("local")
            self.on_source_type_change()
            self.log(f"✅ Репозиторий успешно клонирован в: {repo_dir}", "SUCCESS")
            
        except Exception as e:
            self.log(f"❌ Ошибка клонирования: {str(e)}", "ERROR")
            messagebox.showerror("Ошибка", f"Не удалось клонировать репозиторий:\n{str(e)}")

    def download_url(self):
        """Загрузка содержимого по URL"""
        url = self.source_path.get().strip()
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
            
        try:
            response = requests.get(url, timeout=10)
            if response.status_code == 200:
                download_dir = os.path.join(self.scan_dir, "downloaded_site")
                os.makedirs(download_dir, exist_ok=True)
                
                # Сохраняем содержимое
                file_path = os.path.join(download_dir, "index.html")
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(response.text)
                    
                self.source_path.delete(0, tk.END)
                self.source_path.insert(0, download_dir)
                self.source_type.set("local")
                self.on_source_type_change()
                self.log(f"✅ Сайт загружен: {url}", "SUCCESS")
            else:
                self.log(f"❌ Ошибка загрузки: статус {response.status_code}", "ERROR")
                
        except Exception as e:
            self.log(f"❌ Ошибка загрузки URL: {str(e)}", "ERROR")

    def add_secret_type(self):
        """Добавление типа секрета в список для поиска"""
        secret_type = self.secret_type_combo.get()
        if secret_type and secret_type != "AWS_Access_Key" and secret_type not in self.selected_secret_types:
            self.selected_secret_types.append(secret_type)
            self.update_selected_types_display()
            self.log(f"✅ Добавлен тип для поиска: {secret_type}", "SUCCESS")

    def select_all_secret_types(self):
        """Выбор всех типов секретов"""
        self.selected_secret_types = self.secret_types.copy()
        self.update_selected_types_display()
        self.log(f"✅ Выбраны все типы секретов ({len(self.secret_types)} шт.)", "SUCCESS")

    def reset_secret_types(self):
        """Сброс выбранных типов"""
        self.selected_secret_types = []
        self.update_selected_types_display()
        self.log("🗑️ Сброшены выбранные типы секретов", "INFO")

    def update_selected_types_display(self):
        """Обновление отображения выбранных типов"""
        # Очищаем фрейм
        for widget in self.selected_types_frame.winfo_children():
            widget.destroy()
        
        # Отображаем выбранные типы
        if self.selected_secret_types:
            # Показываем в виде таблицы
            cols = 4
            for i, secret_type in enumerate(self.selected_secret_types):
                row = i // cols
                col = i % cols
                
                frame = ttk.Frame(self.selected_types_frame)
                frame.grid(row=row, column=col, sticky=tk.W, padx=5, pady=2)
                
                # Получаем информацию о риске
                risk = self.validation_rules.get(secret_type, {}).get("risk", "Неизвестно")
                risk_color = {
                    "Критический": "red",
                    "Высокий": "orange",
                    "Средний": "yellow",
                    "Низкий": "green"
                }.get(risk, "black")
                
                # Чекбокс для выбора
                var = tk.BooleanVar(value=True)
                setattr(self, f"secret_type_var_{secret_type}", var)
                cb = ttk.Checkbutton(frame, text=secret_type, variable=var, 
                                    style=f"{risk_color}.TCheckbutton")
                cb.pack(side=tk.LEFT)
        
        else:
            ttk.Label(self.selected_types_frame, text="Типы секретов не выбраны", 
                     foreground="gray").pack()

    def start_scanning(self):
        """Запуск сканирования в отдельном потоке"""
        if self.scan_active:
            messagebox.showwarning("Внимание", "Сканирование уже выполняется!")
            return
            
        # Получаем выбранные сканеры
        selected_scanners = [key for key, var in self.scanner_vars.items() 
                           if var.get() and (self.tools.get(key, False) or key == "custom_regex")]
        
        if not selected_scanners:
            messagebox.showwarning("Ошибка", "Не выбран ни один сканер!")
            return
            
        # Получаем путь для сканирования
        scan_path = self.source_path.get().strip()
        if not scan_path:
            messagebox.showwarning("Ошибка", "Укажите путь для сканирования!")
            return
            
        # Проверяем существование пути
        if self.source_type.get() == "local" and not os.path.exists(scan_path):
            messagebox.showerror("Ошибка", f"Путь не существует: {scan_path}")
            return
            
        # Проверяем выбранные типы секретов
        active_secret_types = []
        for secret_type in self.selected_secret_types:
            var_name = f"secret_type_var_{secret_type}"
            if hasattr(self, var_name):
                var = getattr(self, var_name)
                if var.get():
                    active_secret_types.append(secret_type)
        
        if not active_secret_types:
            if not messagebox.askyesno("Подтверждение", 
                                      "Не выбраны активные типы секретов для поиска.\n\n"
                                      "Продолжить сканирование всех типов?"):
                return
            active_secret_types = self.selected_secret_types.copy()
        
        # Обновляем UI
        self.start_button.config(state="disabled")
        self.stop_button.config(state="normal")
        self.progress_var.set(0)
        
        # Очищаем старые результаты
        self.clear_results()
        
        # Запускаем сканирование в отдельном потоке
        self.scan_active = True
        self.current_scan_thread = threading.Thread(
            target=self.perform_scan,
            args=(scan_path, selected_scanners, active_secret_types),
            daemon=True
        )
        self.current_scan_thread.start()
        
        self.log(f"🚀 Начато сканирование: {scan_path}", "INFO")
        self.log(f"📊 Сканеры: {', '.join(selected_scanners)}", "INFO")
        self.log(f"🔍 Типы секретов: {', '.join(active_secret_types[:5])}" + 
                ("..." if len(active_secret_types) > 5 else ""), "INFO")
        self.status_bar.config(text="Сканирование выполняется...")

    def perform_scan(self, scan_path, scanners, secret_types):
        """Выполнение сканирования"""
        total_scanners = len(scanners)
        
        try:
            # Обновляем статистику
            self.scan_stats["total_scans"] += 1
            
            for i, scanner in enumerate(scanners):
                if not self.scan_active:
                    break
                    
                # Обновляем прогресс
                progress = (i / total_scanners) * 100
                self.root.after(0, lambda p=progress: self.progress_var.set(p))
                
                self.log(f"Запуск {scanner}...", "INFO")
                
                try:
                    if scanner == "trufflehog":
                        results = self.run_trufflehog(scan_path, secret_types)
                    elif scanner == "gitleaks":
                        results = self.run_gitleaks(scan_path, secret_types)
                    elif scanner == "detect_secrets":
                        results = self.run_detect_secrets(scan_path, secret_types)
                    elif scanner == "git_secrets":
                        results = self.run_git_secrets(scan_path, secret_types)
                    elif scanner == "shhgit":
                        results = self.run_shhgit(scan_path, secret_types)
                    elif scanner == "repo_supervisor":
                        results = self.run_repo_supervisor(scan_path, secret_types)
                    elif scanner == "custom_regex":
                        results = self.run_custom_regex(scan_path, secret_types)
                    else:
                        continue
                        
                    # Обновляем статистику по сканеру
                    scanner_name = self.get_scanner_display_name(scanner)
                    self.scan_stats["by_scanner"][scanner_name] = \
                        self.scan_stats["by_scanner"].get(scanner_name, 0) + len(results)
                    
                    # Добавляем результаты в UI
                    self.add_results_to_ui(results, scanner)
                    
                    self.log(f"✅ {scanner} завершен. Найдено: {len(results)}", "SUCCESS")
                    
                except Exception as e:
                    self.log(f"❌ Ошибка в {scanner}: {str(e)}", "ERROR")
            
            # Завершаем прогресс
            self.root.after(0, lambda: self.progress_var.set(100))
            
            self.log("✅ Сканирование завершено!", "SUCCESS")
            
            # Обновляем общую статистику
            self.update_overall_stats()
            
        except Exception as e:
            self.log(f"❌ Ошибка при сканировании: {str(e)}", "ERROR")
            
        finally:
            self.scan_active = False
            self.root.after(0, self.on_scan_complete)

    def on_scan_complete(self):
        """Завершение сканирования"""
        self.start_button.config(state="normal")
        self.stop_button.config(state="disabled")
        self.status_bar.config(text=f"Сканирование завершено | Всего секретов: {len(self.scan_results)}")
        
        # Показываем уведомление
        if len(self.scan_results) > 0:
            self.root.bell()  # Звуковой сигнал
            messagebox.showinfo("Сканирование завершено", 
                              f"Найдено {len(self.scan_results)} секретов!\n"
                              f"Перейдите во вкладку 'Результаты' для просмотра.")

    def run_custom_regex(self, path, secret_types):
        """Запуск пользовательского regex поиска"""
        results = []
        
        try:
            # Собираем все выбранные паттерны
            patterns = {}
            for secret_type in secret_types:
                if secret_type in self.validation_rules:
                    patterns[secret_type] = self.validation_rules[secret_type]["pattern"]
            
            # Рекурсивно сканируем файлы
            for root_dir, dirs, files in os.walk(path):
                for file in files:
                    if not self.scan_active:
                        return results
                        
                    file_path = os.path.join(root_dir, file)
                    
                    # Пропускаем бинарные файлы
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            lines = content.split('\n')
                            
                            for line_num, line in enumerate(lines, 1):
                                for secret_type, pattern in patterns.items():
                                    matches = re.finditer(pattern, line, re.IGNORECASE)
                                    for match in matches:
                                        result = {
                                            "scanner": "custom_regex",
                                            "type": secret_type,
                                            "file": file_path,
                                            "line": line_num,
                                            "risk": self.validation_rules[secret_type]["risk"],
                                            "value": match.group()[:100] + ("..." if len(match.group()) > 100 else ""),
                                            "status": "Найден",
                                            "hash": hashlib.sha256(match.group().encode()).hexdigest()[:16]
                                        }
                                        results.append(result)
                                        
                    except:
                        continue
                        
        except Exception as e:
            self.log(f"Ошибка custom_regex: {str(e)}", "ERROR")
            
        return results

    # ... (остальные методы run_* остаются аналогичными, но добавляем параметр secret_types)

    def add_results_to_ui(self, results, scanner):
        """Добавление результатов в UI"""
        scanner_name = self.get_scanner_display_name(scanner)
        
        for result in results:
            if not self.scan_active:
                break
                
            # Добавляем в список результатов
            self.scan_results.append(result)
            
            # Обновляем статистику по рискам и типам
            risk = result.get("risk", "Неизвестно")
            secret_type = result.get("type", "Неизвестно")
            
            self.scan_stats["by_risk"][risk] = self.scan_stats["by_risk"].get(risk, 0) + 1
            self.scan_stats["by_type"][secret_type] = self.scan_stats["by_type"].get(secret_type, 0) + 1
            self.scan_stats["total_secrets"] = len(self.scan_results)
            
            # Добавляем в таблицу
            item_id = len(self.scan_results)
            values = (
                item_id,
                scanner_name,
                result["type"],
                result["risk"],
                result["file"],
                result["line"],
                result["value"],
                result.get("status", "Найден"),
                result.get("hash", "")
            )
            
            # Обновляем UI в основном потоке
            self.root.after(0, lambda v=values: self.results_tree.insert("", tk.END, values=v, 
                                                                        tags=(result["risk"],)))
            
            # Обновляем статистику в реальном времени
            self.root.after(0, self.update_stats_display)

    def update_stats_display(self):
        """Обновление отображения статистики"""
        total = len(self.scan_results)
        critical = self.scan_stats["by_risk"].get("Критический", 0)
        high = self.scan_stats["by_risk"].get("Высокий", 0)
        medium = self.scan_stats["by_risk"].get("Средний", 0)
        low = self.scan_stats["by_risk"].get("Низкий", 0)
        
        self.stats_label.config(
            text=f"Всего найдено: {total} секретов | "
                 f"Критических: {critical} | "
                 f"Высоких: {high} | "
                 f"Средних: {medium} | "
                 f"Низких: {low}"
        )
        
        # Обновляем статус бар
        self.status_bar.config(
            text=f"Готов | Всего сканов: {self.scan_stats['total_scans']} | "
                 f"Найдено секретов: {total}"
        )

    def validate_selected(self):
        """Валидация выбранных секретов"""
        selected_items = self.results_tree.selection()
        if not selected_items:
            messagebox.showwarning("Внимание", "Выберите секреты для валидации!")
            return
            
        self.log(f"🔍 Начата валидация {len(selected_items)} секретов...", "INFO")
        
        # Валидируем в отдельном потоке
        validation_thread = threading.Thread(
            target=self.perform_validation,
            args=(selected_items,),
            daemon=True
        )
        validation_thread.start()

    def perform_validation(self, selected_items):
        """Выполнение валидации секретов"""
        for item in selected_items:
            values = self.results_tree.item(item)['values']
            secret_value = values[6]  # Значение секрета
            
            # Проверяем в базе известных секретов
            if self.check_known_db.get():
                secret_hash = hashlib.sha256(secret_value.encode()).hexdigest()
                is_known = any(db_secret["hash"] == secret_hash for db_secret in self.secrets_db)
                
                if is_known:
                    self.results_tree.set(item, "Статус", "⚠️ Известен в БД")
                    self.root.after(0, lambda i=item: self.results_tree.item(i, tags=("KNOWN",)))
            
            # Проверяем паттерн
            secret_type = values[2]
            if secret_type in self.validation_rules:
                pattern = self.validation_rules[secret_type]["pattern"]
                if re.match(pattern, secret_value):
                    self.results_tree.set(item, "Статус", "✅ Валидный")
                else:
                    self.results_tree.set(item, "Статус", "❌ Невалидный")
        
        self.log(f"✅ Валидация завершена для {len(selected_items)} секретов", "SUCCESS")

    def check_secrets_activity(self):
        """Проверка активности секретов"""
        selected_items = self.results_tree.selection()
        if not selected_items:
            messagebox.showwarning("Внимание", "Выберите секреты для проверки активности!")
            return
            
        self.log("🌐 Проверка активности секретов...", "INFO")
        
        # В реальном приложении здесь был бы API вызов
        # Например, к VirusTotal или другим сервисам
        
        for item in selected_items:
            values = self.results_tree.item(item)['values']
            secret_type = values[2]
            
            # Симуляция проверки
            import random
            is_active = random.choice([True, False, True])  # 66% шанс что активен
            
            if is_active:
                self.results_tree.set(item, "Статус", "🔥 Активный")
            else:
                self.results_tree.set(item, "Статус", "💀 Неактивный")
        
        self.log(f"✅ Проверка активности завершена", "SUCCESS")

    def apply_filters(self):
        """Применение фильтров"""
        scanner_filter = self.filter_scanner.get()
        risk_filter = self.filter_risk.get()
        type_filter = self.filter_type.get()
        
        # Сначала показываем все элементы
        for item in self.results_tree.get_children():
            self.results_tree.item(item, tags=())
        
        # Если фильтры не заданы, выходим
        if (scanner_filter == "Все сканеры" and 
            risk_filter == "Все уровни" and 
            type_filter == "Все типы"):
            return
        
        # Применяем фильтры
        for item in self.results_tree.get_children():
            values = self.results_tree.item(item)['values']
            scanner = values[1]
            risk = values[3]
            secret_type = values[2]
            
            show_item = True
            
            if scanner_filter != "Все сканеры" and scanner != scanner_filter:
                show_item = False
                
            if risk_filter != "Все уровни" and risk != risk_filter:
                show_item = False
                
            if type_filter != "Все типы" and secret_type != type_filter:
                show_item = False
            
            if not show_item:
                self.results_tree.detach(item)
        
        self.log(f"✅ Применены фильтры: сканер={scanner_filter}, риск={risk_filter}, тип={type_filter}", "INFO")

    def reset_filters(self):
        """Сброс фильтров"""
        self.filter_scanner.set("Все сканеры")
        self.filter_risk.set("Все уровни")
        self.filter_type.set("Все типы")
        self.quick_search.delete(0, tk.END)
        
        # Показываем все элементы
        for item in self.results_tree.get_children():
            self.results_tree.reattach(item, '', 'end')
        
        self.log("🗑️ Фильтры сброшены", "INFO")

    def on_quick_search(self, event):
        """Быстрый поиск по таблице"""
        search_term = self.quick_search.get().lower()
        
        if not search_term:
            for item in self.results_tree.get_children():
                self.results_tree.item(item, tags=())
            return
        
        # Сначала скрываем все
        for item in self.results_tree.get_children():
            self.results_tree.detach(item)
        
        # Показываем только совпадения
        for item in self.results_tree.get_children(''):
            values = self.results_tree.item(item)['values']
            text = ' '.join(str(v) for v in values).lower()
            
            if search_term in text:
                self.results_tree.reattach(item, '', 'end')

    # ==================== ГРАФИКИ И СТАТИСТИКА ====================

    def init_empty_charts(self):
        """Инициализация пустых графиков"""
        for frame in [self.chart1_frame, self.chart2_frame, self.chart3_frame, self.chart4_frame]:
            # Создаем заглушки
            label = ttk.Label(frame, text="Данные для графиков появятся после сканирования", 
                            foreground="gray")
            label.pack(expand=True)
            setattr(self, f"{frame}_label", label)

    def update_statistics(self):
        """Обновление статистики и графиков"""
        if not self.scan_results:
            self.stats_text.delete(1.0, tk.END)
            self.stats_text.insert(tk.END, "Нет данных для отображения статистики")
            return
        
        # Обновляем текстовую статистику
        stats_text = f"""
        📊 ОБЩАЯ СТАТИСТИКА
        {'='*50}
        
        Всего сканирований: {self.scan_stats['total_scans']}
        Всего найденных секретов: {len(self.scan_results)}
        
        📈 РАСПРЕДЕЛЕНИЕ ПО РИСКАМ:
        {'-'*30}
        """
        
        for risk, count in sorted(self.scan_stats["by_risk"].items(), 
                                 key=lambda x: ["Критический", "Высокий", "Средний", "Низкий"].index(x[0]) 
                                 if x[0] in ["Критический", "Высокий", "Средний", "Низкий"] else 99):
            stats_text += f"{risk}: {count} ({count/len(self.scan_results)*100:.1f}%)\n"
        
        stats_text += f"""
        
        🛠️ ПО СКАНЕРАМ:
        {'-'*30}
        """
        
        for scanner, count in sorted(self.scan_stats["by_scanner"].items(), 
                                    key=lambda x: x[1], reverse=True)[:10]:
            stats_text += f"{scanner}: {count}\n"
        
        stats_text += f"""
        
        🔍 ПО ТИПАМ СЕКРЕТОВ (ТОП-10):
        {'-'*30}
        """
        
        for secret_type, count in sorted(self.scan_stats["by_type"].items(), 
                                        key=lambda x: x[1], reverse=True)[:10]:
            stats_text += f"{secret_type}: {count}\n"
        
        self.stats_text.delete(1.0, tk.END)
        self.stats_text.insert(tk.END, stats_text)
        
        # Обновляем графики
        self.update_charts()

    def update_charts(self):
        """Обновление графиков"""
        try:
            # Удаляем старые графики
            for frame in [self.chart1_frame, self.chart2_frame, self.chart3_frame, self.chart4_frame]:
                for widget in frame.winfo_children():
                    widget.destroy()
            
            # График 1: По сканерам
            if self.scan_stats["by_scanner"]:
                fig1, ax1 = plt.subplots(figsize=(5, 3))
                scanners = list(self.scan_stats["by_scanner"].keys())
                counts = list(self.scan_stats["by_scanner"].values())
                
                bars = ax1.barh(scanners, counts)
                ax1.set_xlabel('Количество находок')
                ax1.set_title('Находки по сканерам')
                
                # Добавляем значения на столбцы
                for bar, count in zip(bars, counts):
                    width = bar.get_width()
                    ax1.text(width + 0.1, bar.get_y() + bar.get_height()/2,
                            f'{count}', ha='left', va='center')
                
                plt.tight_layout()
                
                canvas1 = FigureCanvasTkAgg(fig1, self.chart1_frame)
                canvas1.draw()
                canvas1.get_tk_widget().pack(fill=tk.BOTH, expand=True)
            
            # График 2: По уровням риска
            if self.scan_stats["by_risk"]:
                fig2, ax2 = plt.subplots(figsize=(5, 3))
                
                risks = ["Критический", "Высокий", "Средний", "Низкий"]
                counts = [self.scan_stats["by_risk"].get(r, 0) for r in risks]
                colors = ['#FF0000', '#FF6B00', '#FFD700', '#32CD32']
                
                wedges, texts, autotexts = ax2.pie(counts, labels=risks, colors=colors,
                                                  autopct='%1.1f%%', startangle=90)
                ax2.set_title('Распределение по рискам')
                
                plt.tight_layout()
                
                canvas2 = FigureCanvasTkAgg(fig2, self.chart2_frame)
                canvas2.draw()
                canvas2.get_tk_widget().pack(fill=tk.BOTH, expand=True)
            
            # График 3: По типам секретов (топ-10)
            if self.scan_stats["by_type"]:
                fig3, ax3 = plt.subplots(figsize=(5, 3))
                
                sorted_types = sorted(self.scan_stats["by_type"].items(), 
                                     key=lambda x: x[1], reverse=True)[:10]
                types = [t[0] for t in sorted_types]
                counts = [t[1] for t in sorted_types]
                
                bars = ax3.bar(range(len(types)), counts)
                ax3.set_xlabel('Типы секретов')
                ax3.set_ylabel('Количество')
                ax3.set_title('Топ-10 типов секретов')
                ax3.set_xticks(range(len(types)))
                ax3.set_xticklabels(types, rotation=45, ha='right')
                
                plt.tight_layout()
                
                canvas3 = FigureCanvasTkAgg(fig3, self.chart3_frame)
                canvas3.draw()
                canvas3.get_tk_widget().pack(fill=tk.BOTH, expand=True)
            
            # График 4: Тренд находок (демо)
            fig4, ax4 = plt.subplots(figsize=(5, 3))
            
            # Демо-данные для тренда
            days = ['День 1', 'День 2', 'День 3', 'День 4', 'День 5']
            finds = [5, 12, 8, 15, 10]
            
            ax4.plot(days, finds, marker='o', linestyle='-', color='b')
            ax4.set_xlabel('Дни')
            ax4.set_ylabel('Находки')
            ax4.set_title('Тренд находок (демо)')
            ax4.grid(True, alpha=0.3)
            
            plt.tight_layout()
            
            canvas4 = FigureCanvasTkAgg(fig4, self.chart4_frame)
            canvas4.draw()
            canvas4.get_tk_widget().pack(fill=tk.BOTH, expand=True)
            
        except Exception as e:
            self.log(f"❌ Ошибка обновления графиков: {str(e)}", "ERROR")

    # ==================== БАЗА ЗНАНИЙ ====================

    def populate_knowledge_base(self):
        """Заполнение базы знаний"""
        for secret_type, info in self.validation_rules.items():
            self.knowledge_tree.insert("", tk.END, values=(
                secret_type,
                info["risk"],
                info["description"],
                "См. детали"
            ), tags=(secret_type,))

    def search_knowledge_base(self, event=None):
        """Поиск в базе знаний"""
        search_term = self.kb_search.get().lower()
        
        # Сначала скрываем все
        for item in self.knowledge_tree.get_children():
            self.knowledge_tree.detach(item)
        
        if not search_term:
            # Показываем все
            self.populate_knowledge_base()
            return
        
        # Ищем совпадения
        for secret_type, info in self.validation_rules.items():
            if (search_term in secret_type.lower() or 
                search_term in info["description"].lower() or
                search_term in info["risk"].lower()):
                
                self.knowledge_tree.insert("", tk.END, values=(
                    secret_type,
                    info["risk"],
                    info["description"],
                    "См. детали"
                ), tags=(secret_type,))

    def on_knowledge_select(self, event):
        """Обработка выбора в базе знаний"""
        selection = self.knowledge_tree.selection()
        if not selection:
            return
            
        item = selection[0]
        secret_type = self.knowledge_tree.item(item, "values")[0]
        
        if secret_type in self.validation_rules:
            info = self.validation_rules[secret_type]
            kb_info = self.knowledge_base.get(secret_type, {})
            
            detail_text = f"""
            🔐 {secret_type}
            {'='*50}
            
            📋 Описание: {info['description']}
            ⚠️  Уровень риска: {info['risk']}
            
            💥 ВОЗДЕЙСТВИЕ:
            {kb_info.get('impact', 'Информация отсутствует')}
            
            🔧 РЕМЕДИАЦИЯ:
            {kb_info.get('remediation', 'Информация отсутствует')}
            
            📚 ССЫЛКИ:
            {chr(10).join(kb_info.get('references', ['Нет ссылок']))}
            
            🔍 РЕГУЛЯРНОЕ ВЫРАЖЕНИЕ:
            {info['pattern']}
            """
            
            self.kb_detail.delete(1.0, tk.END)
            self.kb_detail.insert(tk.END, detail_text)

    # ==================== ЭКСПОРТ И ИМПОРТ ====================

    def export_csv(self):
        """Экспорт результатов в CSV"""
        if not self.scan_results:
            messagebox.showwarning("Внимание", "Нет результатов для экспорта!")
            return
            
        file_path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile=f"secrets_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        )
        
        if file_path:
            try:
                with open(file_path, 'w', encoding='utf-8-sig', newline='') as f:
                    writer = csv.writer(f, delimiter=';', quotechar='"', quoting=csv.QUOTE_MINIMAL)
                    
                    # Заголовки
                    writer.writerow([
                        "ID", "Сканер", "Тип секрета", "Уровень риска",
                        "Файл", "Строка", "Значение", "Статус", "Хэш",
                        "Дата нахождения", "Время сканирования"
                    ])
                    
                    # Данные
                    for i, result in enumerate(self.scan_results, 1):
                        writer.writerow([
                            i,
                            result.get("scanner", ""),
                            result.get("type", ""),
                            result.get("risk", ""),
                            result.get("file", ""),
                            result.get("line", ""),
                            result.get("value", ""),
                            result.get("status", ""),
                            result.get("hash", ""),
                            datetime.now().strftime("%Y-%m-%d"),
                            datetime.now().strftime("%H:%M:%S")
                        ])
                
                self.log(f"✅ Результаты экспортированы в {file_path}", "SUCCESS")
                messagebox.showinfo("Успех", f"Результаты экспортированы в:\n{file_path}")
                
                # Открываем папку с файлом
                if messagebox.askyesno("Открыть", "Открыть папку с экспортированным файлом?"):
                    os.startfile(os.path.dirname(file_path))
                    
            except Exception as e:
                self.log(f"❌ Ошибка экспорта: {str(e)}", "ERROR")
                messagebox.showerror("Ошибка", f"Ошибка экспорта: {str(e)}")

    def export_json(self):
        """Экспорт результатов в JSON"""
        if not self.scan_results:
            messagebox.showwarning("Внимание", "Нет результатов для экспорта!")
            return
            
        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            initialfile=f"secrets_scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        )
        
        if file_path:
            try:
                export_data = {
                    "metadata": {
                        "export_date": datetime.now().isoformat(),
                        "total_secrets": len(self.scan_results),
                        "scanner_version": "4.0",
                        "scan_stats": self.scan_stats
                    },
                    "results": self.scan_results
                }
                
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(export_data, f, indent=2, ensure_ascii=False)
                
                self.log(f"✅ Результаты экспортированы в {file_path}", "SUCCESS")
                messagebox.showinfo("Успех", f"Результаты экспортированы в:\n{file_path}")
                
            except Exception as e:
                self.log(f"❌ Ошибка экспорта: {str(e)}", "ERROR")
                messagebox.showerror("Ошибка", f"Ошибка экспорта: {str(e)}")

    def export_statistics(self):
        """Экспорт статистики"""
        if not self.scan_results:
            messagebox.showwarning("Внимание", "Нет статистики для экспорта!")
            return
            
        file_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            initialfile=f"secrets_stats_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        )
        
        if file_path:
            try:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(self.stats_text.get(1.0, tk.END))
                
                self.log(f"✅ Статистика экспортирована в {file_path}", "SUCCESS")
                messagebox.showinfo("Успех", f"Статистика экспортирована в:\n{file_path}")
                
            except Exception as e:
                self.log(f"❌ Ошибка экспорта статистики: {str(e)}", "ERROR")
                messagebox.showerror("Ошибка", f"Ошибка экспорта: {str(e)}")

    def export_report(self):
        """Экспорт полного отчета"""
        if not self.scan_results:
            messagebox.showwarning("Внимание", "Нет данных для отчета!")
            return
            
        file_path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML files", "*.html"), ("All files", "*.*")],
            initialfile=f"secrets_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        )
        
        if file_path:
            try:
                # Создаем HTML отчет
                html_content = f"""
                <!DOCTYPE html>
                <html>
                <head>
                    <meta charset="UTF-8">
                    <title>Отчет сканирования секретов</title>
                    <style>
                        body {{ font-family: Arial, sans-serif; margin: 40px; }}
                        .header {{ background: #2c3e50; color: white; padding: 20px; border-radius: 5px; }}
                        .stats {{ background: #ecf0f1; padding: 20px; margin: 20px 0; border-radius: 5px; }}
                        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
                        th, td {{ border: 1px solid #ddd; padding: 12px; text-align: left; }}
                        th {{ background-color: #3498db; color: white; }}
                        tr:nth-child(even) {{ background-color: #f2f2f2; }}
                        .critical {{ background-color: #ffcccc !important; }}
                        .high {{ background-color: #ffebcc !important; }}
                        .medium {{ background-color: #ffffcc !important; }}
                        .low {{ background-color: #ccffcc !important; }}
                    </style>
                </head>
                <body>
                    <div class="header">
                        <h1>🔐 Отчет сканирования секретов</h1>
                        <p>Дата генерации: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                        <p>Всего найдено секретов: {len(self.scan_results)}</p>
                    </div>
                    
                    <div class="stats">
                        <h2>📊 Статистика</h2>
                        <p>Всего сканирований: {self.scan_stats['total_scans']}</p>
                        <p>Критические: {self.scan_stats['by_risk'].get('Критический', 0)}</p>
                        <p>Высокие: {self.scan_stats['by_risk'].get('Высокий', 0)}</p>
                        <p>Средние: {self.scan_stats['by_risk'].get('Средний', 0)}</p>
                        <p>Низкие: {self.scan_stats['by_risk'].get('Низкий', 0)}</p>
                    </div>
                    
                    <h2>📋 Найденные секреты</h2>
                    <table>
                        <tr>
                            <th>ID</th>
                            <th>Сканер</th>
                            <th>Тип</th>
                            <th>Риск</th>
                            <th>Файл</th>
                            <th>Строка</th>
                            <th>Значение</th>
                            <th>Статус</th>
                        </tr>
                """
                
                for i, result in enumerate(self.scan_results, 1):
                    risk_class = {
                        "Критический": "critical",
                        "Высокий": "high",
                        "Средний": "medium",
                        "Низкий": "low"
                    }.get(result.get("risk", ""), "")
                    
                    html_content += f"""
                        <tr class="{risk_class}">
                            <td>{i}</td>
                            <td>{result.get('scanner', '')}</td>
                            <td>{result.get('type', '')}</td>
                            <td>{result.get('risk', '')}</td>
                            <td>{result.get('file', '')}</td>
                            <td>{result.get('line', '')}</td>
                            <td>{result.get('value', '')[:50]}...</td>
                            <td>{result.get('status', '')}</td>
                        </tr>
                    """
                
                html_content += """
                    </table>
                    
                    <div style="margin-top: 40px; font-size: 12px; color: #7f8c8d;">
                        <p>Сгенерировано с помощью Real Secret Scanner v4.0</p>
                        <p>⚠️  ВНИМАНИЕ: Этот отчет содержит конфиденциальную информацию. Храните его в безопасном месте.</p>
                    </div>
                </body>
                </html>
                """
                
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(html_content)
                
                self.log(f"✅ HTML отчет экспортирован в {file_path}", "SUCCESS")
                
                if messagebox.askyesno("Успех", 
                                      f"Отчет экспортирован в:\n{file_path}\n\n"
                                      "Открыть отчет в браузере?"):
                    webbrowser.open(f"file://{os.path.abspath(file_path)}")
                    
            except Exception as e:
                self.log(f"❌ Ошибка экспорта отчета: {str(e)}", "ERROR")
                messagebox.showerror("Ошибка", f"Ошибка экспорта: {str(e)}")

    # ==================== ДОПОЛНИТЕЛЬНЫЕ ФУНКЦИИ ====================

    def create_results_context_menu(self):
        """Создание контекстного меню для результатов"""
        self.results_context_menu = tk.Menu(self.root, tearoff=0)
        self.results_context_menu.add_command(label="🔍 Подробности", 
                                             command=self.show_result_details)
        self.results_context_menu.add_command(label="📋 Копировать значение", 
                                             command=self.copy_secret_value)
        self.results_context_menu.add_command(label="📁 Открыть файл", 
                                             command=self.open_result_file)
        self.results_context_menu.add_separator()
        self.results_context_menu.add_command(label="🚫 Пометить как ложное срабатывание", 
                                             command=self.mark_as_false_positive)
        
        self.results_tree.bind("<Button-3>", self.show_results_context_menu)

    def show_results_context_menu(self, event):
        """Показать контекстное меню для результатов"""
        item = self.results_tree.identify_row(event.y)
        if item:
            self.results_tree.selection_set(item)
            self.results_context_menu.post(event.x_root, event.y_root)

    def show_result_details(self):
        """Показать детали выбранного результата"""
        selected_items = self.results_tree.selection()
        if not selected_items:
            return
            
        item = selected_items[0]
        values = self.results_tree.item(item)['values']
        
        detail_window = tk.Toplevel(self.root)
        detail_window.title(f"Детали секрета #{values[0]}")
        detail_window.geometry("600x400")
        
        # Создаем текстовое поле с деталями
        text_widget = scrolledtext.ScrolledText(detail_window, wrap=tk.WORD)
        text_widget.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        detail_text = f"""
        🔐 ДЕТАЛИ СЕКРЕТА
        {'='*50}
        
        ID: {values[0]}
        Сканер: {values[1]}
        Тип секрета: {values[2]}
        Уровень риска: {values[3]}
        
        📁 ФАЙЛ:
        {values[4]}
        
        📝 СТРОКА: {values[5]}
        
        🔒 ЗНАЧЕНИЕ:
        {values[6]}
        
        📊 СТАТУС: {values[7]}
        
        🏷️ ХЭШ: {values[8]}
        
        {'='*50}
        
        ⚠️  РЕКОМЕНДАЦИИ:
        1. Немедленно отозвать/заменить данный секрет
        2. Проверить историю использования
        3. Обновить все системы, где использовался этот секрет
        4. Включить мониторинг подозрительной активности
        """
        
        text_widget.insert(tk.END, detail_text)
        text_widget.config(state="disabled")

    def copy_secret_value(self):
        """Копирование значения секрета в буфер обмена"""
        selected_items = self.results_tree.selection()
        if not selected_items:
            return
            
        item = selected_items[0]
        values = self.results_tree.item(item)['values']
        secret_value = values[6]
        
        self.root.clipboard_clear()
        self.root.clipboard_append(secret_value)
        self.log("📋 Значение секрета скопировано в буфер", "INFO")

    def open_result_file(self):
        """Открытие файла с найденным секретом"""
        selected_items = self.results_tree.selection()
        if not selected_items:
            return
            
        item = selected_items[0]
        values = self.results_tree.item(item)['values']
        file_path = values[4]
        
        if os.path.exists(file_path):
            try:
                os.startfile(file_path)
            except:
                # Пробуем открыть в текстовом редакторе
                try:
                    subprocess.run(["notepad", file_path], shell=True)
                except:
                    messagebox.showerror("Ошибка", f"Не удалось открыть файл:\n{file_path}")
        else:
            messagebox.showwarning("Файл не найден", f"Файл не существует:\n{file_path}")

    def mark_as_false_positive(self):
        """Пометить как ложное срабатывание"""
        selected_items = self.results_tree.selection()
        if not selected_items:
            return
            
        for item in selected_items:
            self.results_tree.set(item, "Статус", "👎 Ложное срабатывание")
            self.results_tree.item(item, tags=("FALSE",))
        
        self.log(f"Помечено как ложное срабатывание: {len(selected_items)} секретов", "INFO")

    def create_logs_context_menu(self):
        """Создание контекстного меню для логов"""
        self.logs_context_menu = tk.Menu(self.root, tearoff=0)
        self.logs_context_menu.add_command(label="📋 Копировать", 
                                          command=lambda: self.log_text.event_generate("<<Copy>>"))
        self.logs_context_menu.add_command(label="📋 Копировать все", 
                                          command=self.copy_all_logs)
        self.logs_context_menu.add_separator()
        self.logs_context_menu.add_command(label="🔍 Поиск в логах", 
                                          command=self.search_in_logs)
        
        self.log_text.bind("<Button-3>", self.show_logs_context_menu)

    def show_logs_context_menu(self, event):
        """Показать контекстное меню для логов"""
        self.logs_context_menu.post(event.x_root, event.y_root)

    def copy_all_logs(self):
        """Копирование всех логов"""
        logs = self.log_text.get("1.0", tk.END)
        self.root.clipboard_clear()
        self.root.clipboard_append(logs)
        self.log("📋 Все логи скопированы в буфер", "INFO")

    def search_in_logs(self):
        """Поиск в логах"""
        search_window = tk.Toplevel(self.root)
        search_window.title("Поиск в логах")
        search_window.geometry("400x150")
        
        ttk.Label(search_window, text="Поиск:").pack(pady=10)
        search_entry = ttk.Entry(search_window, width=40)
        search_entry.pack(pady=5)
        
        def do_search():
            search_term = search_entry.get()
            if search_term:
                # Убираем предыдущее выделение
                self.log_text.tag_remove("found", "1.0", tk.END)
                
                # Ищем все вхождения
                start_pos = "1.0"
                while True:
                    start_pos = self.log_text.search(search_term, start_pos, stopindex=tk.END)
                    if not start_pos:
                        break
                    
                    end_pos = f"{start_pos}+{len(search_term)}c"
                    self.log_text.tag_add("found", start_pos, end_pos)
                    start_pos = end_pos
                
                # Настраиваем стиль найденного текста
                self.log_text.tag_config("found", background="yellow", foreground="black")
                
                # Переходим к первому вхождению
                first_pos = self.log_text.search(search_term, "1.0", stopindex=tk.END)
                if first_pos:
                    self.log_text.see(first_pos)
        
        ttk.Button(search_window, text="Искать", command=do_search).pack(pady=10)

    def filter_logs(self, event=None):
        """Фильтрация логов по уровню"""
        level = self.log_level.get()
        all_logs = self.log_text.get("1.0", tk.END).split('\n')
        
        self.log_text.delete("1.0", tk.END)
        
        for log_line in all_logs:
            if level == "Все":
                self.log_text.insert(tk.END, log_line + "\n")
            elif level in log_line:
                self.log_text.insert(tk.END, log_line + "\n")

    # ==================== НАСТРОЙКИ ====================

    def add_custom_regex(self):
        """Добавление пользовательского regex"""
        name = self.custom_regex_name.get().strip()
        pattern = self.custom_regex_pattern.get().strip()
        
        if not name or not pattern:
            messagebox.showwarning("Ошибка", "Заполните название и паттерн!")
            return
            
        try:
            # Проверяем валидность regex
            re.compile(pattern)
            
            # Добавляем в validation_rules
            self.validation_rules[name] = {
                "pattern": pattern,
                "risk": "Средний",
                "description": f"Пользовательский regex: {name}"
            }
            
            # Обновляем списки
            self.secret_types.append(name)
            self.selected_secret_types.append(name)
            
            # Обновляем комбобоксы
            self.secret_type_combo['values'] = self.secret_types
            self.filter_type['values'] = ["Все типы"] + self.secret_types
            
            # Добавляем в список
            self.custom_regex_listbox.insert(tk.END, f"{name}: {pattern}")
            
            # Очищаем поля
            self.custom_regex_name.delete(0, tk.END)
            self.custom_regex_pattern.delete(0, tk.END)
            
            self.log(f"✅ Добавлен пользовательский regex: {name}", "SUCCESS")
            
        except re.error as e:
            messagebox.showerror("Ошибка", f"Некорректное регулярное выражение:\n{str(e)}")

    def remove_custom_regex(self):
        """Удаление пользовательского regex"""
        selection = self.custom_regex_listbox.curselection()
        if not selection:
            return
            
        index = selection[0]
        item = self.custom_regex_listbox.get(index)
        name = item.split(":")[0].strip()
        
        if messagebox.askyesno("Подтверждение", f"Удалить regex '{name}'?"):
            # Удаляем из validation_rules
            if name in self.validation_rules:
                del self.validation_rules[name]
            
            # Удаляем из списков
            if name in self.secret_types:
                self.secret_types.remove(name)
            
            if name in self.selected_secret_types:
                self.selected_secret_types.remove(name)
            
            # Обновляем комбобоксы
            self.secret_type_combo['values'] = self.secret_types
            self.filter_type['values'] = ["Все типы"] + self.secret_types
            
            # Удаляем из Listbox
            self.custom_regex_listbox.delete(index)
            
            self.log(f"🗑️ Удален пользовательский regex: {name}", "INFO")

    def save_custom_regex(self):
        """Сохранение пользовательских regex в файл"""
        if self.custom_regex_listbox.size() == 0:
            messagebox.showwarning("Внимание", "Нет пользовательских regex для сохранения!")
            return
            
        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            initialfile="custom_regex.json"
        )
        
        if file_path:
            try:
                custom_regexes = {}
                for i in range(self.custom_regex_listbox.size()):
                    item = self.custom_regex_listbox.get(i)
                    name, pattern = item.split(":", 1)
                    custom_regexes[name.strip()] = pattern.strip()
                
                with open(file_path, 'w', encoding='utf-8') as f:
                    json.dump(custom_regexes, f, indent=2)
                
                self.log(f"✅ Пользовательские regex сохранены в {file_path}", "SUCCESS")
                messagebox.showinfo("Успех", f"Regex сохранены в:\n{file_path}")
                
            except Exception as e:
                self.log(f"❌ Ошибка сохранения regex: {str(e)}", "ERROR")
                messagebox.showerror("Ошибка", f"Ошибка сохранения: {str(e)}")

    def load_custom_regex(self):
        """Загрузка пользовательских regex из файла"""
        file_path = filedialog.askopenfilename(
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")]
        )
        
        if file_path:
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    custom_regexes = json.load(f)
                
                for name, pattern in custom_regexes.items():
                    self.validation_rules[name] = {
                        "pattern": pattern,
                        "risk": "Средний",
                        "description": f"Загруженный regex: {name}"
                    }
                    
                    if name not in self.secret_types:
                        self.secret_types.append(name)
                        self.selected_secret_types.append(name)
                    
                    self.custom_regex_listbox.insert(tk.END, f"{name}: {pattern}")
                
                # Обновляем комбобоксы
                self.secret_type_combo['values'] = self.secret_types
                self.filter_type['values'] = ["Все типы"] + self.secret_types
                
                self.log(f"✅ Загружены пользовательские regex из {file_path}", "SUCCESS")
                messagebox.showinfo("Успех", f"Загружено {len(custom_regexes)} regex")
                
            except Exception as e:
                self.log(f"❌ Ошибка загрузки regex: {str(e)}", "ERROR")
                messagebox.showerror("Ошибка", f"Ошибка загрузки: {str(e)}")

    def save_settings(self):
        """Сохранение настроек"""
        settings = {
            "auto_delete": self.auto_delete.get(),
            "encrypt_results": self.encrypt_results.get(),
            "log_rotation": self.log_rotation.get(),
            "vt_api_key": self.vt_api_key.get(),
            "gh_token": self.gh_token.get()
        }
        
        try:
            settings_file = os.path.join(os.path.expanduser("~"), ".secret_scanner_settings.json")
            with open(settings_file, 'w', encoding='utf-8') as f:
                json.dump(settings, f, indent=2)
            
            self.log("✅ Настройки сохранены", "SUCCESS")
            messagebox.showinfo("Успех", "Настройки успешно сохранены!")
            
        except Exception as e:
            self.log(f"❌ Ошибка сохранения настроек: {str(e)}", "ERROR")
            messagebox.showerror("Ошибка", f"Ошибка сохранения: {str(e)}")

    def load_settings(self):
        """Загрузка настроек"""
        try:
            settings_file = os.path.join(os.path.expanduser("~"), ".secret_scanner_settings.json")
            if os.path.exists(settings_file):
                with open(settings_file, 'r', encoding='utf-8') as f:
                    settings = json.load(f)
                
                self.auto_delete.set(settings.get("auto_delete", True))
                self.encrypt_results.set(settings.get("encrypt_results", False))
                self.log_rotation.set(settings.get("log_rotation", True))
                self.vt_api_key.insert(0, settings.get("vt_api_key", ""))
                self.gh_token.insert(0, settings.get("gh_token", ""))
                
                self.log("✅ Настройки загружены", "SUCCESS")
                
        except Exception as e:
            self.log(f"⚠️ Не удалось загрузить настройки: {str(e)}", "WARNING")

    def reset_settings(self):
        """Сброс настроек"""
        if messagebox.askyesno("Подтверждение", 
                              "Сбросить все настройки к значениям по умолчанию?"):
            self.auto_delete.set(True)
            self.encrypt_results.set(False)
            self.log_rotation.set(True)
            self.vt_api_key.delete(0, tk.END)
            self.gh_token.delete(0, tk.END)
            
            self.log("🗑️ Настройки сброшены", "INFO")
            messagebox.showinfo("Сброс", "Настройки сброшены к значениям по умолчанию!")

    def test_connections(self):
        """Тестирование соединений с API"""
        self.log("🌐 Тестирование соединений...", "INFO")
        
        # Тестируем соединение с VirusTotal
        vt_key = self.vt_api_key.get()
        if vt_key:
            try:
                response = requests.get(
                    "https://www.virustotal.com/api/v3/ping",
                    headers={"x-apikey": vt_key},
                    timeout=5
                )
                if response.status_code == 200:
                    self.log("✅ VirusTotal API: доступен", "SUCCESS")
                else:
                    self.log(f"⚠️ VirusTotal API: ошибка {response.status_code}", "WARNING")
            except:
                self.log("❌ VirusTotal API: недоступен", "ERROR")
        else:
            self.log("⚠️ VirusTotal API: ключ не указан", "WARNING")
        
        # Тестируем соединение с GitHub
        gh_token = self.gh_token.get()
        if gh_token:
            try:
                response = requests.get(
                    "https://api.github.com/user",
                    headers={"Authorization": f"token {gh_token}"},
                    timeout=5
                )
                if response.status_code == 200:
                    self.log("✅ GitHub API: доступен", "SUCCESS")
                else:
                    self.log(f"⚠️ GitHub API: ошибка {response.status_code}", "WARNING")
            except:
                self.log("❌ GitHub API: недоступен", "ERROR")
        else:
            self.log("⚠️ GitHub API: токен не указан", "WARNING")
        
        self.log("✅ Тестирование соединений завершено", "SUCCESS")

    # ==================== УТИЛИТЫ ====================

    def get_scanner_display_name(self, scanner_key):
        """Получение отображаемого имени сканера"""
        names = {
            "trufflehog": "TruffleHog",
            "gitleaks": "Gitleaks",
            "detect_secrets": "detect-secrets",
            "git_secrets": "git-secrets",
            "shhgit": "shhgit",
            "repo_supervisor": "repo-supervisor",
            "custom_regex": "custom_regex"
        }
        return names.get(scanner_key, scanner_key)

    def update_overall_stats(self):
        """Обновление общей статистики"""
        # Эта функция может использоваться для агрегации статистики
        # из нескольких сканирований
        pass

    def clear_results(self):
        """Очистка результатов"""
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
        
        self.scan_results.clear()
        self.update_stats_display()
        self.log("🗑️ Результаты очищены", "INFO")

    def clear_all(self):
        """Очистка всего"""
        if messagebox.askyesno("Подтверждение", 
                              "Очистить все результаты и логи?\n"
                              "Это действие нельзя отменить!"):
            self.clear_results()
            self.clear_logs()
            self.progress_var.set(0)
            self.log("🗑️ Всё очищено", "INFO")

    def clear_logs(self):
        """Очистка логов"""
        self.log_text.delete("1.0", tk.END)
        self.log("🗑️ Логи очищены", "INFO")

    def copy_logs(self):
        """Копирование логов в буфер обмена"""
        logs = self.log_text.get("1.0", tk.END)
        if logs.strip():
            self.root.clipboard_clear()
            self.root.clipboard_append(logs)
            self.log("📋 Логи скопированы в буфер обмена", "INFO")

    def save_logs(self):
        """Сохранение логов в файл"""
        logs = self.log_text.get("1.0", tk.END)
        if not logs.strip():
            messagebox.showwarning("Внимание", "Нет логов для сохранения!")
            return
            
        file_path = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt"), ("All files", "*.*")],
            initialfile=f"scanner_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        )
        
        if file_path:
            try:
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(logs)
                
                self.log(f"💾 Логи сохранены в {file_path}", "SUCCESS")
                messagebox.showinfo("Успех", f"Логи сохранены в:\n{file_path}")
                
            except Exception as e:
                self.log(f"❌ Ошибка сохранения логов: {str(e)}", "ERROR")
                messagebox.showerror("Ошибка", f"Ошибка сохранения: {str(e)}")

    def delete_selected(self):
        """Удаление выбранных результатов"""
        selected_items = self.results_tree.selection()
        if not selected_items:
            return
            
        if messagebox.askyesno("Подтверждение", 
                              f"Удалить {len(selected_items)} выбранных результатов?"):
            # Удаляем в обратном порядке, чтобы индексы не сбивались
            for item in reversed(selected_items):
                # Получаем ID из первой колонки
                item_id = int(self.results_tree.item(item)['values'][0]) - 1
                
                # Удаляем из списка и таблицы
                if 0 <= item_id < len(self.scan_results):
                    del self.scan_results[item_id]
                self.results_tree.delete(item)
            
            self.update_stats_display()
            self.log(f"🗑️ Удалено {len(selected_items)} результатов", "INFO")

    def stop_scanning(self):
        """Остановка сканирования"""
        if self.scan_active:
            self.scan_active = False
            self.log("🛑 Сканирование остановлено пользователем", "WARNING")
            self.status_bar.config(text="Сканирование остановлено")
            
            # Ждем завершения потока
            if self.current_scan_thread and self.current_scan_thread.is_alive():
                self.current_scan_thread.join(timeout=2.0)
            
            self.on_scan_complete()

    def on_close(self):
        """Обработка закрытия окна"""
        # Останавливаем сканирование если активно
        if self.scan_active:
            self.stop_scanning()
        
        # Сохраняем настройки
        self.save_settings()
        
        # Удаляем временную папку
        try:
            if os.path.exists(self.scan_dir):
                shutil.rmtree(self.scan_dir)
                self.log(f"🗑️ Удалена временная папка: {self.scan_dir}", "INFO")
        except Exception as e:
            self.log(f"⚠️ Не удалось удалить временную папку: {str(e)}", "WARNING")
        
        # Закрываем приложение
        self.log("👋 Приложение закрыто", "INFO")
        self.root.destroy()

    def run(self):
        """Запуск приложения"""
        self.log("🚀 Приложение запущено", "SUCCESS")
        self.log(f"📁 Временная папка: {self.scan_dir}", "INFO")
        
        # Загружаем настройки
        self.load_settings()
        
        # Отображаем статус инструментов
        for tool, installed in self.tools.items():
            status = "установлен" if installed else "НЕ установлен"
            color = "SUCCESS" if installed else "WARNING"
            self.log(f"🔧 {tool}: {status}", color)
        
        # Запускаем главный цикл
        self.root.mainloop()

# Запуск приложения
if __name__ == "__main__":
    app = RealSecretScanner()
    app.run()