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
import hashlib
import base64
import random
import string

class RealSecretScanner:
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("🔐 КРИПТО-СКАНЕР СЕКРЕТОВ v5.0")
        self.root.geometry("1700x950")
        
        # Временная папка для сканирования
        self.scan_dir = tempfile.mkdtemp(prefix="crypto_scan_")
        
        # Очередь для логов
        self.log_queue = queue.Queue()
        
        # База данных паттернов (основное!)
        self.patterns_database = self.load_patterns_database()
        
        # Проверяем инструменты
        self.tools = self.check_tools()
        
        # Данные сканирования
        self.scan_results = []
        self.current_scan_thread = None
        self.scan_active = False
        
        # Выбранные типы секретов
        self.secret_types = list(self.patterns_database.keys())
        self.selected_secret_types = self.secret_types.copy()
        
        # База знаний с описаниями
        self.knowledge_base = self.load_knowledge_base()
        
        # Статистика
        self.scan_stats = {
            "total_scans": 0,
            "total_secrets": 0,
            "by_scanner": {},
            "by_risk": {},
            "by_category": {}
        }
        
        # Карта: сканер → какие типы секретов он ищет
        self.scanner_coverage = self.create_scanner_coverage_map()
        
        # Создаем интерфейс
        self.create_ui()
        
        # Запускаем обработчик логов
        self.process_logs()
        
        self.log("🚀 Крипто-сканер секретов инициализирован", "SUCCESS")

    def load_patterns_database(self):
        """Загрузка базы данных паттернов (САМОЕ ВАЖНОЕ!)"""
        patterns = {
            # ==================== КРИПТОВАЛЮТЫ ====================
            "Bitcoin_Private_Key": {
                "pattern": r'(5[HJK][1-9A-HJ-NP-Za-km-z]{49}|L[1-9A-HJ-NP-Za-km-z]{51})',
                "risk": "Критический",
                "category": "Криптовалюты",
                "description": "Приватный ключ Bitcoin (WIF формат)",
                "examples": ["5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF", "L3p8oAcQTtuokSCRHQ7i4MhjWc9zornvpJLfmg62sYpLRJF9woSu"]
            },
            "Bitcoin_Address": {
                "pattern": r'(1|3)[A-Za-z0-9]{25,34}|bc1[a-z0-9]{39,59}',
                "risk": "Высокий",
                "category": "Криптовалюты",
                "description": "Bitcoin адрес",
                "examples": ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"]
            },
            "Ethereum_Private_Key": {
                "pattern": r'0x[a-fA-F0-9]{64}',
                "risk": "Критический",
                "category": "Криптовалюты",
                "description": "Приватный ключ Ethereum (64 hex символа)",
                "examples": ["0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"]
            },
            "Ethereum_Address": {
                "pattern": r'0x[a-fA-F0-9]{40}',
                "risk": "Высокий",
                "category": "Криптовалюты",
                "description": "Ethereum адрес",
                "examples": ["0x742d35Cc6634C0532925a3b844Bc9e90F1f902d9"]
            },
            "Mnemonic_Phrase": {
                "pattern": r'(\b[a-z]+\b\s+){11,23}\b[a-z]+\b',
                "risk": "Критический",
                "category": "Криптовалюты",
                "description": "Seed фраза (12/24 слова)",
                "examples": ["abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"]
            },
            "Solana_Private_Key": {
                "pattern": r'[1-9A-HJ-NP-Za-km-z]{87,88}',
                "risk": "Критический",
                "category": "Криптовалюты",
                "description": "Приватный ключ Solana",
                "examples": ["5MaiiCavjCmn9Hs1o3eznqDEhRwxo7pXiAYez7keQUviUkauRiTMD8DrESdrNjN8zd9mTmVhRvBJeg5vhyvgrAhG"]
            },
            "Tron_Private_Key": {
                "pattern": r'[A-Fa-f0-9]{64}',
                "risk": "Критический",
                "category": "Криптовалюты",
                "description": "Приватный ключ Tron",
                "examples": ["A0C65D58E3BC2E6B5E5A6C3D8F1B0E4A2C7B8D9E0F1A2B3C4D5E6F7A8B9C0D1E2"]
            },
            "Monero_Private_Key": {
                "pattern": r'[0-9A-Fa-f]{64}',
                "risk": "Критический",
                "category": "Криптовалюты",
                "description": "Приватный ключ Monero",
                "examples": ["1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"]
            },
            
            # ==================== БАНКОВСКИЕ КАРТЫ ====================
            "Credit_Card_VISA": {
                "pattern": r'4[0-9]{12}(?:[0-9]{3})?',
                "risk": "Критический",
                "category": "Банковские карты",
                "description": "Номер карты VISA",
                "examples": ["4111111111111111", "4012888888881881"]
            },
            "Credit_Card_MasterCard": {
                "pattern": r'5[1-5][0-9]{14}',
                "risk": "Критический",
                "category": "Банковские карты",
                "description": "Номер карты MasterCard",
                "examples": ["5555555555554444", "5105105105105100"]
            },
            "Credit_Card_Amex": {
                "pattern": r'3[47][0-9]{13}',
                "risk": "Критический",
                "category": "Банковские карты",
                "description": "Номер карты American Express",
                "examples": ["378282246310005", "371449635398431"]
            },
            "CVV_Code": {
                "pattern": r'\b[0-9]{3,4}\b',
                "risk": "Критический",
                "category": "Банковские карты",
                "description": "CVV код карты",
                "examples": ["123", "1234"]
            },
            
            # ==================== ПРОМОКОДЫ И ПОДАРОЧНЫЕ КАРТЫ ====================
            "GiftCard_Code": {
                "pattern": r'[A-Z0-9]{4,}-[A-Z0-9]{4,}-[A-Z0-9]{4,}-[A-Z0-9]{4,}',
                "risk": "Средний",
                "category": "Промокоды",
                "description": "Код подарочной карты",
                "examples": ["ABCD-1234-EFGH-5678", "GIFT-CARD-CODE-2023"]
            },
            "Promo_Code": {
                "pattern": r'\b(?:PROMO|CODE|DISCOUNT|OFFER)[A-Z0-9]{4,12}\b',
                "risk": "Низкий",
                "category": "Промокоды",
                "description": "Промокод",
                "examples": ["PROMO2023", "DISCOUNT50", "SUMMERSALE"]
            },
            "Steam_Key": {
                "pattern": r'[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}',
                "risk": "Средний",
                "category": "Промокоды",
                "description": "Ключ Steam",
                "examples": ["ABCDE-12345-FGHIJ", "5ABCD-EFGHI-JKLMN"]
            },
            
            # ==================== SSL/TLS СЕРТИФИКАТЫ ====================
            "SSL_Private_Key": {
                "pattern": r'-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----[A-Za-z0-9+/=\s]+-----END (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----',
                "risk": "Критический",
                "category": "Сертификаты",
                "description": "Приватный ключ SSL/TLS",
                "examples": ["-----BEGIN RSA PRIVATE KEY-----\nMIIEow..."]
            },
            "SSL_Certificate": {
                "pattern": r'-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----',
                "risk": "Высокий",
                "category": "Сертификаты",
                "description": "SSL/TLS сертификат",
                "examples": ["-----BEGIN CERTIFICATE-----\nMIIDXT..."]
            },
            "PFX_P12_File": {
                "pattern": r'-----BEGIN PKCS12-----[A-Za-z0-9+/=\s]+-----END PKCS12-----',
                "risk": "Критический",
                "category": "Сертификаты",
                "description": "PKCS#12 файл",
                "examples": []
            },
            
            # ==================== АУТЕНТИФИКАЦИЯ ====================
            "AWS_Access_Key": {
                "pattern": r'AKIA[0-9A-Z]{16}',
                "risk": "Критический",
                "category": "API Ключи",
                "description": "AWS Access Key ID",
                "examples": ["AKIAIOSFODNN7EXAMPLE"]
            },
            "AWS_Secret_Key": {
                "pattern": r'(?i)aws_secret_access_key[\s=:]+["\']?([A-Za-z0-9+/]{40})["\']?',
                "risk": "Критический",
                "category": "API Ключи",
                "description": "AWS Secret Access Key",
                "examples": ["wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"]
            },
            "GitHub_Token": {
                "pattern": r'(?i)(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59})',
                "risk": "Высокий",
                "category": "API Ключи",
                "description": "GitHub Personal Access Token",
                "examples": ["ghp_abcdefghijklmnopqrstuvwxyz0123456789"]
            },
            "Stripe_API_Key": {
                "pattern": r'(?i)(sk_live_[0-9a-zA-Z]{24}|rk_live_[0-9a-zA-Z]{24})',
                "risk": "Критический",
                "category": "API Ключи",
                "description": "Stripe Secret Key",
                "examples": ["sk_live_123456789012345678901234"]
            },
            "Google_API_Key": {
                "pattern": r'AIza[0-9A-Za-z\-_]{35}',
                "risk": "Средний",
                "category": "API Ключи",
                "description": "Google API Key",
                "examples": ["AIzaSyB_1234567890abcdefghijklmnopqrstuvwxyz"]
            },
            "JWT_Token": {
                "pattern": r'eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+',
                "risk": "Средний",
                "category": "Токены",
                "description": "JSON Web Token",
                "examples": ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"]
            },
            
            # ==================== БАЗЫ ДАННЫХ ====================
            "Database_URL": {
                "pattern": r'(?i)(postgresql|mysql|mongodb|redis)://[a-zA-Z0-9_]+:[^@\s]+@[a-zA-Z0-9.-]+:[0-9]+/[a-zA-Z0-9_]+',
                "risk": "Критический",
                "category": "Базы данных",
                "description": "Database Connection String",
                "examples": ["postgresql://user:password@localhost:5432/database"]
            },
            "Redis_URL": {
                "pattern": r'redis://[a-zA-Z0-9]+:[^@\s]+@[a-zA-Z0-9.-]+:[0-9]+',
                "risk": "Высокий",
                "category": "Базы данных",
                "description": "Redis Connection String",
                "examples": ["redis://:password@localhost:6379"]
            },
            
            # ==================== ПАРОЛИ ====================
            "Password_in_Code": {
                "pattern": r'(?i)(password|passwd|pwd|secret)[\s=:]+["\']?([^"\'\s]{8,})["\']?',
                "risk": "Высокий",
                "category": "Пароли",
                "description": "Пароль в коде",
                "examples": ["password = 'SuperSecret123'"]
            },
            
            # ==================== КОНФИГУРАЦИОННЫЕ ФАЙЛЫ ====================
            "Env_File_Secrets": {
                "pattern": r'(?i)(API_KEY|SECRET_KEY|ACCESS_KEY|PASSWORD|TOKEN)[\s=:]+["\']?([^"\'\n]+)["\']?',
                "risk": "Высокий",
                "category": "Конфигурация",
                "description": "Секреты в .env файлах",
                "examples": ["API_KEY=abc123def456", "SECRET_KEY=super-secret-value"]
            },
            
            # ==================== ДРУГИЕ ====================
            "IP_Address": {
                "pattern": r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
                "risk": "Низкий",
                "category": "Сеть",
                "description": "IP адрес",
                "examples": ["192.168.1.1", "10.0.0.1"]
            },
            "Email_Address": {
                "pattern": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
                "risk": "Низкий",
                "category": "Персональные данные",
                "description": "Email адрес",
                "examples": ["user@example.com"]
            }
        }
        
        return patterns

    def create_scanner_coverage_map(self):
        """Карта покрытия: какие сканеры какие типы секретов ищут"""
        coverage = {
            "trufflehog": [
                "AWS_Access_Key", "AWS_Secret_Key", "GitHub_Token", "Stripe_API_Key",
                "Google_API_Key", "JWT_Token", "Database_URL", "Password_in_Code",
                "SSL_Private_Key", "SSL_Certificate"
            ],
            "gitleaks": [
                "AWS_Access_Key", "AWS_Secret_Key", "GitHub_Token", "Stripe_API_Key",
                "Google_API_Key", "Database_URL", "Password_in_Code", "Env_File_Secrets",
                "JWT_Token"
            ],
            "detect_secrets": [
                "AWS_Access_Key", "AWS_Secret_Key", "GitHub_Token", "Stripe_API_Key",
                "Google_API_Key", "Database_URL", "Password_in_Code", "SSL_Private_Key"
            ],
            "git_secrets": [
                "AWS_Access_Key", "AWS_Secret_Key"
            ],
            "custom_regex": self.secret_types,  # Все типы
            "crypto_scanner": [
                "Bitcoin_Private_Key", "Bitcoin_Address", "Ethereum_Private_Key",
                "Ethereum_Address", "Mnemonic_Phrase", "Solana_Private_Key",
                "Tron_Private_Key", "Monero_Private_Key"
            ],
            "banking_scanner": [
                "Credit_Card_VISA", "Credit_Card_MasterCard", "Credit_Card_Amex",
                "CVV_Code", "GiftCard_Code"
            ]
        }
        return coverage

    def load_knowledge_base(self):
        """Загрузка базы знаний"""
        kb = {}
        for secret_type, info in self.patterns_database.items():
            kb[secret_type] = {
                "description": info["description"],
                "risk": info["risk"],
                "category": info["category"],
                "impact": self.get_impact_description(secret_type),
                "remediation": self.get_remediation_steps(secret_type),
                "references": self.get_references(secret_type),
                "pattern": info["pattern"]
            }
        return kb

    def get_impact_description(self, secret_type):
        """Получение описания воздействия"""
        impacts = {
            "Критический": "Полная компрометация системы/средств",
            "Высокий": "Значительный финансовый/репутационный ущерб",
            "Средний": "Ограниченный доступ к сервисам",
            "Низкий": "Минимальный риск"
        }
        risk = self.patterns_database[secret_type]["risk"]
        return impacts.get(risk, "Риск не определен")

    def get_remediation_steps(self, secret_type):
        """Получение шагов исправления"""
        category = self.patterns_database[secret_type]["category"]
        
        if category == "Криптовалюты":
            return "1. Немедленно перенести средства на новый кошелек\n2. Сгенерировать новые ключи\n3. Уведомить биржи при необходимости\n4. Мониторить транзакции"
        elif category == "Банковские карты":
            return "1. Заблокировать карту немедленно\n2. Уведомить банк\n3. Подать заявку на новую карту\n4. Проверить выписки по карте"
        elif category == "API Ключи":
            return "1. Отозвать ключ немедленно\n2. Сгенерировать новый ключ\n3. Обновить все системы\n4. Включить 2FA"
        elif category == "Сертификаты":
            return "1. Отозвать сертификат\n2. Сгенерировать новый ключ\n3. Перевыпустить сертификат\n4. Обновить на всех серверах"
        else:
            return "1. Отозвать/изменить секрет\n2. Провести аудит использования\n3. Обновить системы\n4. Настроить мониторинг"

    def get_references(self, secret_type):
        """Получение ссылок на документацию"""
        refs = []
        category = self.patterns_database[secret_type]["category"]
        
        if category == "Криптовалюты":
            refs = [
                "https://bitcoin.org/",
                "https://ethereum.org/",
                "https://www.getmonero.org/",
                "https://solana.com/"
            ]
        elif category == "Банковские карты":
            refs = [
                "https://www.visa.com/",
                "https://www.mastercard.com/",
                "https://www.americanexpress.com/"
            ]
        elif "AWS" in secret_type:
            refs = ["https://aws.amazon.com/security/"]
        elif "GitHub" in secret_type:
            refs = ["https://docs.github.com/en/authentication"]
        
        return refs

    def check_tools(self):
        """Проверка установленных инструментов"""
        tools = {}
        
        # Существующие инструменты
        for tool in ["trufflehog", "gitleaks", "detect-secrets", "git-secrets"]:
            try:
                subprocess.run([tool, "--version"], capture_output=True, text=True, shell=True)
                tools[tool] = True
            except:
                tools[tool] = False
        
        # Новые специализированные сканеры
        tools["crypto_scanner"] = True  # Встроенный в наше приложение
        tools["banking_scanner"] = True  # Встроенный в наше приложение
        tools["custom_regex"] = True  # Всегда доступен
        
        return tools

    def log(self, message, level="INFO"):
        """Добавление сообщения в лог"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        colors = {
            "INFO": "📝",
            "SUCCESS": "✅",
            "WARNING": "⚠️",
            "ERROR": "❌",
            "CRITICAL": "🚨"
        }
        prefix = colors.get(level, "📝")
        self.log_queue.put(f"[{timestamp}] {prefix} {message}")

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
        # Создаем стили
        self.setup_styles()
        
        # Главный контейнер
        main_frame = ttk.Frame(self.root)
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        # Верхняя панель
        top_frame = ttk.Frame(main_frame)
        top_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Заголовок с иконкой
        title_frame = ttk.Frame(top_frame)
        title_frame.pack(side=tk.LEFT)
        
        ttk.Label(title_frame, text="₿", font=("Arial", 28)).pack(side=tk.LEFT)
        title_label = ttk.Label(title_frame, 
                               text="КРИПТО-СКАНЕР СЕКРЕТОВ v5.0", 
                               font=("Arial", 20, "bold"))
        title_label.pack(side=tk.LEFT, padx=10)
        
        # Статус инструментов
        status_frame = ttk.LabelFrame(top_frame, text="Инструменты", padding=5)
        status_frame.pack(side=tk.RIGHT)
        
        tools_status = ttk.Frame(status_frame)
        tools_status.pack()
        
        scanners = [
            ("₿", "crypto_scanner", "Крипто-сканер"),
            ("💳", "banking_scanner", "Банковский сканер"),
            ("🔧", "custom_regex", "Кастомные regex"),
            ("🐗", "trufflehog", "TruffleHog"),
            ("🐙", "gitleaks", "Gitleaks"),
            ("🔍", "detect_secrets", "detect-secrets"),
            ("🔑", "git_secrets", "git-secrets")
        ]
        
        for icon, key, name in scanners:
            frame = ttk.Frame(tools_status)
            frame.pack(side=tk.LEFT, padx=2)
            
            installed = self.tools.get(key, False)
            color = "green" if installed else "red"
            
            ttk.Label(frame, text=icon, font=("Arial", 12), 
                     foreground=color).pack(side=tk.LEFT)
            
            # Подсказка
            tooltip = f"{name}: {'✓' if installed else '✗'}"
            label = ttk.Label(frame, text="", cursor="hand2")
            label.pack(side=tk.LEFT)
            self.create_tooltip(label, tooltip)
        
        # Основные вкладки
        self.notebook = ttk.Notebook(main_frame)
        
        # Создаем все вкладки
        self.tab_scan = self.create_scan_tab()
        self.tab_patterns = self.create_patterns_tab()  # Новая вкладка!
        self.tab_results = self.create_results_tab()
        self.tab_statistics = self.create_statistics_tab()
        self.tab_knowledge = self.create_knowledge_tab()
        self.tab_logs = self.create_logs_tab()
        self.tab_settings = self.create_settings_tab()
        
        self.notebook.add(self.tab_scan, text="🚀 Сканирование")
        self.notebook.add(self.tab_patterns, text="🎯 Паттерны")
        self.notebook.add(self.tab_results, text="📊 Результаты")
        self.notebook.add(self.tab_statistics, text="📈 Статистика")
        self.notebook.add(self.tab_knowledge, text="📚 База знаний")
        self.notebook.add(self.tab_logs, text="📝 Логи")
        self.notebook.add(self.tab_settings, text="⚙️ Настройки")
        
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Статус бар
        self.status_bar = ttk.Label(self.root, 
                                   text="Готов к работе | Всего паттернов: {} | Выбрано: {}".format(
                                       len(self.patterns_database), len(self.selected_secret_types)), 
                                   relief=tk.SUNKEN, anchor=tk.W)
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # При закрытии окна
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def setup_styles(self):
        """Настройка стилей"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Цвета для разных уровней риска
        style.configure("Critical.TCheckbutton", foreground="red")
        style.configure("High.TCheckbutton", foreground="orange")
        style.configure("Medium.TCheckbutton", foreground="yellow")
        style.configure("Low.TCheckbutton", foreground="green")
        
        style.configure("Accent.TButton", background="#4CAF50", foreground="white")
        style.map("Accent.TButton",
                 background=[('active', '#45a049')])

    def create_scan_tab(self):
        """Создание вкладки сканирования"""
        tab = ttk.Frame(self.notebook)
        
        # Панель выбора источника
        source_frame = ttk.LabelFrame(tab, text="📍 Источник для сканирования", padding=15)
        source_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Типы источников
        self.source_type = tk.StringVar(value="local")
        
        source_type_frame = ttk.Frame(source_frame)
        source_type_frame.pack(fill=tk.X, pady=5)
        
        sources = [
            ("📁 Локальная папка", "local"),
            ("🔗 Git репозиторий", "git"),
            ("🌐 URL сайта", "url"),
            ("📄 Архив (ZIP/TAR)", "archive")
        ]
        
        for text, value in sources:
            ttk.Radiobutton(source_type_frame, text=text, 
                           variable=self.source_type, value=value,
                           command=self.on_source_type_change).pack(side=tk.LEFT, padx=15)
        
        # Поле для пути
        path_frame = ttk.Frame(source_frame)
        path_frame.pack(fill=tk.X, pady=10)
        
        ttk.Label(path_frame, text="Путь/URL:", font=("Arial", 10, "bold")).pack(side=tk.LEFT)
        
        self.source_path = ttk.Entry(path_frame, width=70, font=("Arial", 10))
        self.source_path.pack(side=tk.LEFT, padx=10, fill=tk.X, expand=True)
        
        self.browse_button = ttk.Button(path_frame, text="📁 Обзор", 
                                       command=self.browse_folder, width=12)
        self.browse_button.pack(side=tk.LEFT, padx=2)
        
        # Панель выбора категорий сканеров
        scanners_frame = ttk.LabelFrame(tab, text="🛠️ Выберите сканеры", padding=15)
        scanners_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Категории сканеров
        scanner_categories = [
            ("₿ Крипто-сканер", "crypto_scanner", ["Bitcoin_Private_Key", "Ethereum_Private_Key", "Mnemonic_Phrase"]),
            ("💳 Банковский сканер", "banking_scanner", ["Credit_Card_VISA", "Credit_Card_MasterCard", "GiftCard_Code"]),
            ("🔧 Кастомные паттерны", "custom_regex", ["Все пользовательские паттерны"]),
            ("🐗 TruffleHog (API ключи)", "trufflehog", ["AWS_Access_Key", "GitHub_Token", "Stripe_API_Key"]),
            ("🐙 Gitleaks (Git история)", "gitleaks", ["AWS_Secret_Key", "Database_URL", "Env_File_Secrets"]),
            ("🔍 detect-secrets (Yelp)", "detect_secrets", ["JWT_Token", "Google_API_Key", "SSL_Private_Key"]),
            ("🔑 git-secrets (AWS)", "git_secrets", ["AWS_Access_Key", "AWS_Secret_Key"])
        ]
        
        self.scanner_vars = {}
        for text, key, coverage in scanner_categories:
            frame = ttk.Frame(scanners_frame)
            frame.pack(fill=tk.X, pady=5)
            
            var = tk.BooleanVar(value=self.tools.get(key, True))
            self.scanner_vars[key] = var
            
            enabled = self.tools.get(key, True)
            state = "normal" if enabled else "disabled"
            
            cb = ttk.Checkbutton(frame, text=text, variable=var, state=state, 
                                command=lambda k=key: self.on_scanner_select(k))
            cb.pack(side=tk.LEFT, anchor=tk.W)
            
            # Показываем покрытие
            coverage_text = f" ({', '.join(coverage[:2])}{'...' if len(coverage) > 2 else ''})"
            ttk.Label(frame, text=coverage_text, foreground="gray", 
                     font=("Arial", 8)).pack(side=tk.LEFT, padx=5)
        
        # Панель выбора типов секретов
        secrets_frame = ttk.LabelFrame(tab, text="🎯 Выберите типы секретов для поиска", padding=15)
        secrets_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Фильтр по категориям
        filter_frame = ttk.Frame(secrets_frame)
        filter_frame.pack(fill=tk.X, pady=5)
        
        ttk.Label(filter_frame, text="Фильтр по категории:").pack(side=tk.LEFT)
        
        categories = ["Все категории"] + list(set([info["category"] for info in self.patterns_database.values()]))
        self.category_filter = ttk.Combobox(filter_frame, values=categories, width=20, state="readonly")
        self.category_filter.pack(side=tk.LEFT, padx=5)
        self.category_filter.set("Все категории")
        self.category_filter.bind("<<ComboboxSelected>>", self.filter_secret_types)
        
        ttk.Button(filter_frame, text="Выбрать всё", 
                  command=self.select_all_secrets).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(filter_frame, text="Снять всё", 
                  command=self.deselect_all_secrets).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(filter_frame, text="Только критические", 
                  command=self.select_critical_secrets).pack(side=tk.LEFT, padx=5)
        
        # Canvas для прокрутки типов секретов
        canvas_frame = ttk.Frame(secrets_frame)
        canvas_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        canvas = tk.Canvas(canvas_frame, height=150)
        scrollbar = ttk.Scrollbar(canvas_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )
        
        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        
        # Создаем чекбоксы для типов секретов
        self.secret_vars = {}
        cols = 4
        categorized_secrets = self.categorize_secrets()
        
        for category, secrets in categorized_secrets.items():
            # Заголовок категории
            cat_frame = ttk.LabelFrame(scrollable_frame, text=f"📂 {category}", padding=5)
            cat_frame.pack(fill=tk.X, pady=5, padx=5)
            
            # Сетка для чекбоксов
            for i, secret_type in enumerate(secrets):
                row = i // cols
                col = i % cols
                
                if col == 0:
                    frame = ttk.Frame(cat_frame)
                    frame.grid(row=row, column=0, columnspan=cols, sticky=tk.W, pady=2)
                
                var = tk.BooleanVar(value=True)
                self.secret_vars[secret_type] = var
                
                info = self.patterns_database[secret_type]
                risk = info["risk"]
                style_name = f"{risk}.TCheckbutton" if risk in ["Критический", "Высокий", "Средний", "Низкий"] else ""
                
                cb = ttk.Checkbutton(frame, text=secret_type, variable=var,
                                    style=style_name if style_name else "TCheckbutton")
                cb.pack(side=tk.LEFT, padx=10)
        
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Кнопки управления
        button_frame = ttk.Frame(tab)
        button_frame.pack(pady=20)
        
        self.start_button = ttk.Button(button_frame, text="🚀 НАЧАТЬ СКАНИРОВАНИЕ", 
                                      command=self.start_scanning, width=25, style="Accent.TButton")
        self.start_button.pack(side=tk.LEFT, padx=10)
        
        self.stop_button = ttk.Button(button_frame, text="⏹️ ОСТАНОВИТЬ", 
                                     command=self.stop_scanning, width=20, state="disabled")
        self.stop_button.pack(side=tk.LEFT, padx=10)
        
        ttk.Button(button_frame, text="🔄 СБРОСИТЬ", 
                  command=self.reset_scan_settings, width=20).pack(side=tk.LEFT, padx=10)
        
        # Прогресс-бар
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(tab, variable=self.progress_var, maximum=100)
        self.progress_bar.pack(fill=tk.X, padx=10, pady=5)
        
        return tab

    def create_patterns_tab(self):
        """Создание вкладки для управления паттернами (НОВАЯ!)"""
        tab = ttk.Frame(self.notebook)
        
        # Панель управления паттернами
        control_frame = ttk.LabelFrame(tab, text="Управление паттернами", padding=15)
        control_frame.pack(fill=tk.X, padx=10, pady=10)
        
        # Кнопки
        btn_frame = ttk.Frame(control_frame)
        btn_frame.pack(fill=tk.X)
        
        ttk.Button(btn_frame, text="➕ Добавить новый паттерн", 
                  command=self.open_pattern_editor, width=20).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(btn_frame, text="📥 Импорт паттернов", 
                  command=self.import_patterns, width=18).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(btn_frame, text="📤 Экспорт паттернов", 
                  command=self.export_patterns, width=18).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(btn_frame, text="🔄 Загрузить стандартные", 
                  command=self.load_default_patterns, width=20).pack(side=tk.LEFT, padx=5)
        
        # Поиск паттернов
        search_frame = ttk.Frame(control_frame)
        search_frame.pack(fill=tk.X, pady=10)
        
        ttk.Label(search_frame, text="Поиск:").pack(side=tk.LEFT)
        self.pattern_search = ttk.Entry(search_frame, width=40)
        self.pattern_search.pack(side=tk.LEFT, padx=5, fill=tk.X, expand=True)
        self.pattern_search.bind("<KeyRelease>", self.search_patterns)
        
        ttk.Button(search_frame, text="Найти", 
                  command=self.search_patterns).pack(side=tk.LEFT, padx=5)
        
        # Таблица паттернов
        table_frame = ttk.LabelFrame(tab, text="База паттернов", padding=10)
        table_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Создаем Treeview
        columns = ("Тип секрета", "Категория", "Риск", "Паттерн", "Описание")
        self.patterns_tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=20)
        
        for col in columns:
            self.patterns_tree.heading(col, text=col)
            width = 150 if col == "Тип секрета" else 100
            self.patterns_tree.column(col, width=width)
        
        # Заполняем таблицу
        self.populate_patterns_table()
        
        # Прокрутка
        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.patterns_tree.yview)
        hsb = ttk.Scrollbar(table_frame, orient="horizontal", command=self.patterns_tree.xview)
        self.patterns_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        
        self.patterns_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)
        hsb.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Контекстное меню
        self.create_patterns_context_menu()
        
        # Детали выбранного паттерна
        detail_frame = ttk.LabelFrame(tab, text="Детали паттерна", padding=10)
        detail_frame.pack(fill=tk.X, padx=10, pady=10)
        
        self.pattern_detail = scrolledtext.ScrolledText(detail_frame, height=8, wrap=tk.WORD)
        self.pattern_detail.pack(fill=tk.BOTH, expand=True)
        
        # Привязываем выбор
        self.patterns_tree.bind("<<TreeviewSelect>>", self.on_pattern_select)
        
        return tab

    def categorize_secrets(self):
        """Категоризация секретов по категориям"""
        categorized = {}
        for secret_type, info in self.patterns_database.items():
            category = info["category"]
            if category not in categorized:
                categorized[category] = []
            categorized[category].append(secret_type)
        return categorized

    def filter_secret_types(self, event=None):
        """Фильтрация типов секретов по категории"""
        category = self.category_filter.get()
        if category == "Все категории":
            # Показать все
            for secret_type, var in self.secret_vars.items():
                var.set(True)
        else:
            # Показать только выбранную категорию
            for secret_type, var in self.secret_vars.items():
                info = self.patterns_database.get(secret_type, {})
                var.set(info.get("category") == category)

    def select_all_secrets(self):
        """Выбрать все типы секретов"""
        for var in self.secret_vars.values():
            var.set(True)

    def deselect_all_secrets(self):
        """Снять выделение со всех типов секретов"""
        for var in self.secret_vars.values():
            var.set(False)

    def select_critical_secrets(self):
        """Выбрать только критические риски"""
        for secret_type, var in self.secret_vars.items():
            info = self.patterns_database.get(secret_type, {})
            var.set(info.get("risk") == "Критический")

    def on_scanner_select(self, scanner_key):
        """Обработка выбора сканера"""
        var = self.scanner_vars[scanner_key]
        if var.get():
            # Активируем соответствующие типы секретов
            coverage = self.scanner_coverage.get(scanner_key, [])
            for secret_type in coverage:
                if secret_type in self.secret_vars:
                    self.secret_vars[secret_type].set(True)

    def reset_scan_settings(self):
        """Сброс настроек сканирования"""
        self.source_path.delete(0, tk.END)
        self.source_type.set("local")
        self.on_source_type_change()
        
        for var in self.scanner_vars.values():
            var.set(True)
        
        for var in self.secret_vars.values():
            var.set(True)
        
        self.log("🔄 Настройки сканирования сброшены", "INFO")

    # ==================== РЕДАКТОР ПАТТЕРНОВ ====================

    def open_pattern_editor(self, pattern_type=None):
        """Открытие редактора паттернов"""
        editor = tk.Toplevel(self.root)
        editor.title("Редактор паттернов" + (f" - {pattern_type}" if pattern_type else ""))
        editor.geometry("600x500")
        
        # Если редактируем существующий паттерн
        edit_data = {}
        if pattern_type and pattern_type in self.patterns_database:
            edit_data = self.patterns_database[pattern_type]
        
        # Поля формы
        fields_frame = ttk.Frame(editor, padding=20)
        fields_frame.pack(fill=tk.BOTH, expand=True)
        
        # Название
        ttk.Label(fields_frame, text="Название типа секрета:").grid(row=0, column=0, sticky=tk.W, pady=5)
        name_entry = ttk.Entry(fields_frame, width=50)
        name_entry.grid(row=0, column=1, pady=5, padx=5)
        if pattern_type:
            name_entry.insert(0, pattern_type)
            name_entry.config(state="readonly")
        
        # Категория
        ttk.Label(fields_frame, text="Категория:").grid(row=1, column=0, sticky=tk.W, pady=5)
        categories = ["Криптовалюты", "Банковские карты", "API Ключи", "Сертификаты", 
                     "Базы данных", "Пароли", "Конфигурация", "Промокоды", "Токены", "Сеть", "Персональные данные"]
        category_combo = ttk.Combobox(fields_frame, values=categories, width=47)
        category_combo.grid(row=1, column=1, pady=5, padx=5)
        if edit_data:
            category_combo.set(edit_data.get("category", ""))
        
        # Уровень риска
        ttk.Label(fields_frame, text="Уровень риска:").grid(row=2, column=0, sticky=tk.W, pady=5)
        risk_combo = ttk.Combobox(fields_frame, values=["Критический", "Высокий", "Средний", "Низкий"], width=47)
        risk_combo.grid(row=2, column=1, pady=5, padx=5)
        if edit_data:
            risk_combo.set(edit_data.get("risk", ""))
        
        # Регулярное выражение
        ttk.Label(fields_frame, text="Регулярное выражение:").grid(row=3, column=0, sticky=tk.W, pady=5)
        pattern_entry = scrolledtext.ScrolledText(fields_frame, height=5, width=50)
        pattern_entry.grid(row=3, column=1, pady=5, padx=5)
        if edit_data:
            pattern_entry.insert("1.0", edit_data.get("pattern", ""))
        
        # Описание
        ttk.Label(fields_frame, text="Описание:").grid(row=4, column=0, sticky=tk.W, pady=5)
        desc_entry = scrolledtext.ScrolledText(fields_frame, height=3, width=50)
        desc_entry.grid(row=4, column=1, pady=5, padx=5)
        if edit_data:
            desc_entry.insert("1.0", edit_data.get("description", ""))
        
        # Примеры
        ttk.Label(fields_frame, text="Примеры (каждый с новой строки):").grid(row=5, column=0, sticky=tk.W, pady=5)
        examples_entry = scrolledtext.ScrolledText(fields_frame, height=3, width=50)
        examples_entry.grid(row=5, column=1, pady=5, padx=5)
        if edit_data:
            examples = edit_data.get("examples", [])
            examples_entry.insert("1.0", "\n".join(examples))
        
        # Кнопки
        button_frame = ttk.Frame(editor)
        button_frame.pack(pady=20)
        
        def save_pattern():
            name = name_entry.get().strip()
            category = category_combo.get().strip()
            risk = risk_combo.get().strip()
            pattern = pattern_entry.get("1.0", tk.END).strip()
            description = desc_entry.get("1.0", tk.END).strip()
            examples_text = examples_entry.get("1.0", tk.END).strip()
            examples = [ex.strip() for ex in examples_text.split("\n") if ex.strip()]
            
            # Валидация
            if not all([name, category, risk, pattern]):
                messagebox.showerror("Ошибка", "Заполните все обязательные поля!")
                return
            
            try:
                # Проверяем regex
                re.compile(pattern)
                
                # Сохраняем паттерн
                self.patterns_database[name] = {
                    "pattern": pattern,
                    "risk": risk,
                    "category": category,
                    "description": description,
                    "examples": examples
                }
                
                # Обновляем списки
                if name not in self.secret_types:
                    self.secret_types.append(name)
                    self.selected_secret_types.append(name)
                
                # Обновляем интерфейс
                self.update_patterns_ui()
                
                self.log(f"✅ Паттерн сохранен: {name}", "SUCCESS")
                editor.destroy()
                
            except re.error as e:
                messagebox.showerror("Ошибка", f"Некорректное регулярное выражение:\n{str(e)}")
        
        def test_pattern():
            pattern = pattern_entry.get("1.0", tk.END).strip()
            test_text = examples_entry.get("1.0", tk.END).strip()
            
            if not pattern or not test_text:
                messagebox.showwarning("Тест", "Заполните паттерн и примеры для теста")
                return
            
            try:
                regex = re.compile(pattern)
                matches = []
                for line in test_text.split("\n"):
                    if line.strip():
                        match = regex.search(line.strip())
                        if match:
                            matches.append(f"✓ Найдено: {match.group()}")
                        else:
                            matches.append(f"✗ Не найдено в: {line}")
                
                result = "\n".join(matches)
                messagebox.showinfo("Результат теста", result)
                
            except re.error as e:
                messagebox.showerror("Ошибка", f"Некорректное регулярное выражение:\n{str(e)}")
        
        ttk.Button(button_frame, text="🧪 Тестировать паттерн", 
                  command=test_pattern, width=20).pack(side=tk.LEFT, padx=10)
        
        ttk.Button(button_frame, text="💾 Сохранить", 
                  command=save_pattern, width=20).pack(side=tk.LEFT, padx=10)
        
        ttk.Button(button_frame, text="❌ Отмена", 
                  command=editor.destroy, width=20).pack(side=tk.LEFT, padx=10)

    def populate_patterns_table(self):
        """Заполнение таблицы паттернов"""
        for item in self.patterns_tree.get_children():
            self.patterns_tree.delete(item)
        
        for secret_type, info in self.patterns_database.items():
            self.patterns_tree.insert("", tk.END, values=(
                secret_type,
                info["category"],
                info["risk"],
                info["pattern"][:50] + ("..." if len(info["pattern"]) > 50 else ""),
                info["description"]
            ), tags=(secret_type,))

    def search_patterns(self, event=None):
        """Поиск паттернов"""
        search_term = self.pattern_search.get().lower()
        
        # Сначала скрываем все
        for item in self.patterns_tree.get_children():
            self.patterns_tree.detach(item)
        
        if not search_term:
            # Показываем все
            self.populate_patterns_table()
            return
        
        # Ищем совпадения
        for secret_type, info in self.patterns_database.items():
            if (search_term in secret_type.lower() or 
                search_term in info["category"].lower() or
                search_term in info["description"].lower() or
                search_term in info["pattern"].lower()):
                
                self.patterns_tree.insert("", tk.END, values=(
                    secret_type,
                    info["category"],
                    info["risk"],
                    info["pattern"][:50] + ("..." if len(info["pattern"]) > 50 else ""),
                    info["description"]
                ), tags=(secret_type,))

    def on_pattern_select(self, event):
        """Обработка выбора паттерна в таблице"""
        selection = self.patterns_tree.selection()
        if not selection:
            return
            
        item = selection[0]
        secret_type = self.patterns_tree.item(item, "values")[0]
        
        if secret_type in self.patterns_database:
            info = self.patterns_database[secret_type]
            
            detail_text = f"""
            🎯 ТИП СЕКРЕТА: {secret_type}
            {'='*60}
            
            📂 Категория: {info['category']}
            ⚠️  Уровень риска: {info['risk']}
            
            📝 ОПИСАНИЕ:
            {info['description']}
            
            🔍 РЕГУЛЯРНОЕ ВЫРАЖЕНИЕ:
            {info['pattern']}
            
            📋 ПРИМЕРЫ:
            {chr(10).join(f"• {ex}" for ex in info.get('examples', ['Нет примеров']))}
            
            📊 ИСПОЛЬЗУЕТСЯ В СКАНЕРАХ:
            {', '.join(self.get_scanners_for_pattern(secret_type))}
            """
            
            self.pattern_detail.delete(1.0, tk.END)
            self.pattern_detail.insert(tk.END, detail_text)

    def get_scanners_for_pattern(self, pattern_type):
        """Получение списка сканеров, которые ищут данный паттерн"""
        scanners = []
        for scanner, patterns in self.scanner_coverage.items():
            if pattern_type in patterns:
                scanners.append(scanner)
        return scanners

    def create_patterns_context_menu(self):
        """Создание контекстного меню для паттернов"""
        self.patterns_context_menu = tk.Menu(self.root, tearoff=0)
        self.patterns_context_menu.add_command(label="✏️ Редактировать", 
                                              command=self.edit_selected_pattern)
        self.patterns_context_menu.add_command(label="🗑️ Удалить", 
                                              command=self.delete_selected_pattern)
        self.patterns_context_menu.add_separator()
        self.patterns_context_menu.add_command(label="🧪 Тестировать паттерн", 
                                              command=self.test_selected_pattern)
        self.patterns_context_menu.add_command(label="📋 Копировать паттерн", 
                                              command=self.copy_selected_pattern)
        
        self.patterns_tree.bind("<Button-3>", self.show_patterns_context_menu)

    def show_patterns_context_menu(self, event):
        """Показать контекстное меню для паттернов"""
        item = self.patterns_tree.identify_row(event.y)
        if item:
            self.patterns_tree.selection_set(item)
            self.patterns_context_menu.post(event.x_root, event.y_root)

    def edit_selected_pattern(self):
        """Редактирование выбранного паттерна"""
        selection = self.patterns_tree.selection()
        if not selection:
            return
            
        item = selection[0]
        secret_type = self.patterns_tree.item(item, "values")[0]
        self.open_pattern_editor(secret_type)

    def delete_selected_pattern(self):
        """Удаление выбранного паттерна"""
        selection = self.patterns_tree.selection()
        if not selection:
            return
            
        item = selection[0]
        secret_type = self.patterns_tree.item(item, "values")[0]
        
        if messagebox.askyesno("Подтверждение", 
                              f"Удалить паттерн '{secret_type}'?\nЭто действие нельзя отменить!"):
            if secret_type in self.patterns_database:
                del self.patterns_database[secret_type]
            
            if secret_type in self.secret_types:
                self.secret_types.remove(secret_type)
            
            if secret_type in self.selected_secret_types:
                self.selected_secret_types.remove(secret_type)
            
            self.update_patterns_ui()
            self.log(f"🗑️ Удален паттерн: {secret_type}", "INFO")

    def test_selected_pattern(self):
        """Тестирование выбранного паттерна"""
        selection = self.patterns_tree.selection()
        if not selection:
            return
            
        item = selection[0]
        secret_type = self.patterns_tree.item(item, "values")[0]
        
        if secret_type in self.patterns_database:
            info = self.patterns_database[secret_type]
            pattern = info["pattern"]
            examples = info.get("examples", [])
            
            test_window = tk.Toplevel(self.root)
            test_window.title(f"Тестирование паттерна: {secret_type}")
            test_window.geometry("500x400")
            
            # Поле для тестового текста
            ttk.Label(test_window, text="Тестовый текст:").pack(pady=5)
            test_text = scrolledtext.ScrolledText(test_window, height=10)
            test_text.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
            
            if examples:
                test_text.insert("1.0", "\n".join(examples))
            
            # Кнопка тестирования
            def run_test():
                text = test_text.get("1.0", tk.END)
                try:
                    regex = re.compile(pattern)
                    matches = []
                    for i, line in enumerate(text.split("\n"), 1):
                        if line.strip():
                            for match in regex.finditer(line):
                                matches.append(f"Строка {i}: '{match.group()}' (позиция {match.start()}-{match.end()})")
                    
                    result = "\n".join(matches) if matches else "Совпадений не найдено"
                    messagebox.showinfo("Результат", result)
                    
                except re.error as e:
                    messagebox.showerror("Ошибка", f"Некорректный паттерн:\n{str(e)}")
            
            ttk.Button(test_window, text="🧪 Запустить тест", 
                      command=run_test).pack(pady=10)

    def copy_selected_pattern(self):
        """Копирование паттерна в буфер"""
        selection = self.patterns_tree.selection()
        if not selection:
            return
            
        item = selection[0]
        secret_type = self.patterns_tree.item(item, "values")[0]
        
        if secret_type in self.patterns_database:
            pattern = self.patterns_database[secret_type]["pattern"]
            self.root.clipboard_clear()
            self.root.clipboard_append(pattern)
            self.log(f"📋 Паттерн скопирован: {secret_type}", "INFO")

    def update_patterns_ui(self):
        """Обновление UI после изменений в паттернах"""
        # Обновляем таблицу
        self.populate_patterns_table()
        
        # Обновляем комбобоксы и списки
        self.secret_types = list(self.patterns_database.keys())
        
        # Обновляем статус бар
        self.status_bar.config(
            text=f"Готов | Всего паттернов: {len(self.patterns_database)} | Выбрано: {len(self.selected_secret_types)}"
        )
        
        # Обновляем базу знаний
        self.knowledge_base = self.load_knowledge_base()

    def import_patterns(self):
        """Импорт паттернов из файла"""
        file_path = filedialog.askopenfilename(
            filetypes=[("JSON files", "*.json"), ("YAML files", "*.yaml;*.yml"), ("All files", "*.*")]
        )
        
        if file_path:
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    if file_path.endswith('.json'):
                        imported = json.load(f)
                    else:
                        import yaml
                        imported = yaml.safe_load(f)
                
                count = 0
                for name, pattern_data in imported.items():
                    if name not in self.patterns_database:
                        self.patterns_database[name] = pattern_data
                        count += 1
                
                self.update_patterns_ui()
                self.log(f"✅ Импортировано {count} паттернов из {file_path}", "SUCCESS")
                messagebox.showinfo("Успех", f"Импортировано {count} паттернов")
                
            except Exception as e:
                self.log(f"❌ Ошибка импорта: {str(e)}", "ERROR")
                messagebox.showerror("Ошибка", f"Ошибка импорта: {str(e)}")

    def export_patterns(self):
        """Экспорт паттернов в файл"""
        if not self.patterns_database:
            messagebox.showwarning("Внимание", "Нет паттернов для экспорта!")
            return
            
        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json"), ("YAML files", "*.yaml"), ("All files", "*.*")],
            initialfile="secret_patterns.json"
        )
        
        if file_path:
            try:
                if file_path.endswith('.json'):
                    with open(file_path, 'w', encoding='utf-8') as f:
                        json.dump(self.patterns_database, f, indent=2, ensure_ascii=False)
                else:
                    import yaml
                    with open(file_path, 'w', encoding='utf-8') as f:
                        yaml.dump(self.patterns_database, f, allow_unicode=True)
                
                self.log(f"✅ Паттерны экспортированы в {file_path}", "SUCCESS")
                messagebox.showinfo("Успех", f"Паттерны экспортированы в:\n{file_path}")
                
            except Exception as e:
                self.log(f"❌ Ошибка экспорта: {str(e)}", "ERROR")
                messagebox.showerror("Ошибка", f"Ошибка экспорта: {str(e)}")

    def load_default_patterns(self):
        """Загрузка стандартных паттернов"""
        if messagebox.askyesno("Подтверждение", 
                              "Загрузить стандартные паттерны?\nСуществующие будут дополнены."):
            default_patterns = self.load_patterns_database()  # Перезагружаем начальные
            count = 0
            
            for name, pattern_data in default_patterns.items():
                if name not in self.patterns_database:
                    self.patterns_database[name] = pattern_data
                    count += 1
            
            self.update_patterns_ui()
            self.log(f"✅ Загружено {count} стандартных паттернов", "SUCCESS")
            messagebox.showinfo("Успех", f"Загружено {count} стандартных паттернов")

    # ==================== МЕТОДЫ СКАНИРОВАНИЯ ====================

    def start_scanning(self):
        """Запуск сканирования"""
        if self.scan_active:
            messagebox.showwarning("Внимание", "Сканирование уже выполняется!")
            return
            
        # Получаем выбранные сканеры
        selected_scanners = [key for key, var in self.scanner_vars.items() 
                           if var.get() and self.tools.get(key, False)]
        
        if not selected_scanners:
            messagebox.showwarning("Ошибка", "Не выбран ни один сканер!")
            return
            
        # Получаем выбранные типы секретов
        selected_secret_types = []
        for secret_type, var in self.secret_vars.items():
            if var.get():
                selected_secret_types.append(secret_type)
        
        if not selected_secret_types:
            messagebox.showwarning("Ошибка", "Не выбран ни один тип секрета!")
            return
            
        # Получаем путь
        scan_path = self.source_path.get().strip()
        if not scan_path:
            messagebox.showwarning("Ошибка", "Укажите путь для сканирования!")
            return
            
        # Проверяем путь
        if self.source_type.get() == "local" and not os.path.exists(scan_path):
            messagebox.showerror("Ошибка", f"Путь не существует: {scan_path}")
            return
            
        # Настраиваем UI
        self.start_button.config(state="disabled")
        self.stop_button.config(state="normal")
        self.progress_var.set(0)
        
        # Очищаем старые результаты
        self.clear_results()
        
        # Запускаем сканирование
        self.scan_active = True
        self.current_scan_thread = threading.Thread(
            target=self.perform_scan,
            args=(scan_path, selected_scanners, selected_secret_types),
            daemon=True
        )
        self.current_scan_thread.start()
        
        self.log(f"🚀 Начато сканирование: {scan_path}", "INFO")
        self.log(f"🛠️ Сканеры: {', '.join(selected_scanners)}", "INFO")
        self.log(f"🎯 Типы секретов: {len(selected_secret_types)}", "INFO")

    def perform_scan(self, scan_path, scanners, secret_types):
        """Выполнение сканирования"""
        try:
            total_steps = len(scanners)
            
            for i, scanner in enumerate(scanners):
                if not self.scan_active:
                    break
                    
                # Обновляем прогресс
                progress = (i / total_steps) * 100
                self.root.after(0, lambda p=progress: self.progress_var.set(p))
                
                self.log(f"Запуск {scanner}...", "INFO")
                
                try:
                    # Получаем типы секретов для этого сканера
                    scanner_patterns = []
                    for secret_type in secret_types:
                        if secret_type in self.scanner_coverage.get(scanner, []):
                            scanner_patterns.append(secret_type)
                    
                    if not scanner_patterns:
                        self.log(f"⚠️ {scanner}: нет подходящих паттернов", "WARNING")
                        continue
                    
                    # Запускаем сканер
                    if scanner == "crypto_scanner":
                        results = self.run_crypto_scanner(scan_path, scanner_patterns)
                    elif scanner == "banking_scanner":
                        results = self.run_banking_scanner(scan_path, scanner_patterns)
                    elif scanner == "custom_regex":
                        results = self.run_custom_scanner(scan_path, scanner_patterns)
                    elif scanner == "trufflehog":
                        results = self.run_trufflehog(scan_path, scanner_patterns)
                    elif scanner == "gitleaks":
                        results = self.run_gitleaks(scan_path, scanner_patterns)
                    elif scanner == "detect_secrets":
                        results = self.run_detect_secrets(scan_path, scanner_patterns)
                    elif scanner == "git_secrets":
                        results = self.run_git_secrets(scan_path, scanner_patterns)
                    else:
                        continue
                    
                    # Обновляем статистику
                    scanner_name = self.get_scanner_display_name(scanner)
                    self.scan_stats["by_scanner"][scanner_name] = \
                        self.scan_stats["by_scanner"].get(scanner_name, 0) + len(results)
                    
                    # Добавляем результаты
                    self.add_results_to_ui(results, scanner)
                    
                    self.log(f"✅ {scanner} завершен. Найдено: {len(results)}", "SUCCESS")
                    
                except Exception as e:
                    self.log(f"❌ Ошибка в {scanner}: {str(e)}", "ERROR")
            
            # Завершаем прогресс
            self.root.after(0, lambda: self.progress_var.set(100))
            self.log("✅ Сканирование завершено!", "SUCCESS")
            self.update_overall_stats()
            
        except Exception as e:
            self.log(f"❌ Ошибка при сканировании: {str(e)}", "ERROR")
            
        finally:
            self.scan_active = False
            self.root.after(0, self.on_scan_complete)

    def run_crypto_scanner(self, path, patterns):
        """Запуск крипто-сканера"""
        results = []
        
        try:
            # Собираем паттерны для крипто
            crypto_patterns = {}
            for pattern_name in patterns:
                if pattern_name in self.patterns_database:
                    info = self.patterns_database[pattern_name]
                    if info["category"] == "Криптовалюты":
                        crypto_patterns[pattern_name] = info["pattern"]
            
            if not crypto_patterns:
                return results
            
            # Сканируем файлы
            for root_dir, dirs, files in os.walk(path):
                for file in files:
                    if not self.scan_active:
                        return results
                    
                    file_path = os.path.join(root_dir, file)
                    
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            lines = content.split('\n')
                            
                            for line_num, line in enumerate(lines, 1):
                                for pattern_name, pattern in crypto_patterns.items():
                                    matches = re.finditer(pattern, line)
                                    for match in matches:
                                        value = match.group()
                                        
                                        # Проверяем валидность (для Bitcoin ключей)
                                        if "Bitcoin_Private_Key" in pattern_name:
                                            if not self.validate_bitcoin_key(value):
                                                continue
                                        
                                        result = {
                                            "scanner": "crypto_scanner",
                                            "type": pattern_name,
                                            "file": file_path,
                                            "line": line_num,
                                            "risk": self.patterns_database[pattern_name]["risk"],
                                            "value": value[:100] + ("..." if len(value) > 100 else ""),
                                            "status": "Найден",
                                            "hash": hashlib.sha256(value.encode()).hexdigest()[:16],
                                            "category": "Криптовалюты"
                                        }
                                        results.append(result)
                                        
                                        self.log(f"₿ Найдена крипто-сущность: {pattern_name}", "INFO")
                                        
                    except:
                        continue
                        
        except Exception as e:
            self.log(f"Ошибка crypto_scanner: {str(e)}", "ERROR")
            
        return results

    def run_banking_scanner(self, path, patterns):
        """Запуск банковского сканера"""
        results = []
        
        try:
            # Собираем паттерны для банковских карт
            banking_patterns = {}
            for pattern_name in patterns:
                if pattern_name in self.patterns_database:
                    info = self.patterns_database[pattern_name]
                    if info["category"] == "Банковские карты":
                        banking_patterns[pattern_name] = info["pattern"]
            
            if not banking_patterns:
                return results
            
            # Сканируем файлы
            for root_dir, dirs, files in os.walk(path):
                for file in files:
                    if not self.scan_active:
                        return results
                    
                    file_path = os.path.join(root_dir, file)
                    
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            lines = content.split('\n')
                            
                            for line_num, line in enumerate(lines, 1):
                                for pattern_name, pattern in banking_patterns.items():
                                    matches = re.finditer(pattern, line)
                                    for match in matches:
                                        value = match.group()
                                        
                                        # Проверяем валидность (Luhn алгоритм для карт)
                                        if "Credit_Card" in pattern_name:
                                            if not self.validate_credit_card(value):
                                                continue
                                        
                                        result = {
                                            "scanner": "banking_scanner",
                                            "type": pattern_name,
                                            "file": file_path,
                                            "line": line_num,
                                            "risk": self.patterns_database[pattern_name]["risk"],
                                            "value": value[:100] + ("..." if len(value) > 100 else ""),
                                            "status": "Найден",
                                            "hash": hashlib.sha256(value.encode()).hexdigest()[:16],
                                            "category": "Банковские карты"
                                        }
                                        results.append(result)
                                        
                                        self.log(f"💳 Найдена банковская сущность: {pattern_name}", "INFO")
                                        
                    except:
                        continue
                        
        except Exception as e:
            self.log(f"Ошибка banking_scanner: {str(e)}", "ERROR")
            
        return results

    def run_custom_scanner(self, path, patterns):
        """Запуск кастомного сканера (общий для всех паттернов)"""
        results = []
        
        try:
            # Собираем паттерны
            custom_patterns = {}
            for pattern_name in patterns:
                if pattern_name in self.patterns_database:
                    custom_patterns[pattern_name] = self.patterns_database[pattern_name]["pattern"]
            
            if not custom_patterns:
                return results
            
            # Сканируем файлы
            for root_dir, dirs, files in os.walk(path):
                for file in files:
                    if not self.scan_active:
                        return results
                    
                    file_path = os.path.join(root_dir, file)
                    
                    # Пропускаем бинарные файлы
                    if any(ext in file.lower() for ext in ['.exe', '.dll', '.so', '.dylib', '.bin']):
                        continue
                    
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            lines = content.split('\n')
                            
                            for line_num, line in enumerate(lines, 1):
                                for pattern_name, pattern in custom_patterns.items():
                                    matches = re.finditer(pattern, line, re.IGNORECASE)
                                    for match in matches:
                                        value = match.group()
                                        
                                        result = {
                                            "scanner": "custom_regex",
                                            "type": pattern_name,
                                            "file": file_path,
                                            "line": line_num,
                                            "risk": self.patterns_database[pattern_name]["risk"],
                                            "value": value[:100] + ("..." if len(value) > 100 else ""),
                                            "status": "Найден",
                                            "hash": hashlib.sha256(value.encode()).hexdigest()[:16],
                                            "category": self.patterns_database[pattern_name]["category"]
                                        }
                                        results.append(result)
                                        
                                        self.log(f"🔧 Найдено: {pattern_name}", "INFO")
                                        
                    except:
                        continue
                        
        except Exception as e:
            self.log(f"Ошибка custom_scanner: {str(e)}", "ERROR")
            
        return results

    def validate_bitcoin_key(self, key):
        """Валидация Bitcoin ключа (упрощенная)"""
        # Простая проверка формата
        if key.startswith('5') or key.startswith('L') or key.startswith('K'):
            return len(key) in [51, 52]
        return False

    def validate_credit_card(self, number):
        """Проверка номера карты алгоритмом Луна"""
        def luhn_checksum(card_number):
            def digits_of(n):
                return [int(d) for d in str(n)]
            digits = digits_of(card_number)
            odd_digits = digits[-1::-2]
            even_digits = digits[-2::-2]
            checksum = sum(odd_digits)
            for d in even_digits:
                checksum += sum(digits_of(d*2))
            return checksum % 10
        
        return luhn_checksum(number) == 0

    # ... остальные методы (create_results_tab, create_statistics_tab, и т.д.) остаются аналогичными,
    # но адаптируются под новую структуру данных

    def add_results_to_ui(self, results, scanner):
        """Добавление результатов в UI"""
        scanner_name = self.get_scanner_display_name(scanner)
        
        for result in results:
            if not self.scan_active:
                break
                
            # Добавляем в список результатов
            self.scan_results.append(result)
            
            # Обновляем статистику
            risk = result.get("risk", "Неизвестно")
            category = result.get("category", "Неизвестно")
            
            self.scan_stats["by_risk"][risk] = self.scan_stats["by_risk"].get(risk, 0) + 1
            self.scan_stats["by_category"][category] = self.scan_stats["by_category"].get(category, 0) + 1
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
                result.get("hash", ""),
                result.get("category", "")
            )
            
            self.root.after(0, lambda v=values: self.results_tree.insert("", tk.END, values=v, 
                                                                        tags=(result["risk"],)))
            
            self.root.after(0, self.update_stats_display)

    def get_scanner_display_name(self, scanner_key):
        """Получение отображаемого имени сканера"""
        names = {
            "crypto_scanner": "₿ Крипто-сканер",
            "banking_scanner": "💳 Банковский сканер",
            "custom_regex": "🔧 Кастомные паттерны",
            "trufflehog": "🐗 TruffleHog",
            "gitleaks": "🐙 Gitleaks",
            "detect_secrets": "🔍 detect-secrets",
            "git_secrets": "🔑 git-secrets"
        }
        return names.get(scanner_key, scanner_key)

    # ... остальные методы (create_tooltip, on_source_type_change, browse_folder и т.д.)
    # остаются аналогичными, но адаптируются под новые функции

    def on_scan_complete(self):
        """Завершение сканирования"""
        self.start_button.config(state="normal")
        self.stop_button.config(state="disabled")
        
        total = len(self.scan_results)
        critical = self.scan_stats["by_risk"].get("Критический", 0)
        
        self.status_bar.config(
            text=f"Сканирование завершено | Найдено: {total} секретов | Критических: {critical}"
        )
        
        if total > 0:
            self.root.bell()
            messagebox.showinfo("Сканирование завершено", 
                              f"Найдено {total} секретов!\n"
                              f"Критических: {critical}\n"
                              f"Перейдите во вкладку 'Результаты' для просмотра.")

    def update_stats_display(self):
        """Обновление отображения статистики"""
        total = len(self.scan_results)
        critical = self.scan_stats["by_risk"].get("Критический", 0)
        high = self.scan_stats["by_risk"].get("Высокий", 0)
        medium = self.scan_stats["by_risk"].get("Средний", 0)
        low = self.scan_stats["by_risk"].get("Низкий", 0)
        
        if hasattr(self, 'stats_label'):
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
                 f"Найдено секретов: {total} | "
                 f"Паттернов: {len(self.patterns_database)}"
        )

    def update_overall_stats(self):
        """Обновление общей статистики"""
        self.scan_stats["total_scans"] += 1

    # ... остальные методы (clear_results, stop_scanning, и т.д.)
    # остаются аналогичными

    # ==================== ОСТАЛЬНЫЕ ВКЛАДКИ ====================
    # Методы для других вкладок (results, statistics, knowledge, logs, settings)
    # остаются аналогичными, но адаптируются под новую структуру данных

    def create_results_tab(self):
        """Создание вкладки результатов (аналогично предыдущей версии)"""
        tab = ttk.Frame(self.notebook)
        
        # ... аналогично предыдущей версии, но с дополнительной колонкой "Категория"
        columns = ("ID", "Сканер", "Тип секрета", "Категория", "Риск", "Файл", "Строка", "Значение", "Статус", "Хэш")
        
        # ... остальная реализация
        
        return tab

    def create_statistics_tab(self):
        """Создание вкладки статистики"""
        tab = ttk.Frame(self.notebook)
        
        # ... аналогично предыдущей версии, но с графиками по категориям
        
        return tab

    def create_knowledge_tab(self):
        """Создание вкладки базы знаний"""
        tab = ttk.Frame(self.notebook)
        
        # ... аналогично предыдущей версии, но с информацией из patterns_database
        
        return tab

    def create_logs_tab(self):
        """Создание вкладки логов"""
        tab = ttk.Frame(self.notebook)
        
        # ... аналогично предыдущей версии
        
        return tab

    def create_settings_tab(self):
        """Создание вкладки настроек"""
        tab = ttk.Frame(self.notebook)
        
        # ... аналогично предыдущей версии
        
        return tab

    def on_close(self):
        """Обработка закрытия окна"""
        if self.scan_active:
            self.stop_scanning()
        
        try:
            if os.path.exists(self.scan_dir):
                shutil.rmtree(self.scan_dir)
                self.log(f"🗑️ Удалена временная папка: {self.scan_dir}", "INFO")
        except:
            pass
        
        self.log("👋 Приложение закрыто", "INFO")
        self.root.destroy()

    def run(self):
        """Запуск приложения"""
        self.log("🚀 Крипто-сканер секретов запущен", "SUCCESS")
        self.log(f"📁 Временная папка: {self.scan_dir}", "INFO")
        self.log(f"🎯 Загружено паттернов: {len(self.patterns_database)}", "INFO")
        
        for tool, installed in self.tools.items():
            status = "установлен" if installed else "НЕ установлен"
            color = "SUCCESS" if installed else "WARNING"
            self.log(f"🛠️ {tool}: {status}", color)
        
        self.root.mainloop()

# Запуск приложения
if __name__ == "__main__":
    app = RealSecretScanner()
    app.run()