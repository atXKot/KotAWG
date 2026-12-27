"""Lightweight RU / EN localization helper for KotAWG."""

from __future__ import annotations

import sys

from version import APP_VERSION

_CURRENT_LANG = "ru"
if sys.platform == "darwin":
    _OS_NAME = "macOS"
    _TRAY_NAME_RU = "строку меню macOS"
    _TRAY_NAME_EN = "macOS menu bar"
    _APP_EXAMPLE = "Discord.app"
elif sys.platform.startswith("linux"):
    _OS_NAME = "Linux"
    _TRAY_NAME_RU = "системный трей Linux"
    _TRAY_NAME_EN = "Linux system tray"
    _APP_EXAMPLE = "discord"
else:
    _OS_NAME = "Windows"
    _TRAY_NAME_RU = "системный трей Windows"
    _TRAY_NAME_EN = "Windows system tray"
    _APP_EXAMPLE = "game.exe"


def set_language(lang: str) -> None:
    global _CURRENT_LANG
    _CURRENT_LANG = "en" if str(lang).lower().startswith("en") else "ru"


def get_language() -> str:
    return _CURRENT_LANG


TRANSLATIONS: dict[str, dict[str, str]] = {
    # App & Sidebar
    "app_name": {"ru": "KotAWG", "en": "KotAWG"},
    "nav_home": {"ru": "Главная", "en": "Home"},
    "nav_routing": {"ru": "Маршрутизация", "en": "Routing"},
    "nav_diagnostics": {"ru": "Диагностика", "en": "Diagnostics"},
    "nav_about": {"ru": "Справка", "en": "About"},
    "sidebar_collapse": {"ru": "Свернуть боковое меню", "en": "Collapse sidebar"},
    "sidebar_expand": {"ru": "Развернуть боковое меню", "en": "Expand sidebar"},
    "theme_label": {"ru": "Тема оформления", "en": "Theme"},
    "theme_dark": {"ru": "Тёмная", "en": "Dark"},
    "theme_light": {"ru": "Светлая", "en": "Light"},
    "lang_label": {"ru": "Язык", "en": "Language"},
    "status_stopped": {"ru": "Остановлен", "en": "Stopped"},
    "status_starting": {"ru": "Запуск...", "en": "Starting..."},
    "status_stopping": {"ru": "Остановка...", "en": "Stopping..."},
    "status_active": {"ru": "Шлюз активен", "en": "Gateway active"},
    "status_stopped_full": {"ru": "Шлюз остановлен", "en": "Gateway stopped"},
    "status_starting_full": {"ru": "Запуск шлюза...", "en": "Starting gateway..."},
    "status_stopping_full": {"ru": "Остановка шлюза...", "en": "Stopping gateway..."},
    "status_error": {"ru": "Ошибка запуска", "en": "Startup error"},
    # Tray
    "tray_active": {"ru": "KotAWG — Активен", "en": "KotAWG — Active"},
    "tray_starting": {"ru": "KotAWG — Запуск...", "en": "KotAWG — Starting..."},
    "tray_stopping": {"ru": "KotAWG — Остановка...", "en": "KotAWG — Stopping..."},
    "tray_stopped": {"ru": "KotAWG — Остановлен", "en": "KotAWG — Stopped"},
    "tray_start": {"ru": "Запустить шлюз", "en": "Start gateway"},
    "tray_stop": {"ru": "Остановить шлюз", "en": "Stop gateway"},
    "tray_quit": {"ru": "Выход (остановить шлюз)", "en": "Exit (stop gateway)"},
    "tray_tip_active": {"ru": "KotAWG — Шлюз активен", "en": "KotAWG — Gateway active"},
    "tray_tip_starting": {"ru": "KotAWG — Инициализация...", "en": "KotAWG — Initializing..."},
    "tray_tip_stopping": {"ru": f"KotAWG — Восстановление маршрутов {_OS_NAME}...", "en": f"KotAWG — Restoring {_OS_NAME} routes..."},
    "tray_tip_stopped": {"ru": "KotAWG — Остановлен", "en": "KotAWG — Stopped"},
    # Modes
    "mode_split_title": {
        "ru": "Разделение: RU напрямую + зарубежный через VPN",
        "en": "Split: RU Direct + Foreign via VPN",
    },
    "mode_all_vpn_title": {"ru": "AmneziaVPN + маршруты", "en": "AmneziaVPN + routes"},
    "mode_all_direct_title": {"ru": "RU + маршруты", "en": "RU + routes"},
    "mode_split_short": {"ru": "AmneziaVPN + RU", "en": "AmneziaVPN + RU"},
    "mode_all_vpn_short": {"ru": "AmneziaVPN + маршруты", "en": "AmneziaVPN + routes"},
    "mode_all_direct_short": {"ru": "RU + маршруты", "en": "RU + routes"},
    # Dashboard
    "dash_title": {"ru": "Главная", "en": "Home"},
    "dash_subtitle": {
        "ru": "Перехват AmneziaVPN • Разделение на RU-трафик (напрямую) и зарубежный (VPN)",
        "en": "AmneziaVPN Interceptor • Split RU traffic (Direct) and Foreign traffic (VPN)",
    },
    "btn_click_start": {"ru": "Нажмите для запуска", "en": "Click to start"},
    "btn_click_stop": {"ru": "Нажмите для остановки", "en": "Click to stop"},
    "btn_starting": {"ru": "Запуск...", "en": "Starting..."},
    "btn_stopping": {"ru": "Остановка...", "en": "Stopping..."},
    "dash_sub_stopped": {
        "ru": "Запустите AmneziaVPN, затем нажмите на круглую кнопку с котиком для запуска шлюза.",
        "en": "Start AmneziaVPN first, then click the cat button to start the gateway.",
    },
    "dash_sub_starting": {
        "ru": "Создание TUN-адаптера и настройка маршрутов...",
        "en": "Creating TUN adapter and configuring routes...",
    },
    "dash_sub_stopping": {
        "ru": f"Закрытие TUN и восстановление маршрутов {_OS_NAME}...",
        "en": f"Closing TUN and restoring {_OS_NAME} routes...",
    },
    "dash_admin_warn": {
        "ru": "⚠ Приложение запущено без прав администратора. Для создания TUN-адаптера и маршрутизации нажмите «Перезапустить от имени администратора».",
        "en": "⚠ Running without Administrator privileges. Click \"Restart as Administrator\" to create the TUN adapter and configure routes.",
    },
    "dash_admin_btn": {"ru": "Перезапустить от имени администратора", "en": "Restart as Administrator"},
    "dash_vpn_label": {"ru": "VPN-клиент (AmneziaVPN):", "en": "VPN Client (AmneziaVPN):"},
    "dash_vpn_waiting": {"ru": "● Ожидание AmneziaVPN...", "en": "● Waiting for AmneziaVPN..."},
    "dash_vpn_found": {"ru": "● Найден: {name} ({ip})", "en": "● Found: {name} ({ip})"},
    "dash_vpn_not_found": {"ru": "Не найден (запустите AmneziaVPN)", "en": "Not found (start AmneziaVPN)"},
    "dash_phys_label": {"ru": "Физический адаптер (RU):", "en": "Physical adapter (RU):"},
    "dash_phys_auto": {"ru": "Авто ({name} • {ip})", "en": "Auto ({name} • {ip})"},
    "dash_phys_auto_only": {"ru": "Автоопределение", "en": "Auto-detect"},
    "dash_refresh_adapters": {"ru": "↻ Обновить адаптеры", "en": "↻ Refresh adapters"},
    "dash_mode_label": {"ru": "Трафик пойдёт как:", "en": "Traffic goes via:"},
    "dash_mtu_label": {"ru": "MTU (tun.mtu):", "en": "MTU (tun.mtu):"},
    "dash_mtu_auto": {"ru": "Автоподстройка MTU", "en": "Auto MTU"},
    "dash_mtu_auto_tip": {
        "ru": "Автоматически подбирать оптимальный MTU по физическому адаптеру и туннелю AmneziaVPN (без фрагментации пакетов).",
        "en": "Automatically pick the optimal MTU from your physical adapter and AmneziaVPN tunnel (avoids packet fragmentation).",
    },
    "dash_mtu_apply": {"ru": "Применить", "en": "Apply"},
    "dash_geo_label": {"ru": "Базы правил (GeoIP / GeoSite):", "en": "Rule databases (GeoIP / GeoSite):"},
    "dash_geo_update": {"ru": "⬇ Обновить GeoIP / GeoSite", "en": "⬇ Update GeoIP / GeoSite"},
    "dash_geo_sources": {"ru": "🔗 Источники (URL)", "en": "🔗 Sources (URL)"},
    "dash_core_label": {"ru": "Ядро Mihomo:", "en": "Mihomo core:"},
    "dash_core_check": {"ru": "🔍 Проверить", "en": "🔍 Check"},
    "dash_core_update": {"ru": "⬇ Обновить ядро", "en": "⬇ Update core"},
    "card_direct_title": {"ru": "RU-трафик (Прямой интернет)", "en": "RU Traffic (Direct)"},
    "card_direct_sub": {"ru": "Физический адаптер (мимо VPN)", "en": "Physical adapter (bypass VPN)"},
    "card_direct_foot": {"ru": "RU-сайты, банки, Госуслуги", "en": "RU sites, banks, government services"},
    "card_vpn_title": {"ru": "Зарубежный трафик (AmneziaVPN)", "en": "Foreign Traffic (AmneziaVPN)"},
    "card_vpn_sub": {"ru": "Перехват туннеля AmneziaVPN", "en": "Intercepted AmneziaVPN tunnel"},
    "card_vpn_foot": {"ru": "Зарубежный трафик + Google и ИИ", "en": "Foreign traffic + Google & AI"},
    "card_dl": {"ru": "↓ Скачивание", "en": "↓ Download"},
    "card_ul": {"ru": "↑ Отдача", "en": "↑ Upload"},
    "card_conns": {"ru": "Соединений: {n}", "en": "Connections: {n}"},
    "card_ping_tip": {"ru": "Нажмите для проверки пинга", "en": "Click to test latency"},
    "card_ping_btn": {"ru": "⚡ Пинг", "en": "⚡ Ping"},
    "session_label": {"ru": "Сессия: ↓ {dl}  ↑ {ul}", "en": "Session: ↓ {dl}  ↑ {ul}"},
    # Routing page
    "routing_title": {"ru": "Маршрутизация", "en": "Routing"},
    "routing_subtitle": {
        "ru": "Выберите один из 3 режимов работы и при необходимости добавьте исключения",
        "en": "Choose one of the 3 operating modes and optionally add custom exceptions",
    },
    "routing_modes_header": {"ru": "Режим работы шлюза", "en": "Gateway Operating Mode"},
    "routing_mode1_title": {"ru": "Режим 1 — Разделение: RU напрямую + зарубежный через VPN", "en": "Mode 1 — Split: RU Direct + Foreign via VPN"},
    "routing_mode1_desc": {
        "ru": "Российские сайты (.ru, .рф, Госуслуги, банки) идут напрямую через физический адаптер. Зарубежный трафик, Google и ИИ идут строго через AmneziaVPN.",
        "en": "Russian sites (.ru, .рф, banks) go directly via your physical adapter. Foreign traffic, Google, and AI go strictly via AmneziaVPN.",
    },
    "routing_mode2_title": {"ru": "Режим 2 — Всё через AmneziaVPN", "en": "Mode 2 — All via AmneziaVPN"},
    "routing_mode2_desc": {
        "ru": "Весь трафик (кроме локальной сети LAN и самого клиента AmneziaVPN) направляется через AmneziaVPN.",
        "en": "All traffic (except local LAN and the AmneziaVPN client itself) is routed through AmneziaVPN.",
    },
    "routing_mode3_title": {"ru": "Режим 3 — Всё через RU-трафик (напрямую)", "en": "Mode 3 — All Direct (RU)"},
    "routing_mode3_desc": {
        "ru": "Весь интернет-трафик идёт напрямую через физическую сетевую карту в обход VPN.",
        "en": "All internet traffic goes directly through your physical network adapter, bypassing VPN.",
    },
    "routing_custom_header": {"ru": "Пользовательские исключения (опционально)", "en": "Custom Exceptions (optional)"},
    "routing_add_btn": {"ru": "+ Добавить", "en": "+ Add"},
    "routing_del_btn": {"ru": "Удалить", "en": "Delete"},
    "routing_placeholder": {
        "ru": f"Домен (example.com), IP/CIDR или программа ({_APP_EXAMPLE})",
        "en": f"Domain (example.com), IP/CIDR or app ({_APP_EXAMPLE})",
    },
    # Diagnostics page
    "diag_title": {"ru": "Диагностика и логи", "en": "Diagnostics & Logs"},
    "diag_subtitle": {
        "ru": "Проверка маршрута домена и живой лог ядра Mihomo",
        "en": "Domain route checker and live Mihomo core logs",
    },
    "diag_check_header": {"ru": "Проверка маршрута домена", "en": "Domain Route Check"},
    "diag_check_placeholder": {"ru": "Введите домен, например: gosuslugi.ru или gemini.google.com", "en": "Enter a domain, e.g. gosuslugi.ru or gemini.google.com"},
    "diag_check_btn": {"ru": "Проверить маршрут", "en": "Check Route"},
    "diag_logs_header": {"ru": "Журнал работы ядра и шлюза", "en": "Core & Gateway Log"},
    "diag_filter_all": {"ru": "Все уровни", "en": "All levels"},
    "diag_filter_warn": {"ru": "Предупреждения и ошибки", "en": "Warnings & Errors"},
    "diag_filter_err": {"ru": "Только ошибки", "en": "Errors only"},
    "diag_clear_btn": {"ru": "Очистить", "en": "Clear"},
    # About page
    "about_version": {"ru": f"Версия программы {APP_VERSION}", "en": f"Version {APP_VERSION}"},
    "about_desc": {
        "ru": (
            "KotAWG — программа для раздельной маршрутизации трафика в связке с AmneziaVPN. "
            "Она позволяет направлять RU-сегмент и выбранные маршруты напрямую в сеть, минуя VPN-туннель.\n\n"
            "Протоколы: AWG и VLESS.\n"
            "Ядро: Mihomo.\n"
            "Совместимость: работает исключительно с клиентом AmneziaVPN."
        ),
        "en": (
            "KotAWG is a split-tunneling routing utility built to work with AmneziaVPN. "
            "It routes the RU segment and custom routes directly to the network, bypassing the VPN tunnel.\n\n"
            "Protocols: AWG and VLESS.\n"
            "Core: Mihomo.\n"
            "Compatibility: works exclusively with the AmneziaVPN client."
        ),
    },
    "about_github": {
        "ru": "GitHub:",
        "en": "GitHub:",
    },
    "about_thanks_title": {
        "ru": "Благодарности",
        "en": "Support & Thanks",
    },
    "about_thanks_link": {
        "ru": "Поддержать проект — CloudTips",
        "en": "Support the project — CloudTips",
    },
    # Dialogs
    "already_running_title": {"ru": "KotAWG уже запущен", "en": "KotAWG is already running"},
    "already_running_body": {
        "ru": f"Экземпляр KotAWG уже работает (проверьте {_TRAY_NAME_RU}).",
        "en": f"An instance of KotAWG is already running (check the {_TRAY_NAME_EN}).",
    },
    "geo_sources_title": {"ru": "Источники баз GeoIP и GeoSite", "en": "GeoIP & GeoSite Sources"},
    "btn_save": {"ru": "Сохранить", "en": "Save"},
    "btn_cancel": {"ru": "Отмена", "en": "Cancel"},
    "btn_close": {"ru": "Закрыть", "en": "Close"},
    "btn_reset_default": {"ru": "Сбросить по умолчанию", "en": "Reset to default"},
}


def tr(key: str, **kwargs) -> str:
    entry = TRANSLATIONS.get(key)
    if not entry:
        return key
    text = entry.get(_CURRENT_LANG) or entry.get("ru") or key
    if kwargs:
        try:
            return text.format(**kwargs)
        except Exception:
            return text
    return text
