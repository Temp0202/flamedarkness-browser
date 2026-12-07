import os
import sys
from concurrent.futures import ThreadPoolExecutor
import gzip
import http.client
import ipaddress
import io
import json
import re
import zlib
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from PyQt6.QtCore import QSettings, QStandardPaths, QThread, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QCursor, QKeySequence, QShortcut
from PyQt6.QtWebEngineCore import (
    QWebEngineDownloadRequest,
    QWebEnginePage,
    QWebEngineProfile,
    QWebEngineSettings,
    QWebEngineUrlRequestInterceptor,
)
from PyQt6.QtWebEngineWidgets import QWebEngineView
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QProgressBar,
    QComboBox,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTabWidget,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

TRACKING_DOMAINS = frozenset({
    "google-analytics.com",
    "googletagmanager.com",
    "doubleclick.net",
    "googleadservices.com",
    "connect.facebook.net",
    "analytics.google.com",
    "analytics.tiktok.com",
    "bat.bing.com",
    "hotjar.com",
    "hotjar.io",
    "segment.io",
    "segment.com",
    "mixpanel.com",
    "amplitude.com",
    "clarity.ms",
    "scorecardresearch.com",
    "quantserve.com",
})
MAX_FEED_BYTES = 64 * 1024 * 1024
MAX_FEED_LINE_LENGTH = 16 * 1024
MAX_FEED_ENTRIES = 300_000
MAX_TOTAL_THREAT_ENTRIES = 1_000_000
_DOMAIN_END = object()


class PrivacyRequestInterceptor(QWebEngineUrlRequestInterceptor):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.tracking_protection_enabled = True
        self.threat_protection_enabled = True
        self.threat_domains = frozenset()
        self.threat_urls = frozenset()
        self.tracking_matcher = DomainMatcher(TRACKING_DOMAINS)
        self.threat_matcher = DomainMatcher()
        self.threat_url_matcher = ThreatUrlMatcher()

    def interceptRequest(self, info):
        request_url = info.requestUrl()
        if self.is_tracking_blocked(request_url) or self.is_threat_blocked(request_url):
            info.block(True)

    def is_tracking_blocked(self, url):
        return (
            self.tracking_protection_enabled
            and self.tracking_matcher.matches(url.host())
        )

    def is_threat_blocked(self, url):
        return self.threat_protection_enabled and (
            self.threat_matcher.matches(url.host())
            or self.threat_url_matcher.matches(url)
        )

    def set_threat_lists(self, domains, urls):
        self.threat_domains = frozenset(domains)
        self.threat_urls = frozenset(urls)
        self.threat_matcher.update(self.threat_domains)
        self.threat_url_matcher.update(self.threat_urls)


class DomainMatcher:
    def __init__(self, domains=()):
        self._root = {}
        self.update(domains)

    def update(self, domains):
        root = {}
        for domain in domains:
            node = root
            for label in reversed(domain.lower().rstrip(".").split(".")):
                node = node.setdefault(label, {})
            node[_DOMAIN_END] = True
        self._root = root

    def matches(self, host):
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return False
        labels = host.split(".")
        node = self._root
        for label in reversed(labels):
            node = node.get(label)
            if node is None:
                return False
            if _DOMAIN_END in node:
                return True
        return False


class ThreatUrlMatcher:
    def __init__(self, urls=()):
        self.update(urls)

    def update(self, urls):
        by_authority = {}
        for normalized in urls:
            authority = normalized.split("/", 1)[0].lower()
            by_authority.setdefault(authority, set()).add(normalized)
        self._by_authority = {
            authority: frozenset(entries)
            for authority, entries in by_authority.items()
        }

    def matches(self, url):
        try:
            authority = url.host().encode("idna").decode("ascii").lower()
        except UnicodeError:
            return False
        try:
            if ipaddress.ip_address(authority).version == 6:
                authority = f"[{authority}]"
        except ValueError:
            pass
        port = url.port(-1)
        default_port = 80 if url.scheme().lower() == "http" else 443
        if port != -1 and port != default_port:
            authority = f"{authority}:{port}"
        if authority not in self._by_authority:
            return False
        normalized = normalize_threat_url(url.toString())
        return normalized in self._by_authority[authority] if normalized else False


def normalize_threat_url(value):
    try:
        parsed = urlsplit(value.strip())
        host = parsed.hostname
        if parsed.scheme.lower() not in ("http", "https") or not host:
            return None
        host = host.encode("idna").decode("ascii").lower().rstrip(".")
        port = parsed.port
    except (UnicodeError, ValueError):
        return None
    default_port = 80 if parsed.scheme.lower() == "http" else 443
    try:
        if ipaddress.ip_address(host).version == 6:
            host = f"[{host}]"
    except ValueError:
        pass
    if port is not None and port != default_port:
        host = f"{host}:{port}"
    path = parsed.path or "/"
    return f"{host}{path}?{parsed.query}" if parsed.query else f"{host}{path}"


def normalize_domain(value):
    candidate = value.lower().rstrip(".")
    if candidate.startswith("www."):
        candidate = candidate[4:]
    try:
        candidate = candidate.encode("idna").decode("ascii")
        ipaddress.ip_address(candidate)
        return None
    except ValueError:
        pass
    except UnicodeError:
        return None
    if len(candidate) > 253 or not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
        candidate,
    ) or len(candidate.rsplit(".", 1)[-1]) < 2:
        return None
    return candidate


def normalize_home_url(value):
    text = str(value).strip()
    if not text or any(character.isspace() for character in text):
        return None
    if not text.lower().startswith(("https://", "http://", "localhost")):
        text = "https://" + text
    url = QUrl.fromUserInput(text)
    if not url.isValid() or url.scheme() not in ("http", "https") or not url.host():
        return None
    return url.toString()


def configure_gpu_acceleration(enabled):
    flags = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "")
    flags = re.sub(r"(?<!\S)--disable-gpu(?!\S)", "", flags).strip()
    if not enabled:
        flags = f"{flags} --disable-gpu".strip()
        os.environ["QT_QUICK_BACKEND"] = "software"
    elif os.environ.get("QT_QUICK_BACKEND", "").lower() == "software":
        os.environ.pop("QT_QUICK_BACKEND", None)
    if flags:
        os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = flags
    else:
        os.environ.pop("QTWEBENGINE_CHROMIUM_FLAGS", None)


def resolve_address_input(value, search_engine="Ecosia"):
    text = str(value).strip()
    if not text:
        return None

    search_urls = {
        "Google": "https://www.google.com/search?",
        "DuckDuckGo": "https://duckduckgo.com/?",
        "Bing": "https://www.bing.com/search?",
        "Ecosia": "https://ecosia.org/search?",
    }

    if text.lower().startswith(("http://", "https://")):
        if any(character.isspace() for character in text):
            return None
        url = QUrl(text)
        if url.isValid() and url.scheme().lower() in ("http", "https") and url.host():
            return url
        return None

    if "://" in text or text.lower().startswith(("http:", "https:")):
        return None

    if any(character.isspace() for character in text):
        return QUrl(search_urls.get(search_engine, search_urls["Ecosia"]) + urlencode({"q": text}))

    local_address = (
        text.lower() == "localhost"
        or text.lower().startswith("localhost:")
        or text.lower().startswith("localhost/")
        or text.lower().endswith(".localhost")
        or text.lower().endswith(".local")
    )
    candidate = QUrl.fromUserInput(text)
    if not candidate.isValid() or not candidate.host():
        return None
    candidate_host = candidate.host().lower()
    local_address = local_address or candidate_host == "localhost" or candidate_host.endswith(
        (".localhost", ".local")
    )
    try:
        ip_address = ipaddress.ip_address(candidate_host)
        local_address = local_address or (
            ip_address.is_loopback or ip_address.is_private or ip_address.is_link_local
        )
    except ValueError:
        pass

    if "." not in candidate.host() and not local_address:
        return QUrl(search_urls.get(search_engine, search_urls["Ecosia"]) + urlencode({"q": text}))

    scheme = "http" if local_address else "https"
    url = QUrl.fromUserInput(f"{scheme}://{text}")
    if not url.isValid() or url.scheme() not in ("http", "https") or not url.host():
        return None
    return url


def parse_threat_feed_line(raw_line):
    line = raw_line.strip()
    if not line or line.startswith(("#", "!")):
        return set(), set()
    line = line.split("#", 1)[0].strip()
    if not line:
        return set(), set()

    urls = set()
    for match in re.findall(r"https?://[^\s\"'<>]+", line, flags=re.IGNORECASE):
        candidate = match.rstrip(",;)]}")
        normalized = normalize_threat_url(candidate)
        if normalized:
            urls.add(normalized)
    if not urls and not any(character.isspace() for character in line):
        candidate = line.strip(" ,;\"'")
        if candidate.startswith("//"):
            candidate = candidate[2:]
        if "/" in candidate and "://" not in candidate:
            normalized = normalize_threat_url("https://" + candidate)
            if normalized:
                urls.add(normalized)
    if urls:
        return set(), urls

    domains = set()
    parts = line.split()
    if len(parts) > 1:
        try:
            ipaddress.ip_address(parts[0])
            parts = parts[1:]
        except ValueError:
            pass
    for part in parts:
        candidate = part.strip(" ,;\"'")
        if candidate.startswith("*."):
            candidate = candidate[2:]
        normalized = normalize_domain(candidate)
        if normalized:
            domains.add(normalized)
    return domains, urls


def parse_saved_threat_urls(values):
    urls = set()
    for value in values:
        text = str(value).strip()
        if "://" not in text:
            text = "https://" + text
        normalized = normalize_threat_url(text)
        if normalized:
            urls.add(normalized)
    return urls


def parse_saved_domains(values):
    domains = set()
    for value in values:
        normalized = normalize_domain(str(value))
        if normalized:
            domains.add(normalized)
    return domains


class ThreatFeedUpdateThread(QThread):
    feeds_updated = pyqtSignal(object)
    update_failed = pyqtSignal(str)
    FEEDS = (
        "https://openphish.com/feed.txt",
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/refs/heads/master/phishing-links-ACTIVE.txt",
        "https://data.mendeley.com/datasets/vfszbj9b36/1/files/97e4b9fc-8c55-4579-ae80-d30740d00913",
        "https://data.mendeley.com/datasets/vfszbj9b36/1/files/f0de314f-ea72-4385-9faa-f06593bb0a2d",
        "https://ismalicious.com/downloads/blocklist/blocklist-domains-phishing.txt",
    )

    @staticmethod
    def fetch_feed(feed_url):
        if not feed_url.lower().startswith("https://"):
            raise ValueError("Threat feeds must use HTTPS")
        request = Request(
            feed_url,
            headers={
                "User-Agent": "FlameDarkness/4.0 threat-list updater",
                "Accept-Encoding": "gzip",
            },
        )
        domains = set()
        urls = set()
        total_bytes = 0
        total_entries = 0
        with urlopen(request, timeout=30) as response:
            if not response.geturl().lower().startswith("https://"):
                raise ValueError("Threat feed redirected to a non-HTTPS URL")
            stream = response
            if response.headers.get("Content-Encoding", "").lower() == "gzip":
                stream = gzip.GzipFile(fileobj=response)
            text_stream = io.TextIOWrapper(stream, encoding="utf-8", errors="replace")
            line_number = 0
            while True:
                line = text_stream.readline(MAX_FEED_LINE_LENGTH + 1)
                if not line:
                    break
                line_number += 1
                if len(line) > MAX_FEED_LINE_LENGTH:
                    raise ValueError(
                        f"Feed line {line_number} exceeds the "
                        f"{MAX_FEED_LINE_LENGTH}-character limit"
                    )
                total_bytes += len(line.encode("utf-8"))
                if total_bytes > MAX_FEED_BYTES:
                    raise ValueError(
                        f"Feed exceeds the {MAX_FEED_BYTES // (1024 * 1024)} MiB limit"
                    )
                line_domains, line_urls = parse_threat_feed_line(line)
                domains.update(line_domains)
                urls.update(line_urls)
                total_entries = len(domains) + len(urls)
                if total_entries > MAX_FEED_ENTRIES:
                    raise ValueError(
                        f"Feed exceeds the {MAX_FEED_ENTRIES:,}-entry limit"
                    )
        if not domains and not urls:
            raise ValueError("No valid entries were found")
        return domains, urls

    def run(self):
        threat_list = {"domains": set(), "urls": set(), "errors": []}
        with ThreadPoolExecutor(max_workers=max(1, min(5, len(self.FEEDS)))) as executor:
            results = executor.map(self._fetch_feed_result, self.FEEDS)
            for feed_url, result in zip(self.FEEDS, results):
                domains, urls, error = result
                if error:
                    threat_list["errors"].append(f"{feed_url}: {error}")
                    continue
                threat_list["domains"].update(domains)
                threat_list["urls"].update(urls)
                if (
                    len(threat_list["domains"]) + len(threat_list["urls"])
                    > MAX_TOTAL_THREAT_ENTRIES
                ):
                    self.update_failed.emit(
                        f"Combined threat feeds exceed the "
                        f"{MAX_TOTAL_THREAT_ENTRIES:,}-entry limit"
                    )
                    return
        if not threat_list["domains"] and not threat_list["urls"]:
            self.update_failed.emit(
                "\n".join(threat_list["errors"]) or "No entries were found in the feeds."
            )
            return
        self.feeds_updated.emit(threat_list)

    @classmethod
    def _fetch_feed_result(cls, feed_url):
        try:
            domains, urls = cls.fetch_feed(feed_url)
            return domains, urls, None
        except (
            URLError,
            TimeoutError,
            OSError,
            ValueError,
            EOFError,
            http.client.HTTPException,
            zlib.error,
        ) as error:
            return set(), set(), str(error)


class BrowserPage(QWebEnginePage):
    threatBlocked = pyqtSignal(str)

    def __init__(self, profile, parent, create_tab, interceptor):
        super().__init__(profile, parent)
        self.create_tab = create_tab
        self.interceptor = interceptor

    def createWindow(self, window_type):
        return self.create_tab().page()

    def acceptNavigationRequest(self, url, navigation_type, is_main_frame):
        if self.interceptor.is_threat_blocked(url):
            self.threatBlocked.emit(url.host())
            return False
        return super().acceptNavigationRequest(url, navigation_type, is_main_frame)


class FlameDarknessWindow(QMainWindow):
    HOME_URL = "https://www.ecosia.org"

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Flame Darkness 4.0")
        self.resize(1200, 680)
        self.setMinimumSize(720, 480)
        self.preferences = QSettings("FlameDarkness", "FlameDarknessBrowser")
        saved_home_url = normalize_home_url(
            self.preferences.value("home_url", self.HOME_URL)
        )
        self.home_url = saved_home_url or self.HOME_URL
        if saved_home_url is None:
            self.preferences.setValue("home_url", self.home_url)
        self.javascript_enabled = self.preferences.value(
            "javascript_enabled", True, type=bool
        )
        self.dark_mode_enabled = self.preferences.value("dark_mode_enabled", True, type=bool)
        self.threat_protection_enabled = self.preferences.value(
            "threat_protection_enabled", True, type=bool
        )
        self.tracking_protection_enabled = self.preferences.value(
            "tracking_protection_enabled", True, type=bool
        )
        self.block_third_party_cookies = self.preferences.value(
            "block_third_party_cookies", True, type=bool
        )
        self.search_engine = self.preferences.value("search_engine", "Ecosia")
        self.threat_list_path = Path(
            QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppDataLocation)
        ) / "threat_domains.json"
        self.threat_urls = set()
        self.threat_domains = self.load_threat_domains()
        self.feed_thread = None
        self._close_when_feed_finished = False
        self.low_power_mode = self.preferences.value(
            "low_power_mode", False, type=bool
        )
        self.gpu_acceleration_enabled = self.preferences.value(
            "gpu_acceleration_enabled", True, type=bool
        )

        self.profile = QWebEngineProfile(self)
        # User agent commented out to improve website compatibility.
        # self.profile.setHttpUserAgent(
        #    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        #    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"
        # )
        self.profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.MemoryHttpCache)
        self.profile.setPersistentCookiesPolicy(
            QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies
        )
        self.profile.cookieStore().setCookieFilter(self.accept_cookie)
        self.interceptor = PrivacyRequestInterceptor(self)
        self.interceptor.set_threat_lists(self.threat_domains, self.threat_urls)
        self.interceptor.threat_protection_enabled = self.threat_protection_enabled
        self.interceptor.tracking_protection_enabled = self.tracking_protection_enabled
        self.profile.setUrlRequestInterceptor(self.interceptor)
        self.profile.downloadRequested.connect(self.download_requested)

        self.bookmarks = []
        self.history = []
        self.downloads = []
        self.shortcuts = []
        self._fullscreen_was_maximized = False
        self._build_ui()
        self._add_shortcuts()
        self.add_tab(self.home_url)

    def _build_ui(self):
        self.setStyleSheet("""
            QMainWindow { background: #f3f5f8; }
            QToolBar {
                background: #f1f2f4; border: 0; spacing: 4px;
                padding: 6px 10px 5px;
            }
            QPushButton#toolbarButton {
                color: #343a40; background: transparent; border: 0;
                border-radius: 9px; padding: 5px; min-height: 28px;
                min-width: 30px; font-size: 16px;
            }
            QPushButton#toolbarButton:hover { background: #e2e4e8; }
            QPushButton#toolbarButton:pressed { background: #d4d7dc; }
            QLineEdit {
                background: #e5e7eb; border: 1px solid transparent;
                border-radius: 11px; padding: 7px 14px; color: #202630;
            }
            QLineEdit:hover { background: #e0e2e6; }
            QLineEdit:focus { background: white; border: 1px solid #c5c9d0; }
            QTabWidget::pane { border: 0; background: white; }
            QTabBar { background: #f1f2f4; qproperty-drawBase: 0; }
            QTabBar::tab {
                background: transparent; color: #50565f; padding: 7px 16px;
                margin: 3px 3px 0; border-radius: 8px; min-width: 90px;
            }
            QTabBar::tab:selected { background: white; color: #202630; }
            QTabBar::tab:hover:!selected { background: #e5e7eb; }
            QStatusBar { background: #f3f5f8; color: #374151; }
            QGroupBox {
                color: #202630; font-size: 14px; font-weight: 600;
                border: 1px solid #cbd2dc; border-radius: 8px;
                margin-top: 12px; padding: 14px 12px 10px;
            }
            QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 5px; }
            QLabel { color: #293241; }
            QCheckBox { color: #202630; spacing: 8px; padding: 4px 0; }
            QPushButton, QComboBox {
                color: #202630; background: #ffffff;
                border: 1px solid #aeb8c5; border-radius: 6px;
                padding: 7px 10px; min-height: 20px;
            }
            QPushButton:hover, QComboBox:hover { background: #edf2f8; }
            QPushButton:pressed { background: #dfe8f3; }
            QProgressBar { border: 0; background: transparent; height: 3px; }
            QProgressBar::chunk { background: #3982e4; }
        """)

        navigation_toolbar = QToolBar("Navigation")
        navigation_toolbar.setMovable(False)
        navigation_toolbar.setFloatable(False)
        self.navigation_toolbar = navigation_toolbar
        self.addToolBar(navigation_toolbar)
        navigation_row = QWidget()
        navigation_layout = QHBoxLayout(navigation_row)
        navigation_layout.setContentsMargins(2, 1, 2, 1)
        navigation_layout.setSpacing(5)
        self.back_button = self._toolbar_button("‹", self.active_view_back)
        self.back_button.setToolTip("Back")
        self.forward_button = self._toolbar_button("›", self.active_view_forward)
        self.forward_button.setToolTip("Forward")
        navigation_layout.addWidget(self.back_button)
        navigation_layout.addWidget(self.forward_button)
        self.url_bar = QLineEdit()
        self.url_bar.setPlaceholderText("Search or enter website name")
        self.url_bar.setClearButtonEnabled(True)
        self.url_bar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.url_bar.setMinimumWidth(80)
        self.url_bar.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.url_bar.returnPressed.connect(self.navigate_to_url)
        navigation_layout.addWidget(self.url_bar, 1)
        self.reload_button = self._toolbar_button("↻", self.active_view_reload)
        self.reload_button.setToolTip("Reload")
        self.bookmark_action = self._toolbar_button("☆", self.add_bookmark)
        self.bookmark_action.setToolTip("Bookmark this page")
        self.downloads_button = self._toolbar_button("↓", self.show_downloads)
        self.downloads_button.setToolTip("Downloads")
        self.menu_button = self._toolbar_button("⋯", self.show_browser_menu)
        self.menu_button.setToolTip("Browser menu")
        self.new_tab_button = self._toolbar_button("+", lambda: self.add_tab(self.home_url))
        self.new_tab_button.setToolTip("New tab")
        for button in (
            self.reload_button,
            self.bookmark_action,
            self.downloads_button,
            self.menu_button,
            self.new_tab_button,
        ):
            navigation_layout.addWidget(button)
        navigation_row.setMinimumWidth(0)
        navigation_row.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed
        )
        self.navigation_row = navigation_row
        navigation_toolbar.addWidget(navigation_row)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setTabsClosable(True)
        self.tabs.setMovable(True)
        self.tabs.setUsesScrollButtons(True)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self.sync_active_tab)
        self.tabs.currentChanged.connect(self.update_page_lifecycle_states)
        self.find_bar = QWidget()
        find_layout = QHBoxLayout(self.find_bar)
        find_layout.setContentsMargins(12, 8, 12, 8)
        find_layout.addWidget(QLabel("Find"))
        self.find_input = QLineEdit()
        self.find_input.setPlaceholderText("Find on page")
        self.find_input.textChanged.connect(self.find_in_page)
        self.find_input.returnPressed.connect(self.find_next)
        find_layout.addWidget(self.find_input)
        find_layout.addWidget(self._button("Previous", self.find_previous))
        find_layout.addWidget(self._button("Next", self.find_next))
        find_layout.addWidget(self._button("×", self.close_find))
        self.find_bar.hide()

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setTextVisible(False)
        self.progress.hide()

        center = QWidget()
        layout = QVBoxLayout(center)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.tabs)
        layout.addWidget(self.find_bar)
        layout.addWidget(self.progress)
        self.setCentralWidget(center)
        self.statusBar().showMessage("Private browsing · History and cookies are cleared when you close the browser")
        self._build_settings_page()

    def _build_settings_page(self):
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(44, 32, 44, 32)
        layout.setSpacing(16)
        heading = QLabel("Settings")
        heading.setStyleSheet("font-size: 26px; font-weight: 600; color: #202630;")
        layout.addWidget(heading)
        description = QLabel("Customize the browser. Preferences are saved on this device.")
        description.setStyleSheet("color: #657080;")
        layout.addWidget(description)

        general = QGroupBox("General")
        general_form = QFormLayout(general)
        self.homepage_input = QLineEdit(self.home_url)
        self.homepage_input.setPlaceholderText("https://ecosia.org")
        general_form.addRow("Homepage", self.homepage_input)
        self.search_engine_combo = QComboBox()
        self.search_engine_combo.addItems(("Ecosia", "Google", "DuckDuckGo", "Bing",))
        search_index = self.search_engine_combo.findText(self.search_engine)
        self.search_engine_combo.setCurrentIndex(max(search_index, 0))
        general_form.addRow("Search engine", self.search_engine_combo)
        layout.addWidget(general)

        appearance = QGroupBox("Appearance and websites")
        appearance_layout = QVBoxLayout(appearance)
        self.dark_mode_setting = QCheckBox("Use dark appearance for websites")
        self.dark_mode_setting.setChecked(self.dark_mode_enabled)
        self.dark_mode_setting.toggled.connect(self.set_dark_mode)
        appearance_layout.addWidget(self.dark_mode_setting)
        self.javascript_setting = QCheckBox("Allow JavaScript")
        self.javascript_setting.setChecked(self.javascript_enabled)
        self.javascript_setting.toggled.connect(self.set_javascript_enabled)
        appearance_layout.addWidget(self.javascript_setting)
        self.low_power_setting = QCheckBox(
            "Low Power Mode: freeze inactive tabs to reduce background battery use"
        )
        self.low_power_setting.setChecked(self.low_power_mode)
        self.low_power_setting.toggled.connect(self.set_low_power_mode)
        appearance_layout.addWidget(self.low_power_setting)
        layout.addWidget(appearance)

        performance = QGroupBox("Performance")
        performance_layout = QVBoxLayout(performance)
        self.gpu_acceleration_setting = QCheckBox(
            "Use GPU acceleration (restart required)"
        )
        self.gpu_acceleration_setting.setChecked(self.gpu_acceleration_enabled)
        self.gpu_acceleration_setting.toggled.connect(self.set_gpu_acceleration)
        performance_layout.addWidget(self.gpu_acceleration_setting)
        gpu_note = QLabel(
            "Enabled by default when supported by Qt WebEngine and your graphics drivers. "
            "Turn it off to force software rendering if you see graphics-related crashes. "
            "Restart the browser for changes to take effect."
        )
        gpu_note.setWordWrap(True)
        gpu_note.setStyleSheet("color: #657080;")
        performance_layout.addWidget(gpu_note)
        layout.addWidget(performance)

        privacy = QGroupBox("Privacy")
        privacy_layout = QVBoxLayout(privacy)
        self.tracking_setting = QCheckBox("Block tracking domains")
        self.tracking_setting.setChecked(self.tracking_protection_enabled)
        self.tracking_setting.toggled.connect(self.set_tracking_protection)
        privacy_layout.addWidget(self.tracking_setting)
        self.third_party_cookie_setting = QCheckBox("Block third-party cookies")
        self.third_party_cookie_setting.setChecked(self.block_third_party_cookies)
        self.third_party_cookie_setting.toggled.connect(
            self.set_third_party_cookie_blocking
        )
        self.third_party_cookie_setting.setToolTip(
            "Allowing third-party cookies can help some embedded media and sign-in flows, "
            "but permits more cross-site tracking."
        )
        privacy_layout.addWidget(self.third_party_cookie_setting)
        privacy_layout.addWidget(
            self._button("Clear session history", self.clear_history)
        )
        tracking_note = QLabel(
            f"Tracking protection blocks requests to {len(TRACKING_DOMAINS)} common "
            "analytics and advertising domains. It can affect site features; turn it off "
            "for a site if something stops working."
        )
        tracking_note.setWordWrap(True)
        tracking_note.setStyleSheet("color: #657080;")
        privacy_layout.addWidget(tracking_note)
        layout.addWidget(privacy)

        security = QGroupBox("Fraudulent website protection")
        security_layout = QVBoxLayout(security)
        self.threat_protection_setting = QCheckBox(
            "Block phishing and malware domains"
        )
        self.threat_protection_setting.setChecked(self.threat_protection_enabled)
        self.threat_protection_setting.toggled.connect(
            self.set_threat_protection
        )
        security_layout.addWidget(self.threat_protection_setting)
        self.threat_list_status = QLabel()
        self.threat_list_status.setWordWrap(True)
        self.threat_list_status.setStyleSheet("color: #657080;")
        security_layout.addWidget(self.threat_list_status)
        self.update_feeds_button = QPushButton("Update threat lists")
        self.update_feeds_button.clicked.connect(self.update_threat_feeds)
        security_layout.addWidget(self.update_feeds_button, alignment=Qt.AlignmentFlag.AlignLeft)
        feed_note = QLabel(
            "Uses online phishing and malware feeds. Exact listed URLs and listed domains "
            "(including their subdomains) are blocked before navigation; URL feeds are also "
            "checked against page and resource requests. Lists are stored locally, and visited "
            "sites are not sent to feed providers. This is not a guarantee of safety."
        )
        feed_note.setWordWrap(True)
        feed_note.setStyleSheet("color: #657080;")
        security_layout.addWidget(feed_note)
        layout.addWidget(security)

        save_row = QHBoxLayout()
        save_row.addStretch(1)
        save_button = QPushButton("Save settings")
        save_button.clicked.connect(self.save_general_settings)
        save_row.addWidget(save_button)
        layout.addLayout(save_row)
        layout.addStretch(1)

        self.settings_page = QScrollArea()
        self.settings_page.setWidgetResizable(True)
        self.settings_page.setFrameShape(QScrollArea.Shape.NoFrame)
        self.settings_page.setWidget(content)
        self.refresh_threat_list_status()

    def load_threat_domains(self):
        try:
            if self.threat_list_path.stat().st_size > 128 * 1024 * 1024:
                raise ValueError("the saved threat list exceeds the 128 MiB limit")
            data = json.loads(self.threat_list_path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return parse_saved_domains(data)
            if not isinstance(data, dict):
                raise ValueError("the stored threat list has an invalid format")
            domains = data.get("domains", [])
            urls = data.get("urls", [])
            if not isinstance(domains, list) or not isinstance(urls, list):
                raise ValueError("the stored threat list has invalid entries")
            self.threat_urls = parse_saved_threat_urls(urls)
            return parse_saved_domains(domains)
        except FileNotFoundError:
            return set()
        except (OSError, ValueError, TypeError) as error:
            print(f"Could not load the saved threat list: {error}", file=sys.stderr)
            return set()

    def open_settings(self):
        index = self.tabs.indexOf(self.settings_page)
        if index == -1:
            index = self.tabs.addTab(self.settings_page, "Settings")
        self.tabs.setCurrentIndex(index)

    def save_general_settings(self):
        text = self.homepage_input.text().strip()
        home_url = normalize_home_url(text)
        if home_url is None:
            self.statusBar().showMessage("Enter a valid HTTP or HTTPS homepage URL", 5000)
            self.homepage_input.setFocus()
            return
        self.home_url = home_url
        self.homepage_input.setText(home_url)
        self.search_engine = self.search_engine_combo.currentText()
        self.preferences.setValue("home_url", self.home_url)
        self.preferences.setValue("search_engine", self.search_engine)
        self.statusBar().showMessage("Settings saved", 3000)

    def set_javascript_enabled(self, enabled):
        self.javascript_enabled = enabled
        self.preferences.setValue("javascript_enabled", enabled)
        for index in range(self.tabs.count()):
            view = self.tabs.widget(index)
            if isinstance(view, QWebEngineView):
                view.settings().setAttribute(
                    QWebEngineSettings.WebAttribute.JavascriptEnabled, enabled
                )

    def set_low_power_mode(self, enabled):
        self.low_power_mode = enabled
        self.preferences.setValue("low_power_mode", enabled)
        self.update_page_lifecycle_states()

    def set_gpu_acceleration(self, enabled):
        self.gpu_acceleration_enabled = enabled
        self.preferences.setValue("gpu_acceleration_enabled", enabled)
        self.statusBar().showMessage(
            "GPU acceleration preference saved; restart the browser to apply it",
            6000,
        )

    def update_page_lifecycle_states(self, _index=None):
        active_index = self.tabs.currentIndex()
        for index in range(self.tabs.count()):
            view = self.tabs.widget(index)
            if not isinstance(view, QWebEngineView):
                continue
            page = view.page()
            if not self.low_power_mode:
                state = QWebEnginePage.LifecycleState.Active
            elif index == active_index or page.recentlyAudible():
                state = QWebEnginePage.LifecycleState.Active
            else:
                state = QWebEnginePage.LifecycleState.Frozen
            if page.lifecycleState() != state:
                page.setLifecycleState(state)

    def set_dark_mode(self, enabled):
        self.dark_mode_enabled = enabled
        self.preferences.setValue("dark_mode_enabled", enabled)
        for index in range(self.tabs.count()):
            view = self.tabs.widget(index)
            if isinstance(view, QWebEngineView):
                view.settings().setAttribute(
                    QWebEngineSettings.WebAttribute.ForceDarkMode, enabled
                )

    def set_tracking_protection(self, enabled):
        self.tracking_protection_enabled = enabled
        self.interceptor.tracking_protection_enabled = enabled
        self.preferences.setValue("tracking_protection_enabled", enabled)
        self.statusBar().showMessage(
            "Tracking protection " + ("enabled" if enabled else "disabled"),
            3000,
        )

    def set_third_party_cookie_blocking(self, enabled):
        self.block_third_party_cookies = enabled
        self.preferences.setValue("block_third_party_cookies", enabled)
        self.statusBar().showMessage(
            "Third-party cookie setting changed; reload pages for it to take effect",
            5000,
        )

    def accept_cookie(self, request):
        return not (self.block_third_party_cookies and request.thirdParty)

    def set_threat_protection(self, enabled):
        self.threat_protection_enabled = enabled
        self.interceptor.threat_protection_enabled = enabled
        self.preferences.setValue("threat_protection_enabled", enabled)

    def refresh_threat_list_status(self):
        updated = self.preferences.value("threat_list_updated", "")
        total = len(self.threat_domains) + len(self.threat_urls)
        if total:
            message = (
                f"{len(self.threat_domains):,} blocked domains · "
                f"{len(self.threat_urls):,} blocked URLs"
            )
            if updated:
                message += f" · Last updated {updated}"
        else:
            message = "No threat list downloaded yet. Update the lists to enable domain matching."
        self.threat_list_status.setText(message)

    def update_threat_feeds(self):
        if self.feed_thread and self.feed_thread.isRunning():
            return
        self.update_feeds_button.setEnabled(False)
        self.threat_list_status.setText("Downloading threat lists…")
        thread = ThreatFeedUpdateThread(self)
        self.feed_thread = thread
        thread.feeds_updated.connect(self.accept_threat_feeds)
        thread.update_failed.connect(self.threat_feed_update_failed)
        thread.finished.connect(self.threat_feed_thread_finished)
        thread.start()

    def accept_threat_feeds(self, threat_list):
        domains = set(threat_list["domains"])
        urls = set(threat_list["urls"])
        try:
            self.threat_list_path.parent.mkdir(parents=True, exist_ok=True)
            temporary_path = self.threat_list_path.with_suffix(".tmp")
            temporary_path.write_text(
                json.dumps(
                    {
                        "domains": sorted(domains),
                        "urls": sorted(urls),
                    },
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            temporary_path.replace(self.threat_list_path)
        except OSError as error:
            self.threat_list_status.setText(f"Could not save threat lists: {error}")
            self.statusBar().showMessage("Threat list update could not be saved", 5000)
            return
        self.threat_domains = set(domains)
        self.threat_urls = set(urls)
        self.interceptor.set_threat_lists(domains, urls)
        from datetime import datetime, timezone

        updated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        self.preferences.setValue("threat_list_updated", updated)
        self.refresh_threat_list_status()
        errors = threat_list.get("errors", [])
        if errors:
            self.threat_list_status.setText(
                f"{len(domains):,} blocked domains · {len(urls):,} blocked URLs · "
                f"{len(errors)} feed(s) failed; first error: {errors[0]}"
            )
            self.statusBar().showMessage(
                f"Threat lists partially updated; {len(errors)} feed(s) failed",
                8000,
            )
        else:
            self.statusBar().showMessage(
                f"Threat lists updated ({len(domains):,} domains, {len(urls):,} URLs)",
                5000,
            )

    def threat_feed_update_failed(self, error):
        self.threat_list_status.setText(f"Threat list update failed: {error}")
        self.statusBar().showMessage("Could not update threat lists", 5000)

    def threat_feed_thread_finished(self):
        self.update_feeds_button.setEnabled(True)
        self.feed_thread = None
        if self._close_when_feed_finished:
            self.close()

    def show_blocked_site(self, host):
        self.statusBar().showMessage(
            f"Blocked potentially malicious website: {host}", 10000
        )

    def closeEvent(self, event):
        if self.feed_thread and self.feed_thread.isRunning():
            self._close_when_feed_finished = True
            self.setEnabled(False)
            self.statusBar().showMessage(
                "Waiting for the threat-list update to finish before closing…"
            )
            event.ignore()
            return
        super().closeEvent(event)

    @staticmethod
    def _button(text, callback):
        from PyQt6.QtWidgets import QPushButton

        button = QPushButton(text)
        button.setFlat(True)
        button.clicked.connect(callback)
        return button

    @staticmethod
    def _toolbar_button(text, callback):
        button = QPushButton(text)
        button.setObjectName("toolbarButton")
        button.setFlat(True)
        button.setFixedSize(36, 34)
        button.clicked.connect(callback)
        return button

    def _add_shortcuts(self):
        shortcuts = (
            ("Ctrl+L", self.focus_address_bar),
            ("Ctrl+T", lambda: self.add_tab(self.home_url)),
            ("Ctrl+W", self.close_current_tab),
            ("Ctrl+R", self.active_view_reload),
            ("Ctrl+F", self.open_find),
            ("Ctrl+D", self.add_bookmark),
            ("Alt+Left", self.active_view_back),
            ("Alt+Right", self.active_view_forward),
            ("Ctrl+,", self.open_settings),
        )
        for key, callback in shortcuts:
            shortcut = QShortcut(QKeySequence(key), self)
            shortcut.activated.connect(callback)
            self.shortcuts.append(shortcut)

    def add_tab(self, url=None):
        view = QWebEngineView()
        page = BrowserPage(
            self.profile, view, lambda: self.add_tab(), self.interceptor
        )
        view.setPage(page)
        page.threatBlocked.connect(self.show_blocked_site)
        page.recentlyAudibleChanged.connect(self.update_page_lifecycle_states)
        page.fullScreenRequested.connect(self.handle_fullscreen_request)
        page.renderProcessTerminated.connect(
            lambda status, code, browser=view: self.handle_renderer_crash(
                browser, status, code
            )
        )

        settings = view.settings()
        settings.setAttribute(
            QWebEngineSettings.WebAttribute.ForceDarkMode, self.dark_mode_enabled
        )
        settings.setAttribute(QWebEngineSettings.WebAttribute.WebRTCPublicInterfacesOnly, True)
        for attribute in (
            QWebEngineSettings.WebAttribute.AllowRunningInsecureContent,
            QWebEngineSettings.WebAttribute.AllowGeolocationOnInsecureOrigins,
            QWebEngineSettings.WebAttribute.ReadingFromCanvasEnabled,
            QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls,
            QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls,
            QWebEngineSettings.WebAttribute.JavascriptCanAccessClipboard,
        ):
            settings.setAttribute(attribute, False)
        settings.setAttribute(
            QWebEngineSettings.WebAttribute.FullScreenSupportEnabled, True
        )
        settings.setAttribute(
            QWebEngineSettings.WebAttribute.JavascriptEnabled,
            self.javascript_enabled,
        )

        index = self.tabs.addTab(view, "New Tab")
        self.tabs.setCurrentIndex(index)
        view.urlChanged.connect(lambda url, browser=view: self.page_url_changed(browser, url))
        view.titleChanged.connect(lambda title, browser=view: self.page_title_changed(browser, title))
        view.loadProgress.connect(lambda value, browser=view: self.page_load_progress(browser, value))
        view.loadFinished.connect(lambda ok, browser=view: self.page_load_finished(browser, ok))
        view.loadStarted.connect(lambda browser=view: self.page_load_started(browser))
        if url:
            view.setUrl(QUrl(url))
        else:
            view.setUrl(QUrl(self.home_url))
        return view

    def active_view(self):
        current = self.tabs.currentWidget()
        return current if isinstance(current, QWebEngineView) else None

    def active_view_back(self):
        if self.active_view():
            self.active_view().back()

    def active_view_forward(self):
        if self.active_view():
            self.active_view().forward()

    def active_view_reload(self):
        if self.active_view():
            self.active_view().reload()

    def go_home(self):
        view = self.active_view()
        if view:
            view.setUrl(QUrl(self.home_url))
        else:
            self.add_tab(self.home_url)

    def navigate_to_url(self):
        text = self.url_bar.text().strip()
        if not text:
            return
        url = resolve_address_input(text, self.search_engine)
        if url is None:
            self.statusBar().showMessage(
                "Enter a valid website address or search query", 5000
            )
            return
        view = self.active_view() or self.add_tab(self.home_url)
        self.url_bar.clearFocus()
        view.setUrl(url)

    def handle_fullscreen_request(self, request):
        request.accept()
        if request.toggleOn():
            self._fullscreen_was_maximized = self.isMaximized()
            self.navigation_toolbar.hide()
            self.tabs.tabBar().hide()
            self.statusBar().hide()
            self.showFullScreen()
        else:
            self.showNormal()
            self.navigation_toolbar.show()
            self.tabs.tabBar().show()
            self.statusBar().show()
            if self._fullscreen_was_maximized:
                self.showMaximized()

    def handle_renderer_crash(self, view, status, exit_code):
        if view is self.active_view():
            self.progress.hide()
            self.statusBar().showMessage(
                f"This page stopped unexpectedly (renderer status {status}, "
                f"code {exit_code}). Reload the page to try again.",
                10000,
            )

    def page_url_changed(self, view, url):
        if view is not self.active_view():
            return
        if not self.url_bar.hasFocus():
            self.url_bar.setText(url.toString())
        self.bookmark_action.setText(
            "★" if any(item["url"] == url.toString() for item in self.bookmarks) else "☆"
        )
        if url.scheme() in ("http", "https") and url.host():
            self.history.insert(0, {"title": url.host(), "url": url.toString()})
            self.history = self.history[:100]

    def page_title_changed(self, view, title):
        index = self.tabs.indexOf(view)
        if index != -1:
            self.tabs.setTabText(index, (title or "New Tab")[:28])
            self.tabs.setTabToolTip(index, title or view.url().toString())
            if view is self.active_view():
                self.setWindowTitle(f"{title or 'New Tab'} — Flame Darkness 4.0")

    def page_load_started(self, view):
        if view is self.active_view():
            self.progress.setValue(0)
            self.progress.show()

    def page_load_progress(self, view, value):
        if view is self.active_view():
            self.progress.setValue(value)

    def page_load_finished(self, view, ok):
        if view is self.active_view():
            self.progress.hide()
            self.statusBar().showMessage(
                "Page loaded" if ok else "Could not load page", 3000
            )

    def sync_active_tab(self, _index):
        view = self.active_view()
        if not view:
            self.url_bar.clear()
            self.bookmark_action.setText("☆")
            self.setWindowTitle("Settings — Flame Darkness")
            return
        self.url_bar.setText(view.url().toString())
        self.setWindowTitle(f"{view.title() or 'New Tab'} — Flame Darkness 4.0")
        self.bookmark_action.setText(
            "★" if any(item["url"] == view.url().toString() for item in self.bookmarks) else "☆"
        )

    def close_tab(self, index):
        view = self.tabs.widget(index)
        self.tabs.removeTab(index)
        if view is not self.settings_page:
            view.deleteLater()
        if self.tabs.count() == 0:
            self.add_tab(self.home_url)

    def close_current_tab(self):
        index = self.tabs.currentIndex()
        if index >= 0:
            self.close_tab(index)

    def add_bookmark(self):
        view = self.active_view()
        if not view or not view.url().host():
            return
        url = view.url().toString()
        if any(item["url"] == url for item in self.bookmarks):
            self.bookmarks = [item for item in self.bookmarks if item["url"] != url]
            self.bookmark_action.setText("☆")
            self.statusBar().showMessage("Bookmark removed", 2000)
        else:
            self.bookmarks.insert(0, {"title": view.title() or view.url().host(), "url": url})
            self.bookmark_action.setText("★")
            self.statusBar().showMessage("Bookmark added", 2000)

    def show_bookmarks(self):
        menu = QMenu(self)
        if not self.bookmarks:
            menu.addAction("No bookmarks yet").setEnabled(False)
        for item in self.bookmarks:
            menu.addAction(
                item["title"],
                lambda checked=False, url=item["url"]: self.open_url_in_tab(url),
            )
        menu.exec(QCursor.pos())

    def show_browser_menu(self):
        menu = QMenu(self)
        menu.addAction("New Tab", lambda: self.add_tab(self.home_url))
        menu.addAction("Home", self.go_home)
        menu.addSeparator()

        bookmarks_menu = menu.addMenu("Bookmarks")
        if not self.bookmarks:
            bookmarks_menu.addAction("No bookmarks yet").setEnabled(False)
        for item in self.bookmarks:
            bookmarks_menu.addAction(
                item["title"],
                lambda checked=False, url=item["url"]: self.open_url_in_tab(url),
            )

        history_menu = menu.addMenu("History")
        if not self.history:
            history_menu.addAction("No history in this session").setEnabled(False)
        else:
            for item in self.history:
                history_menu.addAction(
                    item["title"],
                    lambda checked=False, url=item["url"]: self.open_url_in_tab(url),
                )
            history_menu.addSeparator()
            history_menu.addAction("Clear History", self.clear_history)

        menu.addAction("Downloads", self.show_downloads)
        menu.addAction("Settings", self.open_settings)
        menu.exec(self.menu_button.mapToGlobal(
            self.menu_button.rect().bottomLeft()
        ))

    def show_history(self):
        menu = QMenu(self)
        if not self.history:
            menu.addAction("No history in this session").setEnabled(False)
        else:
            for item in self.history:
                menu.addAction(
                    item["title"],
                    lambda checked=False, url=item["url"]: self.open_url_in_tab(url),
                )
            menu.addSeparator()
            menu.addAction("Clear History", self.clear_history)
        menu.exec(self.mapToGlobal(self.rect().topLeft()))

    def open_url_in_tab(self, url):
        view = self.active_view() or self.add_tab()
        view.setUrl(QUrl(url))

    def clear_history(self):
        self.history.clear()
        self.statusBar().showMessage("Session history cleared", 2000)

    def show_downloads(self):
        menu = QMenu(self)
        if not self.downloads:
            menu.addAction("No downloads this session").setEnabled(False)
        for item in reversed(self.downloads):
            menu.addAction(f"{item['status']} · {item['name']}").setEnabled(False)
        menu.exec(QCursor.pos())

    def download_requested(self, download):
        suggested_name = download.downloadFileName() or "download"
        path, _ = QFileDialog.getSaveFileName(
            self, "Save download", suggested_name
        )
        if not path:
            download.cancel()
            return
        from pathlib import Path

        target = Path(path)
        download.setDownloadDirectory(str(target.parent))
        download.setDownloadFileName(target.name)
        item = {"name": target.name, "status": "Downloading"}
        self.downloads.append(item)
        self.downloads = self.downloads[-100:]
        download.accept()
        download.stateChanged.connect(lambda state: self.update_download(item, state))

    def update_download(self, item, state):
        if state == QWebEngineDownloadRequest.DownloadState.DownloadCompleted:
            item["status"] = "Finished"
        elif state in (
            QWebEngineDownloadRequest.DownloadState.DownloadCancelled,
            QWebEngineDownloadRequest.DownloadState.DownloadInterrupted,
        ):
            item["status"] = "Failed"
        else:
            item["status"] = "Downloading"
        self.statusBar().showMessage(f"{item['status']}: {item['name']}", 5000)

    def toggle_javascript(self, state):
        self.set_javascript_enabled(state == Qt.CheckState.Checked.value)

    def focus_address_bar(self):
        self.url_bar.setFocus()
        self.url_bar.selectAll()

    def open_find(self):
        self.find_bar.show()
        self.find_input.setFocus()
        self.find_input.selectAll()

    def find_in_page(self, text):
        if self.active_view():
            self.active_view().findText(text)

    def find_next(self):
        if self.active_view():
            self.active_view().findText(self.find_input.text())

    def find_previous(self):
        if self.active_view():
            self.active_view().findText(
                self.find_input.text(), QWebEnginePage.FindFlag.FindBackward
            )

    def close_find(self):
        if self.active_view():
            self.active_view().findText("")
        self.find_bar.hide()


if __name__ == "__main__":
    startup_preferences = QSettings("FlameDarkness", "FlameDarknessBrowser")
    configure_gpu_acceleration(
        startup_preferences.value("gpu_acceleration_enabled", True, type=bool)
    )
    app = QApplication(sys.argv)
    app.setOrganizationName("FlameDarkness")
    app.setApplicationName("FlameDarkness")
    window = FlameDarknessWindow()
    window.show()
    sys.exit(app.exec())