#!/usr/bin/env python3
"""
Basic Port Scanner - Mini Nmap
Yalnızca izin verilen sistemlerde kullanın. İzinsiz tarama yasadışı olabilir.
"""

import ipaddress
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Tuple

# ANSI renk kodları
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

CONNECT_TIMEOUT = 1.0   # TCP bağlantı zaman aşımı (saniye)
BANNER_TIMEOUT  = 2.0   # Banner okuma zaman aşımı (saniye)
DEFAULT_WORKERS = 200   # Varsayılan eş zamanlı iş parçacığı sayısı
MAX_WORKERS_CAP = 1000  # İzin verilen üst sınır

HTTP_PORTS = {80, 8080, 8000, 8888, 3000, 5000}   # HEAD isteği gönderilecek portlar
HTTPS_PORTS = {443, 8443}                          # HTTPS olduğu bilinen portlar (banner raw)


# ---------------------------------------------------------------------------
# Port listesi ayrıştırma
# ---------------------------------------------------------------------------

def parse_ports(port_str: str) -> List[int]:
    """
    '22,80,8000-8100' gibi karışık formatı düz port listesine çevirir.
    """
    ports = set()
    for part in port_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            try:
                start, end = int(bounds[0].strip()), int(bounds[1].strip())
            except ValueError:
                raise ValueError(f"Geçersiz port aralığı: {part}")
            if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
                raise ValueError(f"Geçersiz port aralığı: {part}")
            ports.update(range(start, end + 1))
        else:
            try:
                p = int(part)
            except ValueError:
                raise ValueError(f"Geçersiz port: {part}")
            if not 1 <= p <= 65535:
                raise ValueError(f"Geçersiz port: {p}")
            ports.add(p)
    if not ports:
        raise ValueError("En az bir geçerli port belirtilmelidir.")
    return sorted(ports)


# ---------------------------------------------------------------------------
# Hedef IP listesi ayrıştırma
# ---------------------------------------------------------------------------

def parse_targets(target_str: str) -> List[str]:
    """
    Tek IP ya da CIDR bloğunu host listesine çevirir.
    /32 (ve IPv6 /128) gibi tek adresli bloklar ile /31 gibi host'suz
    bloklar da düzgün ele alınır.
    """
    target_str = target_str.strip()
    try:
        network = ipaddress.ip_network(target_str, strict=False)
    except ValueError:
        raise ValueError(f"Geçersiz hedef: {target_str}")

    hosts = [str(ip) for ip in network.hosts()]
    if hosts:
        return hosts
    # /32, /128 veya /31 gibi durumlarda hosts() boş dönebilir;
    # ağ içindeki tüm adresleri tarama hedefi olarak al.
    return [str(ip) for ip in network]


# ---------------------------------------------------------------------------
# TCP bağlantı kontrolü
# ---------------------------------------------------------------------------

def tcp_connect(host: str, port: int) -> bool:
    """Belirtilen port'a TCP bağlantısı kurar; başarılıysa True döner."""
    try:
        with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT):
            return True
    except OSError:
        # ConnectionRefusedError, TimeoutError, socket.timeout, vb. hepsi OSError alt sınıfıdır.
        return False


# ---------------------------------------------------------------------------
# Banner grabbing
# ---------------------------------------------------------------------------

def _recv_all(sock: socket.socket, max_bytes: int = 4096) -> bytes:
    """
    Zaman aşımına kadar gelen veriyi toplar. HTTP yanıtları tek bir recv()
    çağrısında tamamlanmayabileceği için döngü içinde okur.
    """
    chunks = []
    total = 0
    try:
        while total < max_bytes:
            data = sock.recv(1024)
            if not data:
                break
            chunks.append(data)
            total += len(data)
    except OSError:
        # Zaman aşımı veya bağlantı kesilmesi: o ana kadar okunanı döndür.
        pass
    return b"".join(chunks)


def grab_banner(host: str, port: int) -> str:
    """
    Açık porta bağlanıp banner okur.
    HTTP portlarında HEAD isteği gönderir; diğerlerinde gelen veriyi bekler.
    """
    # HTTPS portlarında ham banner anlamlı değildir (TLS handshake gerekir).
    if port in HTTPS_PORTS:
        return "(HTTPS — raw banner alınamaz)"

    try:
        with socket.create_connection((host, port), timeout=BANNER_TIMEOUT) as s:
            s.settimeout(BANNER_TIMEOUT)

            if port in HTTP_PORTS:
                request = (
                    "HEAD / HTTP/1.0\r\n"
                    f"Host: {host}\r\n"
                    "User-Agent: PortScanner/1.0\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                )
                s.sendall(request.encode("ascii"))

            data = _recv_all(s)
            if not data:
                return "(banner yok)"

            banner = data.decode("utf-8", errors="replace")
            # İlk anlamlı satırı al, kontrol karakterlerini temizle.
            first_line = ""
            for line in banner.splitlines():
                line = line.strip()
                if line:
                    first_line = line
                    break
            if not first_line:
                return "(banner yok)"
            # Yazdırılamayan kontrol karakterlerini ayıkla.
            cleaned = "".join(ch for ch in first_line if ch.isprintable())
            return cleaned[:120] if cleaned else "(banner yok)"

    except OSError:
        return "(banner alınamadı)"


# ---------------------------------------------------------------------------
# Tek host taraması
# ---------------------------------------------------------------------------

def scan_host(host: str, ports: List[int], max_workers: int) -> Dict[int, str]:
    """
    Bir host üzerindeki tüm portları paralel tarar.
    Açık port → banner eşlemesi döner.
    """
    open_ports: Dict[int, str] = {}

    def check(port: int) -> Optional[Tuple[int, str]]:
        if tcp_connect(host, port):
            banner = grab_banner(host, port)
            return port, banner
        return None

    # İş parçacığı sayısı port sayısından fazla olmasın (kaynak israfı).
    workers = max(1, min(max_workers, len(ports)))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(check, p): p for p in ports}
        for future in as_completed(futures):
            try:
                result = future.result()
            except Exception:
                # Tek bir port'taki beklenmeyen hata tüm taramayı durdurmasın.
                continue
            if result is not None:
                port, banner = result
                open_ports[port] = banner

    return dict(sorted(open_ports.items()))


# ---------------------------------------------------------------------------
# Çıktı
# ---------------------------------------------------------------------------

def get_service_name(port: int) -> str:
    """Port numarasından bilinen servis adını döner."""
    try:
        return socket.getservbyport(port, "tcp")
    except (OSError, TypeError):
        return "unknown"


def print_host_results(host: str, open_ports: Dict[int, str]) -> None:
    print(f"\n{BOLD}{CYAN}[ {host} ]{RESET}")
    if not open_ports:
        print(f"  {YELLOW}Açık port bulunamadı.{RESET}")
        return

    col_w = 8
    print(f"  {'PORT':<{col_w}}{'SERVİS':<12}BANNER")
    print(f"  {'-'*col_w}{'-'*12}{'-'*40}")
    for port, banner in open_ports.items():
        service = get_service_name(port)
        print(f"  {GREEN}{port:<{col_w}}{RESET}{service:<12}{banner}")


def print_warning() -> None:
    print(f"\n{BOLD}{RED}[!] UYARI:{RESET} Bu araç yalnızca {BOLD}izin verilen sistemlerde{RESET} kullanılmalıdır.")
    print(f"    İzinsiz port taraması yasalara aykırı olabilir. Sorumlu kullanım esastır.")


# ---------------------------------------------------------------------------
# İnteraktif menü yardımcıları
# ---------------------------------------------------------------------------

BANNER = f"""{CYAN}{BOLD}
  ██████╗  ██████╗ ██████╗ ████████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗
  ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝    ██╔════╝██╔════╝██╔══██╗████╗  ██║
  ██████╔╝██║   ██║██████╔╝   ██║       ███████╗██║     ███████║██╔██╗ ██║
  ██╔═══╝ ██║   ██║██╔══██╗   ██║       ╚════██║██║     ██╔══██║██║╚██╗██║
  ██║     ╚██████╔╝██║  ██║   ██║       ███████║╚██████╗██║  ██║██║ ╚████║
  ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝       ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{RESET}{YELLOW}                     Mini Nmap — TCP Port Tarayıcı & Banner Grabber{RESET}
"""

def clear_line() -> None:
    print("\r" + " " * 60 + "\r", end="", flush=True)


def prompt(label: str, default: str = "") -> str:
    """Kullanıcıdan girdi alır; boş bırakılırsa default döner."""
    hint = f" [{CYAN}{default}{RESET}]" if default else ""
    try:
        value = input(f"  {BOLD}{label}{hint}: {RESET}").strip()
    except (EOFError, KeyboardInterrupt):
        raise KeyboardInterrupt
    return value if value else default


def ask_target() -> tuple:
    """Hedef IP/CIDR ve port/thread ayarlarını interaktif olarak alır."""
    print(f"\n{BOLD}── Tarama Ayarları ──────────────────────────────{RESET}")

    while True:
        raw_target = prompt("Hedef IP / CIDR", "")
        if not raw_target:
            print(f"  {RED}Hedef boş bırakılamaz.{RESET}")
            continue
        try:
            targets = parse_targets(raw_target)
            break
        except ValueError as exc:
            print(f"  {RED}{exc}{RESET}")

    while True:
        raw_ports = prompt("Portlar (örn: 22,80,1-1024)", "1-1024")
        try:
            ports = parse_ports(raw_ports)
            break
        except ValueError as exc:
            print(f"  {RED}{exc}{RESET}")

    while True:
        raw_threads = prompt("İş parçacığı sayısı", str(DEFAULT_WORKERS))
        try:
            threads = int(raw_threads)
            if not 1 <= threads <= MAX_WORKERS_CAP:
                raise ValueError
            break
        except ValueError:
            print(f"  {RED}1 ile {MAX_WORKERS_CAP} arasında bir sayı girin.{RESET}")

    return raw_target, targets, ports, threads


def print_scan_summary(raw_target: str, targets: List[str], ports: List[int], threads: int) -> None:
    print(f"\n{BOLD}── Tarama Özeti ─────────────────────────────────{RESET}")
    print(f"  {BOLD}Hedef      :{RESET} {raw_target}  ({len(targets)} host)")
    print(f"  {BOLD}Port sayısı:{RESET} {len(ports)}  ({ports[0]}–{ports[-1]})")
    print(f"  {BOLD}İş parçacığı:{RESET} {threads}")
    print(f"{BOLD}─────────────────────────────────────────────────{RESET}")


def show_menu() -> str:
    print(f"\n{BOLD}── Ana Menü ─────────────────────────────────────{RESET}")
    print(f"  {GREEN}[1]{RESET} Yeni Tarama")
    print(f"  {YELLOW}[2]{RESET} Hakkında")
    print(f"  {RED}[3]{RESET} Çıkış")
    print(f"{BOLD}─────────────────────────────────────────────────{RESET}")
    try:
        return input(f"  Seçim: ").strip()
    except (EOFError, KeyboardInterrupt):
        return "3"


def show_about() -> None:
    print(f"""
{BOLD}Basic Port Scanner{RESET}
  TCP connect taraması ve banner grabbing aracı.

  Desteklenen formatlar:
    Hedef  : 192.168.1.10  |  192.168.1.0/24
    Portlar: 80            |  1-1024  |  22,80,8000-8100

  {YELLOW}Yalnızca izin verilen sistemlerde kullanın.{RESET}
""")


# ---------------------------------------------------------------------------
# Ana akış
# ---------------------------------------------------------------------------

def run_scan(raw_target: str, targets: List[str], ports: List[int], threads: int) -> None:
    print_scan_summary(raw_target, targets, ports, threads)
    try:
        for host in targets:
            print(f"\n{YELLOW}[*] Taranıyor: {host}{RESET}", end="", flush=True)
            results = scan_host(host, ports, threads)
            print_host_results(host, results)
    except KeyboardInterrupt:
        print(f"\n{RED}[!] Tarama durduruldu.{RESET}")
        return
    print(f"\n{BOLD}Tarama tamamlandı.{RESET}")


def main() -> int:
    print(BANNER)
    print_warning()

    while True:
        choice = show_menu()

        if choice == "1":
            try:
                raw_target, targets, ports, threads = ask_target()
            except KeyboardInterrupt:
                print(f"\n{YELLOW}İptal edildi.{RESET}")
                continue
            run_scan(raw_target, targets, ports, threads)

        elif choice == "2":
            show_about()

        elif choice == "3":
            print(f"\n{CYAN}Çıkılıyor...{RESET}\n")
            return 0

        else:
            print(f"  {RED}Geçersiz seçim. 1, 2 veya 3 girin.{RESET}")


if __name__ == "__main__":
    sys.exit(main())
