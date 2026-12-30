import os
import sys
import threading
import queue
import requests
import random
import time
import uuid
import cowsay
import pyfiglet
import socket
import ssl
import nvdlib
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, as_completed, wait, FIRST_COMPLETED
import hashlib
from itertools import batched
from datetime import datetime, timezone
from importlib import resources
import pathlib

cve_cahce={}
cache_lock=threading.Lock()
print_lock=threading.Lock()

def _data_path(filename):
    local = pathlib.Path(__file__).resolve().parent / filename
    if local.is_file():
        return str(local)
    pkg_data = pathlib.Path(__file__).resolve().parent / "data" / filename
    if pkg_data.is_file():
        return str(pkg_data)
    return str(resources.files("eyes_of_argus").joinpath("data", filename))

def _resolve_custom_wordlist(raw_path):
    cleaned = raw_path.strip().strip("'\"")
    expanded = os.path.expanduser(cleaned)
    return str(pathlib.Path(expanded))

def ping(target):
    ports=[80,443,22,3389]
    for port in ports:
        red=socket.socket()
        try:
            red.settimeout(1)
            red.connect((target,port))
            return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            pass
        finally:
            red.close()
    return False 

def scan_port(target, port):
    th = socket.socket()
    try:
        th.settimeout(0.3)
        th.connect((target, port))
        
        try:
            banner = th.recv(1024).decode(errors="ignore").strip()
        except socket.timeout:
            try:
                th.send(b"HEAD / HTTP/1.0\r\n\r\n")
                response = th.recv(1024).decode(errors="ignore")
                banner = "Web Service (Unknown Server)"
                for line in response.splitlines():
                    if line.lower().startswith("server:"):
                        banner = line.strip()
                        break
            except Exception:
                banner = "Service cannot be detected"
        except Exception:
            banner = "Service cannot be detected"

        if not banner:
            banner = "Open, but no banner returned"

        return (port,banner)
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None
    finally:
        th.close()

def check_vulnerabilities(banner):
    ignore=["Service cannot be detected","Web Service (Unknown Server)","Web Service(Unknown Service)","Open, but no banner returned","Opened but no banner returned"]
    if not banner or any(word in banner for word in ignore):
        return []
    first_line = banner.splitlines()[0].strip()
    new=first_line.replace("Server:","").replace("/"," ").strip()
    if not new:
        return []

    with cache_lock:
        if new in cve_cahce:
            return cve_cahce[new]

    try:
        results=nvdlib.searchCVE(keyword=new,limit=5)
        vulns=[]
        for cve in results:
            score=cve.score[1] if len(cve.score) >=2 and cve.score[1] else "N/A"
            severity=cve.score[2] if len(cve.score) >=3 and cve.score[2] else"Unknown"
            vulns.append(f"{cve.id} | Severity: {severity} ({score}) ")
        with cache_lock:
            cve_cahce[new]=vulns
        return  vulns
    except Exception:
        return []

def demon(target,port):
    start=socket.socket()
    try:
        start.settimeout(1)
        start.connect((target,port))

        banner=""
        ssl_info=""

        if port in [443, 465, 993, 995, 8443, 9443]:
            try:
                context=ssl.create_default_context()
                context.check_hostname=False
                context.verify_mode=ssl.CERT_NONE
                ssock=context.wrap_socket(start,server_hostname=target)
                cipher=ssock.cipher()
                tls_ver=ssock.version() or "TLS"
                ssl_info=f"{tls_ver} Active | Encryption:{cipher[0] if cipher else 'Unknown'}"
                try:
                    ssock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    response=ssock.recv(1024).decode(errors="ignore").strip()
                    for line in response.splitlines():
                        if line.lower().startswith("server"):
                            banner=line.strip()
                            break
                except Exception:
                    pass
                ssock.close()
            except Exception:
                ssl_info="SSl Handshake Failed"
                return None
        else:
            try:
                banner=start.recv(1024).decode(errors="ignore").strip()
            except socket.timeout:
                try:
                    start.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    response=start.recv(1024).decode(errors="ignore")
                    banner="Web Service(Unknown Service)"
                    for line in response.splitlines():
                        if line.lower().startswith("server:"):
                            banner=line.strip()
                            break
                except Exception:
                    banner="Service cannot be detected"
            except Exception:
                banner="Service cannot be detected"
        if not banner:
            banner="Opened but no banner returned"
        vulns=check_vulnerabilities(banner)
        with print_lock:
            print(f"[+] Port  {port} is opened | Running:{banner}")
            if ssl_info:
                print(f"     |--{ssl_info}")
            for v in vulns:
                print(f"  +--[!]VULN:{v}")
        return (port, banner, ssl_info, vulns)
    except(socket.timeout,ConnectionRefusedError,OSError):
        return None
    finally:
        start.close()

def hash_check(target):
    if len(target)==64:
        return "sha256"
    elif len(target)==32:
        return "md5"
    elif len(target)==128:
        return "sha512"
    elif len(target)==40:
        return "sha1"
    elif len(target)==56:
        return "sha224"
    elif len(target)==96:
        return "sha384"
    else:
        return None

def cracker(data,target,algo):
    for word in data:
        word=word.encode()
        machine=hashlib.new(algo)
        machine.update(word)
        new=machine.hexdigest()
        if new==target:
            return f" [+] Cracked  =>[{word.decode()}] "
    return None

VERSION = "1.0.0"
AUTHOR = "Daniel Siaw [Katashi Securities]"

BANNER = r"""
                                     _..---=======---.._
                                 .-''   _..---...---.._   ''-.
                               .'    .-'   _..---.._   '-.    '.
                             .'    .'    .'  .:::.  '.    '.    '.
                            /    .'     /   :::::::   \     '.    \
                           <====;      ;   :::(O):::   ;      ;====>
                            \    '.     \   :::::::   /     .'    /
                             '.    '.    '._ ':::' _.'    .'    .'
                               '.    '-.    '-----'    .-'    .'
                                 '-.._  ''--.......--''  _..-'
                                      ''--.._______..--''

  ███████╗██╗   ██╗███████╗███████╗     ██████╗ ███████╗     █████╗ ██████╗  ██████╗ ██╗   ██╗███████╗
  ██╔════╝╚██╗ ██╔╝██╔════╝██╔════╝    ██╔═══██╗██╔════╝    ██╔══██╗██╔══██╗██╔════╝ ██║   ██║██╔════╝
  █████╗   ╚████╔╝ █████╗  ███████╗    ██║   ██║█████╗      ███████║██████╔╝██║  ███╗██║   ██║███████╗
  ██╔══╝    ╚██╔╝  ██╔══╝  ╚════██║    ██║   ██║██╔══╝      ██╔══██║██╔══██╗██║   ██║██║   ██║╚════██║
  ███████╗   ██║   ███████╗███████║    ╚██████╔╝██║         ██║  ██║██║  ██║╚██████╔╝╚██████╔╝███████║
  ╚══════╝   ╚═╝   ╚══════╝╚══════╝     ╚═════╝ ╚═╝         ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚══════╝
"""

def show_about(target: str = "none") -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    modules = [
        ("01 | Card Validator", "Offline Luhn (mod-10)  card validator"),
        ("02 | Port Scanner", "Basic, Intermediate & Intensive (TLS + NVD CVE) scanner"),
        ("03 | Dir Bruteforcer", "Multithreaded web directory & backup fuzzer + soft-404"),
        ("04 | Hash Cracker", "Multiprocess hashlib lookup (MD5/SHA1/224/256/384/512)"),
        ("05 | Web Auditor", "Passive OWASP/CWE SQLi, XSS, CSP, TLS & CORS auditor"),
    ]
    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table

        console = Console()
        console.print(f"[bold cyan]{BANNER}[/bold cyan]")
        author_bio = (
            "[bold white]Author:[/bold white] [bold cyan]Daniel Siaw[/bold cyan]\n"
            "[bold white]Organization:[/bold white] [bold magenta]Katashi Securities[/bold magenta]\n"
            "[bold white]Role:[/bold white] Security Researcher & Tool Developer\n\n"
            "Daniel Siaw is a cybersecurity researcher and developer at [bold magenta]Katashi Securities[/bold magenta],\n"
            "focused on authorized security assessments, reconnaissance, and building practical\n"
            "offensive and defensive auditing utilities. He created [bold white]Eyes of Argus[/bold white] to bring\n"
            "fast, transparent, and standards-aligned security testing into a single CLI toolkit."
        )
        console.print(Panel(author_bio, title="[bold cyan]About the Author[/bold cyan]", border_style="magenta", expand=False))
        info = (
            f"[bold white]Eyes of Argus[/bold white] [dim]v{VERSION}[/dim] — by [bold cyan]{AUTHOR}[/bold cyan]\n"
            f"[italic dim]The all-seeing recon & validation toolkit. Nothing stays hidden.[/italic dim]\n"
            f"[dim]Session:[/dim] {now}   [dim]Target:[/dim] {target}\n"
            f"[yellow]Notice:[/yellow] Run active probes only on systems you own or have explicit written scope for."
        )
        console.print(Panel(info, border_style="cyan", expand=False))
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Module")
        table.add_column("Role")
        for mod, role in modules:
            table.add_row(mod, role)
        console.print(table)
    except ImportError:
        CYAN = "\033[1;96m"
        MAGENTA = "\033[1;95m"
        WHITE = "\033[1;97m"
        YELLOW = "\033[93m"
        RESET = "\033[0m"
        print(f"{CYAN}{BANNER}{RESET}")
        print(f"{MAGENTA}=== ABOUT THE AUTHOR ==={RESET}")
        print(f"{WHITE}Author      :{RESET} Daniel Siaw")
        print(f"{WHITE}Organization:{RESET} Katashi Securities")
        print(f"{WHITE}Role        :{RESET} Security Researcher & Tool Developer")
        print(
            "Bio         : Daniel Siaw is a cybersecurity researcher and developer at Katashi Securities,\n"
            "              focused on authorized security assessments, reconnaissance, and building practical\n"
            "              auditing utilities. He created Eyes of Argus to bring fast, transparent, and\n"
            "              standards-aligned security testing into a single CLI toolkit.\n"
        )
        print(f"{WHITE}Eyes of Argus v{VERSION} — by {AUTHOR}{RESET}")
        print("The all-seeing recon & validation toolkit. Nothing stays hidden.")
        print(f"Session: {now}   Target: {target}")
        print(f"{YELLOW}Notice: Run active probes only on systems you own or have explicit written scope for.{RESET}\n")
        for mod, role in modules:
            print(f"  {mod:<22} | {role}")

def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(
        description="Eyes of Argus - Authorized Security Auditing & Recon CLI",
        add_help=True,
    )
    parser.add_argument("--no-anim", action="store_true", help="Skip the startup matrix animation")
    parser.add_argument("--no-delay", action="store_true", help="Skip the 5-second pause before returning to menu")
    args = parser.parse_args()

    GREEN = "\033[92m"
    BOLD_CYAN = "\033[1;96m"
    RESET = "\033[0m"

    if not args.no_anim and sys.stdin.isatty():
        width = 80
        columns = [0] * width
        end_time = time.time() + 6

        print(GREEN)
        while time.time() < end_time:
            line = ""
            for i in range(width):
                if columns[i] == 0 and random.random() > 0.96:
                    columns[i] = random.randint(4, 12)
                if columns[i] > 0:
                    line += random.choice(["0", "1"])
                    columns[i] -= 1
                else:
                    line += " "
            print(line)
            time.sleep(0.04)

        os.system("cls" if os.name == "nt" else "clear")

    print(BOLD_CYAN)
    print(BANNER)
    print(f"  Eyes of Argus v{VERSION} — by {AUTHOR} | The all-seeing recon & validation toolkit.")
    print(RESET)
    print(GREEN)

    while True:
        print(GREEN + """ 
==================================================================
=               EYES OF ARGUS - ACTIVITIES                       =
==================================================================

[01] LUHN'S VALIDATOR
[02] PORT SCANNER & BANNER GRABBER
[03] WEB DIRECTORY BRUTEFORCER
[04] HASH CRACKER using hashlib
[05] SQL INJECTION & XSS SCANNER (Passive Auditor)
[06] HELP
[07] ABOUT AUTHOR
[08] EXIT
""")

        try:
            choice = input(GREEN + "argus@toolkit:~# Select option: ").strip()
        except (KeyboardInterrupt, EOFError):
            print(GREEN + "\n[*] Exiting Eyes of Argus.")
            break

        try:
            if choice == "1" or choice == "01":
                card_number = input("Enter a legit card number\n").replace(",", "").replace("-", "").replace(" ", "")
                while not card_number.isdigit() or len(card_number) not in range(13, 20):
                    print("Enter a valid credit card number\n")
                    card_number = input("Enter a legit card number\n").replace(",", "").replace("-", "").replace(" ", "")
            
                digits = [int(d) for d in card_number][::-1]
                for i in range(len(digits)):
                    if i % 2 == 1:
                        digits[i] = digits[i] * 2
                        if digits[i] > 9:
                            digits[i] = digits[i] - 9
                        
                total = sum(digits)
                if total > 0 and total % 10 == 0:
                    print("Valid  card")
                else:
                    print("Invalid  card")

            elif choice == "2" or choice == "02":
                print("""
        ====================================
              PORT SCANNER & BANNER GRABBER
        ====================================
        [01] BASIC PORT SCANNER
        [02] INTERMEDIATE PORT SCANNER
        [03] INTENSIVE PORT SCANNER
        """)
                option = input("argus@toolkit:~# Select option: ").strip()
            
                if option == "1" or option == "01":
                    target = input("Enter target IP address\n").strip()
                
                    check = socket.socket()
                    try:
                        check.settimeout(2)
                        check.connect(("8.8.8.8", 53))
                    except OSError:
                        print("[!] No external internet detected (continuing for local/LAN scan)")
                    finally:
                        check.close()

                    print("Knocking on 15000 ports........please wait\n")

                    try:
                        for port in range(1, 15001):
                            s = socket.socket()
                            try:
                                s.settimeout(0.3)
                                result = s.connect_ex((target, port))
                                if result == 0:
                                    print(f"Door {port} is open")
                            finally:
                                s.close()
                        print("Finished scanning all 15000 ports")
                    except socket.gaierror:
                        print("Invalid IP address or hostname")

                elif option == "2" or option == "02":
                    ades = input("Enter target IP address\n").strip()
                    check = socket.socket()
                    try:
                        check.settimeout(2)
                        check.connect(("8.8.8.8", 53))
                    except OSError:
                        print("[!] No external internet detected (continuing for local/LAN scan)")
                    finally:
                        check.close()
                    try:
                        socket.gethostbyname(ades)
                    except socket.gaierror:
                        print("Invalid Ip  adress or hostname")
                        continue

                    def scan_oneport(port):
                        return scan_port(ades,port)

                    with ThreadPoolExecutor(max_workers=600) as executor:
                        results=list(executor.map(scan_oneport,range(1,20000)))
                    open_list=[]
                    for t in results:
                        if t is not None:
                            open_list.append(t)
                    if len(open_list)==0:
                        print("No ports found")
                    else:
                        for port,banner in open_list:
                            print(f"Port {port} is opened | Running {banner}")
                        print(f"Scan complete.{len(open_list)}  ports were found")    

                elif option== "3" or option=="03":
                    value=input("Enter target IP address\n").strip()
                    new = socket.socket()
                    try:
                        new.settimeout(2)
                        new.connect(("8.8.8.8",53))
                    except OSError:
                        print("[!] No external internet detected (continuing for local/LAN scan)")
                    finally:
                        new.close()
                    try:
                        socket.gethostbyname(value)
                    except socket.gaierror:
                        print("Invalid IP address or hostname")
                        continue
                    if not ping(value):
                        scan_anyway=input("Host did not respond to tcp ping.Scan anyway(y/n):")
                        if scan_anyway.lower()!="y":
                            print("Scan cancelled") 
                            continue
                    else:
                        print("Host is alive")
                    port_range=input("Enter port range (e.g. 1-1024, press Enter for 1-65535): ").strip()
                    start_port, end_port = 1, 65535
                    if port_range and "-" in port_range:
                        try:
                            p1, p2 = port_range.split("-", 1)
                            start_port = max(1, int(p1.strip()))
                            end_port = min(65535, int(p2.strip()))
                            if start_port > end_port:
                                start_port, end_port = end_port, start_port
                        except ValueError:
                            print("[!] Invalid range, defaulting to 1-65535")
                            start_port, end_port = 1, 65535
                    print(f"Scanning ports {start_port}-{end_port} on {value}...")
                    t0=time.time()
                    with ThreadPoolExecutor(max_workers=600) as executor:
                        scan_results=list(executor.map(lambda p: demon(value, p), range(start_port, end_port + 1)))
                    open_ports=[r for r in scan_results if r is not None]
                    elapsed=time.time()-t0
                    print(f"\nScan complete in {elapsed:.2f}s | {len(open_ports)} open port(s) found.")

            elif choice=="3" or choice=="03":
                from urllib.parse import urlparse
                AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
                EXTENSIONS=[".php",".inc",".bak",".orig",".txt",".json"]
                THREADS=60
                TARGET=input("Enter target url eg.(https://example.com): ").strip().rstrip("/")
                if not TARGET.startswith(("https://","http://")):
                    TARGET="http://"+TARGET
                use_custom_wl = input("Use custom wordlist? (y/N): ").strip().lower()
                if use_custom_wl == "y":
                    custom_wl_in = input("Enter wordlist path: ").strip()
                    if not custom_wl_in:
                        print("[!] Empty path provided, falling back to default wordlist.")
                        WORDLIST = _data_path("common.txt")
                    else:
                        WORDLIST = _resolve_custom_wordlist(custom_wl_in)
                        if not os.path.isfile(WORDLIST):
                            print(f"Wordlist not found: {WORDLIST}")
                            continue
                else:
                    WORDLIST = _data_path("common.txt")

                net_check = socket.socket()
                try:
                    net_check.settimeout(2)
                    net_check.connect(("8.8.8.8", 53))
                except OSError:
                    print("[!] No internet connection detected. Aborting web directory bruteforcer.")
                    continue
                finally:
                    net_check.close()

                def get_words(resume=None):
                    def extend_word(word):
                        if "." in word:
                            words.put(f"/{word}")
                        else:
                            words.put(f"/{word}/")
                        for extension in EXTENSIONS:
                            words.put(f"/{word}{extension}")   

                    with open(WORDLIST,"r",encoding="utf-8",errors="ignore") as f:
                        raw_words=f.read()

                    found=False
                    words=queue.Queue()

                    for word in raw_words.split():
                        if resume is not None:
                            if found:
                                extend_word(word)
                            elif word==resume:
                                found=True
                                print(f"Resuming scan from {word}")
                        else:
                            extend_word(word)
                    return words

                found_hits=[]
                interesting_hits=[]
                hits_lock=threading.Lock()
                stop_brute=threading.Event()

                def dir_brute(words):
                    session=requests.Session()
                    session.headers.update({"User-Agent":AGENT})
                    try:
                        while not stop_brute.is_set() and not words.empty():
                            try:
                                url=f"{TARGET}{words.get_nowait()}"
                            except queue.Empty:
                                break
                            try:
                                r=session.get(url,timeout=6,allow_redirects=False)
                            except requests.exceptions.RequestException:
                                continue

                            status=r.status_code
                            if status == 404:
                                continue
                            elif status in (200, 201, 204):
                                line=f"[{status} OK] => {url} (len={len(r.content)})"
                                with hits_lock:
                                    found_hits.append(line)
                            elif status in (301, 302, 307, 308):
                                loc=r.headers.get("Location","")
                                line=f"[{status} REDIRECT] => {url} -> {loc}"
                                with hits_lock:
                                    interesting_hits.append(line)
                            elif status == 401:
                                line=f"[{status} UNAUTHORIZED] => {url}"
                                with hits_lock:
                                    interesting_hits.append(line)
                            elif status == 403:
                                line=f"[{status} FORBIDDEN] => {url}"
                                with hits_lock:
                                    interesting_hits.append(line)
                            elif status == 405:
                                line=f"[{status} METHOD NOT ALLOWED] => {url}"
                                with hits_lock:
                                    interesting_hits.append(line)
                            elif status == 429:
                                line=f"[{status} RATE LIMITED] => {url}"
                                with hits_lock:
                                    interesting_hits.append(line)
                            elif status >= 500:
                                line=f"[{status} SERVER ERROR] => {url}"
                            else:
                                line=f"[{status}] => {url}"

                            with print_lock:
                                print(line)
                    finally:
                        session.close()

                def save_brute_reports(working_path, interesting_path, elapsed_sec, interrupted=False):
                    with hits_lock:
                        w_items = list(found_hits)
                        i_items = list(interesting_hits)
                    with open(working_path, "w", encoding="utf-8") as out_f:
                        out_f.write(f"Target: {TARGET}\n")
                        out_f.write(f"Wordlist: {WORDLIST}\n")
                        out_f.write(f"Elapsed: {elapsed_sec:.2f}s\n")
                        out_f.write(f"Interrupted: {interrupted}\n")
                        out_f.write(f"Existing/working paths (200/201/204): {len(w_items)}\n")
                        out_f.write("=" * 66 + "\n")
                        for item in w_items:
                            out_f.write(item + "\n")
                    with open(interesting_path, "w", encoding="utf-8") as out_f:
                        out_f.write(f"Target: {TARGET}\n")
                        out_f.write(f"Wordlist: {WORDLIST}\n")
                        out_f.write(f"Elapsed: {elapsed_sec:.2f}s\n")
                        out_f.write(f"Interrupted: {interrupted}\n")
                        out_f.write(f"Interesting paths (301/302/307/308/401/403/405/429): {len(i_items)}\n")
                        out_f.write("=" * 66 + "\n")
                        for item in i_items:
                            out_f.write(item + "\n")

                host_slug = (urlparse(TARGET).netloc or "target").replace(":", "_")
                stamp = int(time.time())
                out_dir = pathlib.Path.cwd()
                working_file = str(out_dir / f"argus_dirbrute_working_{host_slug}_{stamp}.txt")
                interesting_file = str(out_dir / f"argus_dirbrute_interesting_{host_slug}_{stamp}.txt")

                try:
                    words=get_words()
                    try:
                        probe=requests.get(f"{TARGET}/__nonexistent_{uuid.uuid4().hex[:10]}__",headers={"User-Agent":AGENT},timeout=5,allow_redirects=False)
                        if probe.status_code == 200:
                            print("[!] Warning: Target returned 200 OK for random nonexistent path (possible soft-404 / catch-all).")
                    except requests.exceptions.RequestException:
                        pass

                    total_paths=words.qsize()
                    print(f"\n[*] This test loads the wordlist (like the 4,752-entry common.txt web list) and expands paths with extensions, so it can take a long time.")
                    print(f"[*] Scanning {TARGET} with {total_paths} paths using {THREADS} threads... (Ctrl+C to stop and return to menu)\n")
                    t0=time.time()
                    threads=[]
                    for _ in range(THREADS):
                        t = threading.Thread(target=dir_brute, args=(words,), daemon=True)
                        t.start()
                        threads.append(t)
                    try:
                        for t in threads:
                            while t.is_alive():
                                t.join(timeout=0.2)
                    except KeyboardInterrupt:
                        stop_brute.set()
                        for t in threads:
                            t.join(timeout=1.0)
                        elapsed=time.time()-t0
                        save_brute_reports(working_file, interesting_file, elapsed, interrupted=True)
                        print(f"\n[!] Ctrl+C detected — stopping web bruteforcer. Saved working -> {working_file} & interesting -> {interesting_file}")
                        raise
                    elapsed=time.time()-t0
                    save_brute_reports(working_file, interesting_file, elapsed, interrupted=False)
                    print(f"\n[*] Scan complete in {elapsed:.2f}s | {len(found_hits)} working & {len(interesting_hits)} interesting path(s) found.")
                    print(f"[+] Working report:     {working_file}")
                    print(f"[+] Interesting report: {interesting_file}")
                except FileNotFoundError:
                    print(f"Wordlist not found: {WORDLIST}")

            elif choice=="4" or choice=="04":
                default_wordlist = _data_path("xato-net-10-million-passwords-1000.txt")
                use_custom = input("Use custom wordlist? (y/N): ").strip().lower()
                if use_custom == "y":
                    custom_wl_in = input("Enter wordlist path: ").strip()
                    if not custom_wl_in:
                        print("[!] Empty path provided, falling back to default wordlist.")
                        WORDLIST = default_wordlist
                    else:
                        WORDLIST = _resolve_custom_wordlist(custom_wl_in)
                        if not os.path.isfile(WORDLIST):
                            print(f"Wordlist not found: {WORDLIST}")
                            continue
                else:
                    WORDLIST = default_wordlist
                target=input("Enter hash to crack: ").strip().strip("'\"").lower()
                algo=hash_check(target)

                if algo is None:
                    print(f"#Hash function is not supported (length={len(target)}; expected 32=MD5, 40=SHA1, 56=SHA224, 64=SHA256, 96=SHA384, 128=SHA512)")
                else:
                    print(f"[*] Detected {algo.upper()} | Searching wordlist: {WORDLIST}")
                    try:
                        max_workers = os.cpu_count() or 4
                        with open(WORDLIST, "r", encoding="utf-8", errors="ignore") as f:
                            word_iter = (line.strip() for line in f if line.strip())
                            batches = batched(word_iter, 10000) 
                            first_batch = next(batches, None)
                            found_result = None
                            if first_batch is not None:
                                found_result = cracker(first_batch, target, algo)
                            if found_result is None and first_batch is not None:
                                with ProcessPoolExecutor(max_workers=max_workers) as executor:
                                    pending = set()
                                    for batch in batches:
                                        pending.add(executor.submit(cracker, batch, target, algo))
                                        if len(pending) >= max_workers * 4:
                                            done, pending = wait(pending, return_when=FIRST_COMPLETED)
                                            for fut in done:
                                                res = fut.result()
                                                if res is not None:
                                                    found_result = res
                                                    break
                                            if found_result is not None:
                                                break
                                    if found_result is None and pending:
                                        for fut in as_completed(pending):
                                            res = fut.result()
                                            if res is not None:
                                                found_result = res
                                                break
                                    if found_result is not None:
                                        for fut in pending:
                                            fut.cancel()
                                        executor.shutdown(wait=False, cancel_futures=True)
                            if found_result is not None:
                                print(found_result)
                            else:
                                print(" Cracking failed ,cannot be found in wordlist")
                    except FileNotFoundError:
                        print(f"Wordlist not found: {WORDLIST}")

            elif choice=="5" or choice=="05":
                try:
                    from .web_auditor import run_audit_cli
                except ImportError:
                    from web_auditor import run_audit_cli
                run_audit_cli()

            elif choice=="6" or choice=="06":
                print("""
    ==================================================================
    =                    EYES OF ARGUS - HELP                        =
    ==================================================================
    [01] CREDIT CARD VALIDATOR
         Validates card numbers offline using the Luhn (mod-10) check.

    [02] PORT SCANNER & BANNER GRABBER
         - 01 Basic: Scans ports 1-15000 sequentially.
         - 02 Intermediate: Multithreaded scan (1-19999) + banner grab.
         - 03 Intensive: Custom/full range (1-65535), TLS cipher/version
              inspection, banner grab, and NVD CVE lookup with caching.

    [03] WEB DIRECTORY BRUTEFORCER
         Discovers hidden paths & backup files using a wordlist,
         filters 404s, detects soft-404s, and writes two reports.

    [04] HASH CRACKER
         Multiprocess dictionary lookup for MD5, SHA1, SHA224,
         SHA256, SHA384, and SHA512.

    [05] SQL INJECTION & XSS SCANNER (Passive Auditor)
         OWASP/CWE-aligned passive audit: TLS, CSP, HSTS, CORS,
         cookies, CSRF/forms, DOM-XSS sinks/sources, error leaks,
         and JSON/Markdown report export.

    [07] ABOUT AUTHOR
         Displays Eyes of Argus version, author, and module overview.

    [08] EXIT
         Exits the toolkit cleanly (or press Ctrl+C anytime).""")

            elif choice=="7" or choice=="07":
                show_about()

            elif choice=="8" or choice=="08":
                print("[*] Exiting Eyes of Argus.")
                break
            else:
                print("[!] Invalid option.")
        except KeyboardInterrupt:
            print("\n[!] Returned to menu.")

        if not args.no_delay:
            try:
                input("\nPress Enter to return to menu (or Ctrl+C)...")
            except (KeyboardInterrupt, EOFError):
                pass

    print(RESET)

if __name__ == "__main__":
    main()