#!/usr/bin/env python3
# VULN-SCANNER: passive website security audit CLI
# Only scan websites you own or are explicitly authorized to assess.
import os, sys, ssl, socket, json, html, urllib.request, urllib.error
from urllib.parse import urlparse, urlunparse
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "reports"
HISTORY = ROOT / "history"
KNOWLEDGE = ROOT / "knowledge"
for folder in (REPORTS, HISTORY, KNOWLEDGE):
    folder.mkdir(exist_ok=True)

GREEN = "\033[92m"; CYAN = "\033[96m"; DIM = "\033[2m"
YELLOW = "\033[93m"; RED = "\033[91m"; RESET = "\033[0m"; BOLD = "\033[1m"

def clear():
    os.system("clear" if os.name != "nt" else "cls")

def banner():
    print(GREEN + BOLD + r"""
██╗   ██╗██╗   ██╗██╗     ███╗   ██╗
██║   ██║██║   ██║██║     ████╗  ██║
██║   ██║██║   ██║██║     ██╔██╗ ██║
╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║
 ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║
""" + RESET)
    print(CYAN + "       VULN-SCANNER v1.0 | MATRIX TERMINAL" + RESET)
    print(DIM + "       Passive Website Security Audit | ID + EN" + RESET)
    print(GREEN + "─" *  sixty() + RESET)

def sixty(): return 60

def pause():
    input("\nTekan ENTER untuk kembali ke menu...")

def normalize_target(raw):
    raw = raw.strip()
    if not raw:
        raise ValueError("Target kosong.")
    if "://" not in raw:
        raw = "https://" + raw
    p = urlparse(raw)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Gunakan URL http:// atau https:// yang valid.")
    if p.username or p.password:
        raise ValueError("URL dengan username/password tidak diizinkan.")
    if p.port and p.port not in (80, 443):
        raise ValueError("Versi ini hanya memeriksa port web standar 80/443.")
    # Restrict to a single origin root; no custom paths or query payloads.
    return urlunparse((p.scheme, p.netloc, "/", "", "", ""))

def consent():
    print(YELLOW + "\nPENTING / AUTHORIZATION" + RESET)
    print("Gunakan hanya website milikmu atau yang secara jelas mengizinkan pengujian.")
    print("Scanner ini hanya mengirim permintaan GET dasar dan memeriksa konfigurasi.")
    phrase = input("Ketik I-OWN-OR-HAVE-PERMISSION untuk lanjut: ").strip()
    return phrase == "I-OWN-OR-HAVE-PERMISSION"

def fetch_site(url):
    req = urllib.request.Request(url, headers={"User-Agent": "VULN-SCANNER/1.0 (passive-audit)"}, method="GET")
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    try:
        with opener.open(req, timeout=10) as response:
            body = response.read(1024)  # Read only a tiny sample; never crawl.
            return {"status": response.status, "headers": dict(response.headers.items()),
                    "final_url": response.geturl(), "sample_bytes": len(body), "error": None}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "headers": dict(e.headers.items()) if e.headers else {},
                "final_url": url, "sample_bytes": 0, "error": f"HTTP status {e.code}"}
    except Exception as e:
        return {"status": None, "headers": {}, "final_url": url, "sample_bytes": 0,
                "error": str(e)}

def check_tls(host):
    result = {"checked": False, "valid": False, "subject": None, "issuer": None,
              "expires": None, "days_remaining": None, "error": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        result["checked"] = True
        result["valid"] = True
        result["subject"] = cert.get("subject")
        result["issuer"] = cert.get("issuer")
        result["expires"] = cert.get("notAfter")
        if cert.get("notAfter"):
            exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            result["days_remaining"] = (exp - datetime.now(timezone.utc)).days
    except Exception as e:
        result["error"] = str(e)
    return result

HEADER_RULES = [
    ("Content-Security-Policy", "HIGH", "CSP membantu membatasi sumber konten yang boleh dimuat browser.",
     "Konfigurasikan Content-Security-Policy sesuai kebutuhan aplikasi; mulai dengan Report-Only untuk menguji."),
    ("X-Content-Type-Options", "LOW", "Tanpa nosniff, browser dapat menebak tipe konten dalam kondisi tertentu.",
     "Tambahkan: X-Content-Type-Options: nosniff"),
    ("X-Frame-Options", "MEDIUM", "Tidak ada proteksi frame legacy yang terdeteksi; risiko clickjacking bergantung pada CSP dan aplikasi.",
     "Tambahkan X-Frame-Options: DENY atau SAMEORIGIN, atau CSP frame-ancestors."),
    ("Referrer-Policy", "LOW", "Kebijakan referrer tidak dinyatakan secara eksplisit.",
     "Tambahkan Referrer-Policy: strict-origin-when-cross-origin."),
    ("Permissions-Policy", "LOW", "Kontrol fitur browser tidak dinyatakan secara eksplisit.",
     "Atur Permissions-Policy untuk menonaktifkan fitur browser yang tidak digunakan."),
]

def analyze_headers(headers, scheme):
    lower = {k.lower(): v for k, v in headers.items()}
    findings = []
    for name, severity, why, fix in HEADER_RULES:
        if name.lower() not in lower:
            findings.append({"title": f"Missing {name}", "severity": severity,
                             "evidence": f"Header {name} tidak ditemukan pada respons.",
                             "attacker_view": "Penyerang dapat mencoba memanfaatkan perlindungan browser yang tidak lengkap. Dampak nyata bergantung pada fitur dan kode aplikasi; temuan ini sendiri bukan bukti website dapat ditembus.",
                             "impact": why, "fix": fix})
    if scheme == "https" and "strict-transport-security" not in lower:
        findings.append({"title": "Missing Strict-Transport-Security (HSTS)", "severity": "MEDIUM",
                         "evidence": "Respons HTTPS tidak menyertakan Strict-Transport-Security.",
                         "attacker_view": "Dalam kondisi jaringan tertentu, pengguna yang pertama kali mengunjungi situs bisa lebih rentan terhadap downgrade/interception sebelum kebijakan HTTPS tersimpan.",
                         "impact": "Browser tidak menerima instruksi HSTS dari situs.",
                         "fix": "Setelah seluruh subdomain siap HTTPS, tambahkan Strict-Transport-Security: max-age=31536000; includeSubDomains. Jangan aktifkan includeSubDomains sebelum semua subdomain siap."})
    server = lower.get("server")
    if server:
        findings.append({"title": "Server header disclosed", "severity": "INFO",
                         "evidence": f"Server: {server}",
                         "attacker_view": "Informasi versi/produk dapat membantu penyerang menyusun profil teknologi, tetapi bukan kerentanan dengan sendirinya.",
                         "impact": "Mengungkap detail teknologi server.",
                         "fix": "Minimalkan banner server bila memungkinkan; tetap lakukan patching rutin."})
    return findings

def make_scan(url, mode="full"):
    p = urlparse(url)
    print(CYAN + f"\n[*] Memeriksa {url}" + RESET)
    web = fetch_site(url)
    findings = []
    if web["error"] and web["status"] is None:
        findings.append({"title": "Website unreachable / TLS or network error", "severity": "INFO",
                         "evidence": web["error"], "attacker_view": "Tidak ada kesimpulan eksploitasi dari kegagalan koneksi ini.",
                         "impact": "Scanner tidak dapat mengambil respons website.",
                         "fix": "Periksa DNS, koneksi, firewall, dan konfigurasi TLS dari lingkungan yang sah."})
    else:
        findings.extend(analyze_headers(web["headers"], p.scheme))
    tls = check_tls(p.hostname) if p.scheme == "https" and mode in ("full", "tls") else None
    if tls and not tls["valid"]:
        findings.append({"title": "TLS certificate validation failed", "severity": "HIGH",
                         "evidence": tls["error"] or "Sertifikat tidak lolos validasi.",
                         "attacker_view": "Sertifikat yang tidak valid dapat membuat koneksi HTTPS tidak dapat dipercaya dan meningkatkan risiko intersepsi jika pengguna mengabaikan peringatan.",
                         "impact": "Identitas server atau rantai kepercayaan TLS bermasalah.",
                         "fix": "Pasang sertifikat dari CA tepercaya, pastikan hostname cocok, rantai sertifikat lengkap, dan waktu server benar."})
    if tls and tls.get("days_remaining") is not None and tls["days_remaining"] < 21:
        findings.append({"title": "TLS certificate expires soon", "severity": "MEDIUM",
                         "evidence": f"Sisa masa berlaku: {tls['days_remaining']} hari.",
                         "attacker_view": "Bukan jalur serangan langsung, tetapi sertifikat kedaluwarsa dapat memicu peringatan browser dan gangguan layanan.",
                         "impact": "Risiko gangguan HTTPS saat sertifikat kedaluwarsa.",
                         "fix": "Perpanjang sertifikat dan aktifkan auto-renewal; verifikasi proses pembaruan."})
    return {"tool": "VULN-SCANNER", "version": "1.0", "timestamp": datetime.now(timezone.utc).isoformat(),
            "target": url, "http": web, "tls": tls, "findings": findings}

def severity_counts(findings):
    return {s: sum(1 for f in findings if f["severity"] == s) for s in ("HIGH", "MEDIUM", "LOW", "INFO")}

def save_report(data):
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = urlparse(data["target"]).hostname.replace(".", "_")
    path = REPORTS / f"{safe}-{stamp}.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    hist = HISTORY / "scans.jsonl"
    with hist.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"timestamp": data["timestamp"], "target": data["target"],
                            "findings": len(data["findings"]), "report": str(path.relative_to(ROOT))}) + "\n")
    return path

def show_results(data):
    counts = severity_counts(data["findings"])
    print(GREEN + "\n=== HASIL PEMERIKSAAN / AUDIT RESULTS ===" + RESET)
    print("Target:", data["target"])
    print("HTTP status:", data["http"]["status"])
    if data["tls"]:
        print("TLS valid:", data["tls"]["valid"], "| Days remaining:", data["tls"]["days_remaining"])
    print("Findings:", len(data["findings"]), "|", " ".join(f"{k}:{v}" for k,v in counts.items()))
    if not data["findings"]:
        print(GREEN + "Tidak ada temuan dari pemeriksaan terbatas ini." + RESET)
    for i, f in enumerate(data["findings"], 1):
        color = RED if f["severity"] == "HIGH" else YELLOW if f["severity"] == "MEDIUM" else CYAN
        print(color + f"\n[{i}] [{f['severity']}] {f['title']}" + RESET)
        print("Evidence / Bukti :", f["evidence"])
        print("Attacker view    :", f["attacker_view"])
        print("Impact / Dampak :", f["impact"])
        print("Fix / Perbaikan :", f["fix"])
    path = save_report(data)
    print(GREEN + f"\n[+] JSON report tersimpan: {path.relative_to(ROOT)}" + RESET)

def target_and_run(mode):
    if not consent():
        print(RED + "Izin tidak dikonfirmasi. Scan dibatalkan." + RESET); pause(); return
    raw = input("Masukkan domain/URL target: ")
    try:
        url = normalize_target(raw)
        data = make_scan(url, mode)
        show_results(data)
    except Exception as e:
        print(RED + f"Error: {e}" + RESET)
    pause()

def knowledge():
    entries = [
        ("XSS (Cross-Site Scripting)", "Input tidak tepercaya tampil sebagai konten aktif di browser.",
         "Validasi sesuai konteks, lakukan output encoding, gunakan template auto-escaping, dan CSP sebagai lapisan tambahan."),
        ("SQL Injection", "Input pengguna memengaruhi struktur query database.",
         "Gunakan parameterized queries/prepared statements; hindari menyusun query dengan string concatenation."),
        ("Broken Access Control", "Pengguna dapat mengakses objek/fungsi di luar haknya.",
         "Periksa otorisasi di server pada setiap permintaan dan setiap objek; gunakan deny-by-default."),
        ("CSRF", "Browser pengguna yang sudah login dapat mengirim aksi tanpa niat yang sah.",
         "Gunakan token CSRF, SameSite cookies, pemeriksaan Origin/Referer, dan konfirmasi untuk aksi sensitif."),
        ("Security Misconfiguration", "Konfigurasi default atau kontrol keamanan tidak tepat.",
         "Harden server, hapus layanan/fitur tak perlu, minimalkan informasi, dan audit konfigurasi secara rutin.")
    ]
    print(CYAN + "\n=== VULNERABILITY KNOWLEDGE BASE ===" + RESET)
    for i, (name, desc, fix) in enumerate(entries, 1):
        print(f"\n{i}. {name}\n   What it is: {desc}\n   Fix: {fix}")
    print(DIM + "\nCatatan: knowledge base bersifat edukatif, bukan hasil deteksi otomatis." + RESET)
    pause()

def history():
    path = HISTORY / "scans.jsonl"
    print(CYAN + "\n=== SCAN HISTORY ===" + RESET)
    if not path.exists() or not path.read_text(encoding="utf-8").strip():
        print("Belum ada riwayat scan.")
    else:
        for line in path.read_text(encoding="utf-8").splitlines()[-20:]:
            try:
                item = json.loads(line)
                print(f"{item['timestamp']} | {item['target']} | findings={item['findings']} | {item['report']}")
            except Exception:
                continue
    pause()

def menu():
    while True:
        clear(); banner()
        print(GREEN + "[1]" + RESET + " Quick Security Scan")
        print(GREEN + "[2]" + RESET + " Full Security Audit")
        print(GREEN + "[3]" + RESET + " SSL/TLS Analyzer")
        print(GREEN + "[4]" + RESET + " HTTP Security Headers")
        print(GREEN + "[5]" + RESET + " Port & Service Audit " + DIM + "(disabled in safe build)" + RESET)
        print(GREEN + "[6]" + RESET + " Sensitive Information Audit " + DIM + "(manual guidance)" + RESET)
        print(GREEN + "[7]" + RESET + " Vulnerability Knowledge Base")
        print(GREEN + "[8]" + RESET + " Reports folder")
        print(GREEN + "[9]" + RESET + " Scan History")
        print(RED + "[0]" + RESET + " Exit")
        choice = input(GREEN + "\nroot@vuln-scanner:~# " + RESET).strip()
        if choice == "1": target_and_run("quick")
        elif choice == "2": target_and_run("full")
        elif choice == "3": target_and_run("tls")
        elif choice == "4": target_and_run("headers")
        elif choice == "5":
            print(YELLOW + "\nAudit port aktif tidak disertakan dalam build ini. Gunakan hanya audit konfigurasi pada aset yang diotorisasi." + RESET); pause()
        elif choice == "6":
            print(CYAN + "\nSensitive Information Audit / Panduan manual" + RESET)
            print("- Pastikan file backup, konfigurasi, dan log tidak dipublikasikan.")
            print("- Periksa repository publik agar tidak berisi API key atau token.")
            print("- Pastikan halaman debug/admin tidak terbuka untuk umum.")
            print("- Jangan mencoba mengambil atau mengunduh data sensitif.")
            pause()
        elif choice == "7": knowledge()
        elif choice == "8":
            print(f"\nLokasi laporan: {REPORTS}"); pause()
        elif choice == "9": history()
        elif choice == "0":
            print(GREEN + "Stay secure. Goodbye!" + RESET); break
        else:
            print(RED + "Pilihan tidak dikenal." + RESET); pause()

if __name__ == "__main__":
    try: menu()
    except KeyboardInterrupt: print("\nKeluar."); sys.exit(0)
