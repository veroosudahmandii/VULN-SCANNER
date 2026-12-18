# VULN-SCANNER v1.0

Matrix Terminal CLI untuk audit keamanan website secara terbatas dan defensif.

## Persyaratan
- Kali Linux / Python 3
- Tidak membutuhkan library pihak ketiga

## Menjalankan
```bash
chmod +x vuln-scanner.sh
./vuln-scanner.sh
```

## Cakupan build ini
- HTTP GET dasar ke root website
- Audit HTTP security headers
- Validasi sertifikat TLS dan sisa masa berlaku
- Laporan JSON dan riwayat scan
- Knowledge base edukatif berisi gambaran risiko dan perbaikan

Tidak melakukan crawling, brute force, eksploitasi, pengambilan data, atau pemindaian port.
Gunakan hanya pada website milikmu atau yang kamu punya izin eksplisit untuk audit.
