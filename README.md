# SIGMA Control Panel

Panel kendali berbasis web untuk mengelola infrastruktur **SIGMA IoT (Sistem Informasi & Monitoring Ruang Server)** di **RS Citra Husada Jember**. Dibangun menggunakan Node.js (tanpa dependensi eksternal) dan berjalan terisolasi di dalam Docker.

## Fitur Utama

- **CI/CD & Deployment:** Fetch branch terbaru dari GitHub (mendukung repo private via Personal Access Token), pilih branch target Frontend/Backend, dan deploy langsung dengan live build log.
- **Manajemen Container SIGMA:** Pantau status & port, buka log cepat, Start, Stop, dan Restart container SIGMA (`sigma-frontend`, `sigma-backend`, `sigma-postgres`, `sigma-adminer`, `esp32-mosquitto`, serta `sigma-panel` dengan proteksi tanpa tombol Stop).
- **Live Container Logs:** Lihat 200 baris log terakhir per container, dilengkapi filter/pencarian teks, tombol salin, dan auto-refresh setiap 3 detik.
- **Web Terminal:** Eksekusi perintah shell langsung ke workspace `~/SIGMA` maupun ke dalam container SIGMA, lengkap dengan quick command chips, riwayat perintah (`↑`/`↓`), dan `Ctrl+C` stop.
- **Database PostgreSQL:** Ringkasan jumlah tabel & estimasi baris, download backup `.sql` instan (`pg_dump`), dan tautan cepat ke Adminer.
- **Konfigurasi `.env`:** Edit `~/SIGMA/.env` langsung dari browser dengan opsi **Simpan & Restart Backend** (`docker compose up -d sigma-backend`).
- **Modern Clean Dashboard:** Mendukung Light Mode & Dark Mode, tampilan responsif desktop & mobile, serta autentikasi sesi berbasis HMAC-SHA256 `HttpOnly` cookie.

## Struktur Direktori

```text
SIGMA-Panel/
├── Dockerfile           # Image Node 22 Alpine + Docker CLI + Git
├── docker-compose.yml   # Konfigurasi container sigma-panel (:5001)
├── git-askpass.sh       # Helper autentikasi GitHub PAT untuk git fetch
├── server.mjs           # HTTP server & REST API backend
├── .env.example         # Contoh variabel environment
├── .gitignore
└── public/
    ├── index.html       # Frontend SPA (Modern Clean Dashboard)
    └── images/          # Aset logo & background RS Citra Husada
```

## Cara Menjalankan di Server

1. **Clone repository:**
   ```bash
   git clone https://github.com/itrsch/Panel-SIGMA.git SIGMA-Panel
   cd SIGMA-Panel
   ```

2. **Buat file `.env` dari contoh:**
   ```bash
   cp .env.example .env
   nano .env
   ```
   Sesuaikan `PANEL_USER`, `PANEL_PASS`, `SESSION_SECRET`, dan path `SIGMA_DIR` sesuai server.

3. **Build & jalankan container:**
   ```bash
   docker compose up -d --build
   ```

4. **Akses panel:**
   Buka browser ke `http://<IP_SERVER>:5001`.

## Konfigurasi Token GitHub (Repo Private)

1. Login ke SIGMA Control Panel.
2. Pada tab **CI/CD & Deploy**, klik tombol **Atur Token**.
3. Masukkan GitHub Personal Access Token (PAT) yang memiliki akses baca ke repo `Frontend-SIGMA-` dan `Backend-SIGMA-`, lalu klik **Simpan Token**.
4. Token disimpan secara aman di volume Docker `sigma_panel_data` (`/app/data/github_token`, permission `600`).

## Keamanan

- File `.env` tidak di-commit ke repository (diabaikan oleh `.gitignore`).
- Container yang dapat diakses dibatasi secara ketat melalui allowlist `ALLOWED_CONTAINERS` di `server.mjs` sehingga terisolasi dari layanan lain di host (seperti CCTV).
- Container `sigma-panel` tidak dapat dihentikan (`stop`) dari dalam panel untuk mencegah kehilangan akses kendali.
