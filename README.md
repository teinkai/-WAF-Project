# WAF Project

University cybersecurity project — Building and deploying a Web Application Firewall from scratch.

**Deadline:** 10 May 2026

---

## Project Overview

This project has two parts:

| Part | Owner | Description |
|------|-------|-------------|
| Open-Source WAF | Person A | Nginx + ModSecurity + OWASP CRS as reverse proxy in front of DVWA |
| Custom WAF | Person B | Python reverse proxy with custom SQLi and XSS detection rules |

---

## Requirements

- Python 3.10+
- Docker
- Linux/WSL (for Person A's ModSecurity setup)

---

## Part 1 — Open-Source WAF (Person A)

Uses Nginx with ModSecurity and the OWASP Core Rule Set (CRS).

Config files are in the `opensrc-waf/` folder:
- `nginx.conf` — reverse proxy configuration
- `modsecurity.conf` — ModSecurity engine settings
- `crs-setup.conf` — OWASP CRS rules

### Run

```bash
# Install Nginx + ModSecurity on WSL/Linux
# Copy config files to /etc/nginx/
sudo nginx -t
sudo systemctl restart nginx
```

The open-source WAF listens on port **8081** and forwards to DVWA on port **8080**.

---

## Part 2 — Custom WAF (Person B)

A Python reverse proxy that inspects HTTP requests and blocks SQLi and XSS attacks.

### 1. Start DVWA

```bash
docker run -d --name dvwa -p 8080:80 vulnerables/web-dvwa
```

Open http://localhost:8080, login with `admin / password`, click "Create / Reset Database", set security level to Low.

### 2. Start the custom WAF

```bash
cd custom-waf
python waf.py
```

The WAF listens on port **9000** and forwards clean traffic to DVWA on port **8080**.

Open http://localhost:9000 to use DVWA through the WAF.

### 3. Test it

SQL injection (should be blocked):
```
1' OR '1'='1
```

XSS (should be blocked):
```
<script>alert('XSS')</script>
```

Both return a 403 block page.

---

## Project Structure

```
-WAF-Project/
├── custom-waf/
│   ├── waf.py              # reverse proxy + inspection engine
│   ├── rules.py            # regex detection rules (5 SQLi + 5 XSS)
│   ├── block_page.html     # custom 403 page
│   └── waf.log             # blocked requests log (auto-created)
├── opensrc-waf/
│   ├── nginx.conf          # Nginx reverse proxy config
│   ├── modsecurity.conf    # ModSecurity config
│   └── crs-setup.conf      # OWASP CRS config
└── report/
    ├── zap-sqli-sans-waf.html
    ├── zap-xss-sans-waf.html
    ├── zap-sqli-avec-waf.html
    └── zap-xss-avec-waf.html
```

---

## How the Custom WAF works

Every HTTP request goes through `waf.py` before reaching DVWA. The WAF checks the URI, query string, headers, and POST body against 10 regex rules. If a match is found, the request is dropped and a 403 page is returned. Every blocked request is logged in `waf.log` with timestamp, IP, rule triggered, and payload.
