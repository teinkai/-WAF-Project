# WAF Project — Web Application Firewall

**École Nationale Supérieure d'Arts et Métiers — ENSAM Casablanca**  
**Filière : Cybersécurité & Cloud Computing**  
**Professeur : Mouaad MOHY-EDDINE | Année : 2025–2026**  
**Réalisé par : Khalladi Safaa & Fennani Noussair**

---

## Description

Ce projet compare trois approches de protection par Web Application Firewall (WAF) :

| Phase | Protection | Port |
|-------|-----------|------|
| Phase 1 | Aucune — DVWA exposé directement | 8080 |
| Phase 2 | ModSecurity + OWASP CRS (open-source) | 8086 |
| Phase 3 | WAF personnalisé en Python (custom) | 9000 |

---

## Prérequis

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) installé et démarré
- Python 3.x (bibliothèque standard uniquement, aucun pip requis)

---

## Démarrage rapide

### 1. Lancer DVWA (application cible vulnérable)

```bash
docker run -d --name dvwa -p 8080:80 vulnerables/web-dvwa
```

- Accès : http://localhost:8080
- Login : `admin` / `password`
- Cliquer **"Create / Reset Database"** au premier démarrage
- Aller dans **DVWA Security** → mettre le niveau sur **Low**

### 2. Lancer le WAF Python personnalisé (Phase 3)

```bash
cd custom-waf
python waf.py
```

- WAF accessible à : http://localhost:9000
- Tout le trafic passe par le WAF avant d'atteindre DVWA
- Les blocages sont journalisés dans `custom-waf/waf.log`

### 3. Lancer ModSecurity + OWASP CRS (Phase 2)

```bash
cd modsecurity-config
docker compose up -d
```

- WAF ModSecurity accessible à : http://localhost:8086
- Utilise l'image officielle `owasp/modsecurity-crs:nginx`

---

## Structure du dépôt

```
WAF-Project/
├── custom-waf/
│   ├── waf.py             # Serveur WAF (reverse proxy Python)
│   ├── rules.py           # 10 règles de détection (5 SQLi + 5 XSS)
│   ├── block_page.html    # Page 403 personnalisée
│   └── waf.log            # Journal des blocages (généré automatiquement)
├── modsecurity-config/
│   ├── nginx.conf         # Configuration Nginx reverse proxy
│   ├── modsecurity.conf   # Configuration ModSecurity (SecRuleEngine On)
│   └── crs-setup.conf     # Configuration OWASP Core Rule Set
└── report/
    ├── rapport-waf.pdf            # Rapport final du projet
    ├── zap-sqli-sans-waf.html     # Scan ZAP SQLi — sans WAF
    ├── zap-sqli-avec-waf.html     # Scan ZAP SQLi — avec WAF Python
    ├── zap-xss-sans-waf.html      # Scan ZAP XSS — sans WAF
    └── zap-xss-avec-waf.html      # Scan ZAP XSS — avec WAF Python
```

---

## Tester le WAF Python

Avec le WAF démarré sur le port 9000 :

**SQL Injection (doit être bloqué) :**
```
URL : http://localhost:9000/vulnerabilities/sqli/
Champ ID : 1' OR '1'='1
→ Résultat attendu : page 403 "ACCESS DENIED"
```

**XSS Réfléchi (doit être bloqué) :**
```
URL : http://localhost:9000/vulnerabilities/xss_r/
Champ name : <script>alert('XSS')</script>
→ Résultat attendu : page 403 "ACCESS DENIED"
```

**Voir les blocages en temps réel :**
```bash
# Windows
type custom-waf\waf.log

# Linux/WSL
tail -f custom-waf/waf.log
```

---

## Arrêter les services

```bash
# Arrêter DVWA
docker stop dvwa && docker rm dvwa

# Arrêter ModSecurity
cd modsecurity-config && docker compose down

# Arrêter le WAF Python
Ctrl+C dans le terminal
```
