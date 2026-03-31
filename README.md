# 💀 Subdomain Reaper

> Subdomain enumeration & takeover detection — find every subdomain, flag the vulnerable ones.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

**Discover subdomains through multiple sources** — wordlist brute force, certificate transparency logs, DNS zone transfers — then automatically check each one for takeover vulnerabilities across 40+ cloud services.

## Features

- ✅ 2000+ word subdomain wordlist
- ✅ Certificate transparency log enumeration (crt.sh)
- ✅ DNS zone transfer detection
- ✅ Recursive subdomain discovery
- ✅ Wildcard DNS filtering
- ✅ HTTP/HTTPS probing with title extraction
- ✅ 40+ takeover fingerprints (GitHub, AWS, Azure, Heroku, Shopify, etc.)
- ✅ Dangling CNAME detection
- ✅ NS/MX takeover detection
- ✅ Async parallel enumeration

## Quick Start

```bash
pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8000
```

## API Reference

### Enumerate Subdomains
```bash
curl -X POST http://localhost:8000/v1/enumerate \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "methods": ["wordlist", "crtsh"]}'
```

### Check for Takeover
```bash
curl -X POST http://localhost:8000/v1/takeover/check \
  -H "Content-Type: application/json" \
  -d '{"subdomains": ["old.example.com", "dev.example.com"]}'
```

## Pricing

| Plan | Scans/Day | Price |
|------|-----------|-------|
| Free | 5 | $0/mo |
| Pro | 200 | $24/mo |
| Hunter | Unlimited | $59/mo |

## License

MIT — Copyright 2024 Gavin Lamb
