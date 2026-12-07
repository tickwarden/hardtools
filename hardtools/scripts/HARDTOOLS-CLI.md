# hardtools CLI — yayınlama / yayından kaldırma

Fly.io **zorunlu değildir**. Aynı komut hem local Node HTTP hem Fly için çalışır.

```bash
# Yardım
bash scripts/hardtools help

# Local yayın (Fly gerekmez)
bash scripts/hardtools publish --local --port 8787
bash scripts/hardtools status
bash scripts/hardtools unpublish --local

# Fly (flyctl kurulu olmalı)
bash scripts/hardtools publish --fly --app hardtools-mcp
bash scripts/hardtools unpublish --fly
```

## Kurulum (isteğe bağlı)

```bash
chmod +x scripts/hardtools
sudo ln -sf "$(pwd)/scripts/hardtools" /usr/local/bin/hardtools
# veya
export PATH="$PATH:$(pwd)/scripts"
```

Token ve PID dosyaları: `~/.hardtools/` (veya `$HARDTOOLS_HOME`).

Claude Code bağlama örneği publish çıktısında verilir.
