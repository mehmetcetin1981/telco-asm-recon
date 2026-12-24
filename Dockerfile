# telco-asm-recon — pasif OSINT / ASM keşif araç seti
FROM python:3.12-slim

WORKDIR /app
COPY . /app

# Paketi ve bağımlılıklarını kur (konsol komutları: telco-asm-recon, -panel, -fast...)
RUN pip install --no-cache-dir . && rm -rf /root/.cache

# Web panel portu (panel 127.0.0.1'e bağlanır; dışarıdan erişim için
# `docker run --network host ...` ile çalıştırın).
EXPOSE 8765

# Varsayılan: yardım. Örn. tarama:
#   docker run --rm telco-asm-recon telco-asm-recon "Türkiye" --max-ops 3
ENTRYPOINT []
CMD ["telco-asm-recon", "--help"]
