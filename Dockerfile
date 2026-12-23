# syntax=docker/dockerfile:1
FROM python:3.12-slim

COPY --from=ghcr.io/sagernet/sing-box:v1.12.14 /usr/local/bin/sing-box /usr/local/bin/sing-box
WORKDIR /app

# 依赖层单独缓存
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# 应用代码（数据不入镜像，走 /app/data 卷）
COPY app.py protocols.py db.py relational.py gateway.py tls_bridge.py clash_export.py ./
COPY static ./static

# 非 root 运行
RUN useradd -m -u 10001 app \
    && mkdir -p /app/data \
    && chown -R app:app /app
USER app

# 数据目录（生成的订阅产物），挂卷即可持久化
ENV SS_DATA_DIR=/app/data

VOLUME ["/app/data"]

EXPOSE 5017
# 分组 SOCKS5 出口（默认 18080 起，每组一个，最多 10 组）
EXPOSE 18080-18089
ENV HOST=0.0.0.0 PORT=5017
# 容器内分组 SOCKS5 必须绑 0.0.0.0：Docker 的端口转发是打到容器 IP 的，
# 绑 127.0.0.1 的话即使 -p 发布了端口，外面也连不进来。
ENV SS_SOCKS_LISTEN=0.0.0.0

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:'+__import__('os').environ.get('PORT','5017')+'/api/status',timeout=4)"

CMD ["python", "-u", "app.py"]
