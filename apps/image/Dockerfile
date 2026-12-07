# One tiny image per tier. The base is the official busybox image pinned by
# digest; the only process is busybox httpd serving a static page.
# Build: docker build --build-arg TIER=api -t <registry>/api:v1.0.0 apps/image
FROM busybox:1.37@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec

ARG TIER=demo
LABEL org.opencontainers.image.title="zt-demo-${TIER}" \
      org.opencontainers.image.source="https://github.com/Saivignesh-1177/k8s-zero-trust-platform" \
      org.opencontainers.image.licenses="MIT"

RUN mkdir -p /www && echo "zt-demo ${TIER} ok" > /www/index.html

# Fixed non-root UID/GID so runAsNonRoot can be verified by the kubelet.
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["httpd", "-f", "-h", "/www"]
CMD ["-p", "8080"]
