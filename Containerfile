FROM docker.io/library/ubuntu@sha256:59ece4bf6b7ecc5850550e13c2703fd252715fa4b0108bddb402651f68274c4c

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/tmp

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 gpg gpg-agent gpgv && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin demo

COPY --chmod=0755 scripts/run_demo.py /opt/demo/scripts/run_demo.py
COPY --chmod=0644 src/*.py /opt/demo/src/

USER 10001:10001
WORKDIR /opt/demo
ENTRYPOINT ["python3", "/opt/demo/scripts/run_demo.py"]
