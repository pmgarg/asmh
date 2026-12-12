# Pi runtime image for the first runtime adapter (S1.6.2; OD-1 default Pi). Pinned: base image digest (same as the
# phase 0 trial rootfs), Node.js tarball hash (checked by tools/build_pi_image.sh), Pi version with npm integrity from
# the lockfile (npm ci), Python wheels by hash (shim runtime deps from uv.lock plus pyflakes for the edit guard, which
# fails closed without it). git records the run's commit. Contains no credentials. The harness tools, shim and Pi
# extension are mounted read-only at run time from asmh/ (their digests are part of the adapter digest).
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
# apt-ca.crt is empty except behind a TLS-intercepting egress proxy (build script), where apt uses HTTPS sources
# through the proxy with that CA; the file and the apt setting are removed in the same layer.
COPY apt-ca.crt /tmp/apt-ca.crt
RUN set -eu; if [ -s /tmp/apt-ca.crt ]; then \
        sed -i 's|http://|https://|g' /etc/apt/sources.list.d/ubuntu.sources; \
        echo 'Acquire::https::CAInfo "/tmp/apt-ca.crt";' > /etc/apt/apt.conf.d/99asmh-ca; fi \
    && apt-get update >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 python3-venv git ca-certificates >/dev/null \
    && rm -rf /var/lib/apt/lists/* /tmp/apt-ca.crt /etc/apt/apt.conf.d/99asmh-ca \
    && sed -i 's|https://|http://|g' /etc/apt/sources.list.d/ubuntu.sources
COPY node/ /usr/local/
COPY requirements.txt /tmp/build/
COPY wheels/ /tmp/build/wheels/
COPY pi/ /opt/pi/
RUN set -eu; python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --no-index --find-links /tmp/build/wheels --require-hashes \
        -r /tmp/build/requirements.txt \
    && ln -s /opt/pi/node_modules/.bin/pi /usr/local/bin/pi && rm -rf /tmp/build \
    && node --version && pi --version
ENV PATH=/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN useradd --uid 10001 --create-home agent && mkdir -p /workspace
