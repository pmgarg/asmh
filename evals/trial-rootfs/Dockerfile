# Trial rootfs for the minimal compliant benchmark environment (S0.3.7; LLD C19.1). Exported to a read-only ext4
# image by tools/build_trial_rootfs.sh; its SHA-256 is part of the environment digest. Same image for every
# configuration (FR-EV-01). Contains no credentials. Pinned: base image digest, Node.js tarball hash, Pi version
# with npm integrity from the lockfile.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ARG NODE_VERSION=22.24.0
ARG NODE_SHA256=d97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip git ca-certificates xz-utils curl iproute2 \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSLo /tmp/node.tar.xz https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz \
    && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 && rm /tmp/node.tar.xz \
    && apt-get purge -y curl && apt-get autoremove -y
# Same pinned Python test/runtime dependencies as the offline evaluation runner (evals/runner-image), hash-checked,
# so the agent can run the task's tests inside the VM exactly as the grader will on the host.
COPY runner-requirements.txt /tmp/runner-requirements.txt
COPY wheels/ /tmp/wheels/
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir --no-index --find-links /tmp/wheels \
        --require-hashes -r /tmp/runner-requirements.txt && rm -rf /tmp/wheels /tmp/runner-requirements.txt
COPY pi/package.json pi/package-lock.json /opt/pi/
RUN cd /opt/pi && npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
    && ln -s /opt/pi/node_modules/.bin/pi /usr/local/bin/pi
RUN useradd --uid 10001 --create-home agent && mkdir -p /workspace     # root is mounted read-only in the VM
COPY init.sh /asmh-init
COPY isolation_probe.py /opt/asmh/isolation_probe.py
RUN chmod 0755 /asmh-init && chmod 0644 /opt/asmh/isolation_probe.py
