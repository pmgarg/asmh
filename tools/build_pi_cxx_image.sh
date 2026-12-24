#!/usr/bin/env bash
# The agent image of C and C++ development runs (S2.7.4): the pinned Pi runtime image plus Ubuntu's compiler and CMake, so an
# agent can build what it writes. Both arms of a pair use it. It decides nothing: products are built and judged in the
# digest-pinned verifier image (asmh/verify/images/cxx-verifier). The packages come from the distribution's signed archive and
# are not pinned by version; the image a run used is recorded by its content id.
# Usage: tools/build_pi_cxx_image.sh [tag] [base]   (default asmh-pi-cxx-runtime:dev from asmh-pi-runtime:dev)
set -euo pipefail
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
: > "$work/apt-ca.crt"
proxy=()
if [ -n "${https_proxy:-}" ] && [ -f "${ASMH_PROXY_CA:-$HOME/.ccr/ca-bundle.crt}" ]; then     # as tools/build_pi_image.sh
  cp "${ASMH_PROXY_CA:-$HOME/.ccr/ca-bundle.crt}" "$work/apt-ca.crt"
  proxy=(--network host --build-arg "https_proxy=$https_proxy")
fi
cat > "$work/Dockerfile" <<EOF
FROM ${2:-asmh-pi-runtime:dev}
COPY apt-ca.crt /tmp/apt-ca.crt
RUN set -eu; if [ -s /tmp/apt-ca.crt ]; then \\
        sed -i 's|http://|https://|g' /etc/apt/sources.list.d/ubuntu.sources; \\
        echo 'Acquire::https::CAInfo "/tmp/apt-ca.crt";' > /etc/apt/apt.conf.d/99asmh-ca; fi \\
    && apt-get update >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends g++ make cmake >/dev/null \\
    && rm -rf /var/lib/apt/lists/* /tmp/apt-ca.crt /etc/apt/apt.conf.d/99asmh-ca \\
    && sed -i 's|https://|http://|g' /etc/apt/sources.list.d/ubuntu.sources && g++ --version | head -1
EOF
docker build "${proxy[@]}" -q -t "${1:-asmh-pi-cxx-runtime:dev}" "$work"
