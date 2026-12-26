# Root filesystem of the product-validation microVM (asmh/verify/product_vm.py): Python for the guest agent plus the static Docker
# engine and the legacy iptables tools of the pinned Docker-in-Docker image. The pinned guest kernel has no nf_tables, and Docker's
# embedded DNS of a user-defined network needs an iptables in the guest. Nothing is installed from a network at build time.
FROM docker:28-dind@sha256:2a232a42256f70d78e3cc5d2b5d6b3276710a0de0596c145f627ecfae90282ac AS engine

FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
COPY --from=engine /usr/local/bin/containerd /usr/local/bin/containerd-shim-runc-v2 /usr/local/bin/runc /usr/local/bin/dockerd \
                   /usr/local/bin/docker /usr/local/bin/docker-init /usr/local/bin/docker-proxy /usr/local/bin/
COPY --from=engine /usr/sbin/xtables-legacy-multi /usr/sbin/xtables-legacy-multi
COPY --from=engine /usr/lib/libxtables.so.12 /usr/lib/libip4tc.so.2 /usr/lib/libip6tc.so.2 /usr/lib/
COPY --from=engine /usr/lib/xtables /usr/lib/xtables
RUN for t in iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore; do \
      ln -s xtables-legacy-multi /usr/sbin/$t; done \
 && mkdir -p /asmh/base /asmh/scratch /opt/asmh /var/lib/docker /etc/docker
