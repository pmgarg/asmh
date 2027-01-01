# ABI_API analyzer image (K06, LLD C10.17 / C13 tool run): libabigail abidiff + binutils on a digest-pinned Ubuntu 24.04 base.
# The .deb files are downloaded by build.sh (pinned top-level versions); the image itself builds without network.
FROM ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
COPY debs /tmp/debs
RUN dpkg -i /tmp/debs/*.deb && rm -rf /tmp/debs \
 && abidiff --version > /etc/asmh-abi-tool-version \
 && dpkg-query -W -f '${Package}=${Version}\n' | sort > /etc/asmh-abi-packages
USER 10001:10001
