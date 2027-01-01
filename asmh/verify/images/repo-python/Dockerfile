# Repository discovery image for Python projects (S2.1.1, FR-RU-01; C08.1 "validated by running them once in a sandbox"): the
# verifier runner's pinned Python and test packages, plus make, the `build` front end and the common PEP 517 back ends, so a
# repository's own build and test commands run without network. A back end or test dependency that is not here makes the
# command FAIL; nothing is downloaded: pip knows only the image's own wheels, which also hold the back end versions of
# requirements-backends.txt for the isolated environments of `python -m build`. build.sh fetches the hash-pinned wheels; the image
# builds without network.
FROM gcc@sha256:ae5dd864170e7b0829922d8f25a9bf69443d304ef2b86aef6f86b858a4899779 AS tools
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY --from=tools /usr/bin/make /usr/bin/make
COPY requirements.txt /tmp/requirements.txt
COPY wheels/ /opt/asmh-wheels/
RUN pip install --no-cache-dir --no-index --find-links /opt/asmh-wheels --require-hashes -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt && printf '[global]\nno-index = true\nfind-links = /opt/asmh-wheels\n' > /etc/pip.conf \
    && useradd --uid 10001 --create-home runner && make --version | head -1
USER runner
WORKDIR /ws
