# Evaluation test-runner image (S0.3.2). Hidden and repository tests of brownfield tasks run in this image with
# --network none, no credentials and no host mounts other than the scratch workspace (owner decision 2026-12-11
# 07:09 UTC). Wheels are downloaded beforehand (tools/build_runner_image.sh) and installed offline with hashes.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY requirements.txt /tmp/requirements.txt
COPY wheels/ /tmp/wheels/
RUN pip install --no-cache-dir --no-index --find-links /tmp/wheels --require-hashes -r /tmp/requirements.txt \
    && rm -rf /tmp/requirements.txt /tmp/wheels && useradd --uid 10001 --create-home runner
USER runner
WORKDIR /ws
