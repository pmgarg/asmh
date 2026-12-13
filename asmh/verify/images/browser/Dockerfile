# Browser adapter for product validation (S1.18.3, FR-VR-35): headless Chromium that loads the product's pages on the
# session's internal network and returns screenshots and the DOM it saw. Base pinned by digest; driver wheels hash-checked;
# built with --network none. The controller runs it with the product sandbox's hardening (no capabilities, unprivileged).
FROM mcr.microsoft.com/playwright/python@sha256:01671e89f7b85dcdc35bebdc96b5fee2a5fd7f10d607fc9ae00bf094f5e94f26
COPY requirements.txt /tmp/requirements.txt
COPY wheels /tmp/wheels
RUN python3 -m pip install --quiet --no-index --find-links /tmp/wheels --require-hashes --break-system-packages \
        -r /tmp/requirements.txt \
    && rm -rf /tmp/wheels /tmp/requirements.txt \
    && chmod -R a+rX /ms-playwright
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright HOME=/tmp
LABEL org.asmh.role="product-browser-adapter" org.asmh.playwright="1.59.0"
