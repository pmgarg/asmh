# C and C++ verifier image (S2.7.4; vertical slice 2 "CMake build, unit tests, builds offline"): the digest-pinned gcc toolchain
# of the native product sandboxes plus one pinned CMake (with CTest). build.sh downloads the release archive and checks its
# SHA-256; the image itself builds without network. Tests run by image ID (content addressed), never by the tag.
FROM gcc@sha256:ae5dd864170e7b0829922d8f25a9bf69443d304ef2b86aef6f86b858a4899779
COPY cmake /opt/cmake
RUN ln -s /opt/cmake/bin/cmake /opt/cmake/bin/ctest /usr/bin/ \
 && { gcc -dumpfullversion; cmake --version | head -1; make --version | head -1; } > /etc/asmh-cxx-toolchain
ENV CMAKE_GENERATOR="Unix Makefiles" CTEST_OUTPUT_ON_FAILURE=1
USER 10001:10001
