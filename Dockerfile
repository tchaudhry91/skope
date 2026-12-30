FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS toolchain

ARG ZIG_VERSION=0.17.1

RUN apk add --no-cache \
    curl \
    xz \
    pkgconf \
    libbpf-dev \
    elfutils-dev \
    zlib-dev \
    zlib-static \
    zstd-static \
    linux-headers && \
    if [ "$(uname -m)" = "aarch64" ]; then \
        apk add --no-cache --virtual .gcc-tmp gcc && \
        cp "$(gcc -print-libgcc-file-name)" /usr/lib/libgcc.a && \
        apk del .gcc-tmp; \
    fi

RUN ARCH=$(uname -m) && \
    case "$ARCH" in \
        x86_64)  ZIG_SHA256="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a" ;; \
        aarch64) ZIG_SHA256="a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795" ;; \
        *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac && \
    curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-${ARCH}-linux-${ZIG_VERSION}.tar.xz" -o /tmp/zig.tar.xz && \
    echo "${ZIG_SHA256}  /tmp/zig.tar.xz" | sha256sum -c - && \
    mkdir -p /opt/zig && \
    xz -dc /tmp/zig.tar.xz | tar -x -C /opt/zig --strip-components=1 && \
    rm /tmp/zig.tar.xz

ENV PATH="/opt/zig:${PATH}"

WORKDIR /src
COPY build.zig build.zig.zon ./
COPY bpf ./bpf
COPY src ./src

FROM toolchain AS test
RUN zig fmt --check build.zig build.zig.zon src && \
    zig build check-bpf && \
    zig build test

FROM toolchain AS builder
ARG VERSION=dev
RUN set -- -Dstatic=true -Doptimize=ReleaseSafe -Dcpu=baseline -Dversion="${VERSION}" && \
    if [ -f /usr/lib/libgcc.a ]; then \
        set -- "$@" -Dlibgcc=/usr/lib/libgcc.a; \
    fi && \
    zig build "$@"

FROM scratch
COPY --from=builder /src/zig-out/bin/skoped /skoped
ENTRYPOINT ["/skoped"]
