FROM alpine:3.21 AS builder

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
    linux-headers

RUN ARCH=$(uname -m) && \
    mkdir -p /opt/zig && \
    curl -fsSL "https://ziglang.org/download/${ZIG_VERSION}/zig-${ARCH}-linux-${ZIG_VERSION}.tar.xz" \
    | xz -dc | tar -x -C /opt/zig --strip-components=1

ENV PATH="/opt/zig:${PATH}"

WORKDIR /src
COPY build.zig build.zig.zon ./
COPY bpf ./bpf
COPY src ./src

ARG VERSION=dev
RUN zig build -Dstatic=true -Doptimize=ReleaseSafe -Dversion="${VERSION}"

FROM scratch
COPY --from=builder /src/zig-out/bin/skoped /skoped
ENTRYPOINT ["/skoped"]
