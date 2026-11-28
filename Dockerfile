FROM docker.io/library/debian:bullseye

LABEL description="OpenWrt 19.07 builder for TP-Link TL-WR840N v6.2"
LABEL dependency="https://github.com/IcedShake/openwrt-19.07-tl-wr840n-v6.x"

ENV SHELL=/bin/bash \
    FORCE_UNSAFE_CONFIGURE=1 \
    DEBIAN_FRONTEND=noninteractive

# Debian 11 (bullseye) is archived: deb.debian.org no longer serves
# bullseye-security, so every package from that suite returns 404.
# Point APT at archive.debian.org and disable release expiry checks,
# otherwise `apt update` fails with "Release file expired".
RUN set -eux; \
    printf '%s\n' \
      'deb http://archive.debian.org/debian bullseye main' \
      'deb http://archive.debian.org/debian bullseye-updates main' \
      'deb http://archive.debian.org/debian-security bullseye-security main' \
      > /etc/apt/sources.list; \
    printf '%s\n' \
      'Acquire::Check-Valid-Until "false";' \
      'Acquire::Retries "5";' \
      > /etc/apt/apt.conf.d/99archive; \
    rm -f /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null || true

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        build-essential \
        libncurses-dev \
        libssl-dev \
        zlib1g-dev \
        python2 \
        python3 \
        git \
        gawk \
        unzip \
        file \
        wget \
        rsync \
        bc \
        cpio \
        time \
        patch \
        bzip2 \
        perl \
        ca-certificates; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*

# OpenWrt 19.07 expects `python` to be Python 2.
RUN ln -sf /usr/bin/python2 /usr/local/bin/python && \
    python -V 2>&1 | grep -q 'Python 2'

# Pin the source commit so the build is reproducible.
ARG SRC_REPO=https://github.com/IcedShake/openwrt-19.07-tl-wr840n-v6.x
ARG SRC_COMMIT=8e468851d849c3cad8e2a0b12ccacf6d0346e6aa

RUN set -eux; \
    git clone "$SRC_REPO" /root/openwrt-19.07-tl-wr840n-v6.x; \
    cd /root/openwrt-19.07-tl-wr840n-v6.x; \
    git checkout "$SRC_COMMIT"; \
    git log -1 --format='SOURCE %H %cd' --date=iso

WORKDIR /root/openwrt-19.07-tl-wr840n-v6.x

# Keep the project config OUTSIDE the source tree.
# Copying it into the tree before feeds are installed lets any config
# resolution step silently drop every feed package (LuCI included).
# The build step copies it back after `feeds install -a`.
COPY .config /root/config.project

# vim: syntax=dockerfile
