# ── Runtime image ─────────────────────────────────────────────────────────────
FROM debian:trixie AS runtime

# Python 3 and the venv module, jq/wget for the makeconsole.sh
# provisioning logic, and the shared libraries the released ryll binary
# links against. Everything else arrives through pip, below.
#
# libasound2t64 is not optional and is not about audio: the published
# binary is built with ryll's default features, so libasound.so.2 is a
# load-time NEEDED entry and ryll will not start without it, in
# headless mode or any other. The GUI libraries are a different case
# -- eframe and winit dlopen theirs, so a headless run needs none of
# libgl1, libx11-6, libxcb1, libxkbcommon0 or libwayland-client0.
RUN apt-get update && \
    apt-get dist-upgrade -y && \
    apt-get install -y --no-install-recommends \
    git \
    jq \
    libasound2t64 \
    libssl3 \
    python3 \
    python3-venv \
    wget \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /srv

# Everything python goes in a virtualenv, and the virtualenv goes first
# on PATH. The alternative, pip --break-system-packages into Debian's
# dist-packages, had stopped working: openstacksdk wants a newer
# typing-extensions than trixie ships, pip tries to replace the Debian
# package, which has no RECORD file, and refuses with
# uninstall-no-record-file. PEP 668 is asking for the virtualenv, and
# in a container there is nothing to lose by giving it one.
RUN python3 -m venv /srv/venv
ENV PATH="/srv/venv/bin:${PATH}"

# The ryll client, from the release rather than from its default
# branch. The wheel carries the binary, so this image needs no Rust
# toolchain and no build stage at all.
#
# Pinned, so a loadtest run names the client version it measured. The
# orchestrator needs control-socket protocol 1.1 or newer for
# surface_drawn, which every release provides; bump this pin as
# releases land, and see docs/testing.md under "Ryll".
RUN pip install ryll==0.4.0

# The OpenStack clients, from pinned releases rather than editable
# installs of unpinned clones of both default branches, inherited from
# the original single-stage Dockerfile. `openstack console url show
# --spice-direct`, which makeconsole.sh needs and which is the whole
# reason this loadtest talks to nova, has been in
# python-openstackclient since 10.7.0, so neither clone was carrying
# anything a release does not.
RUN pip install \
    bindep \
    openstacksdk==4.27.0 \
    python-openstackclient==10.7.0 \
    yq

# Install kerbside (the package under test / metric consumer).
#
# bindep.txt names what mysqlclient needs to compile, and it has to
# compile: it ships no wheel. The apt-get update is not redundant --
# the install above deletes the package lists -- and the step used to
# end in `|| true`, which turned "the lists are gone, so none of these
# build dependencies landed" into a silent pass and a failure two
# layers later in the compile.
ADD . /srv/kerbside
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        $(cd /srv/kerbside && bindep --brief) && \
    rm -rf /var/lib/apt/lists/*
RUN cd /srv/kerbside && pip install -e .

# Orchestrator and shell scripts.
COPY loadtests/latency/orchestrator.py /srv/orchestrator.py
ADD loadtests/latency/makeconsole.sh /srv/makeconsole.sh
ADD loadtests/latency/cleanupconsoles.sh /srv/cleanupconsoles.sh

CMD ["/srv/makeconsole.sh"]
