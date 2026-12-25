FROM restic/restic:0.19.1@sha256:136600b6ff6843d61d355f7f71f460a166429f35de6fd11b568fece3c9a4d510 AS restic

FROM docker:cli@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25 AS docker-client

FROM kalilinux/kali-rolling@sha256:69a9a33d98a584a537bd0f7144d20c3b6d23f3bafa9ffcf0cadf4c5f186d02ff AS tests

RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 python3-venv bubblewrap tmux git curl ca-certificates util-linux procps \
        logrotate systemd-standalone-tmpfiles \
    && rm -rf /var/lib/apt/lists/*
RUN python3 -m venv /opt/tests
ENV PATH="/opt/tests/bin:/usr/local/bin:/usr/bin:/bin"
COPY requirements-dev.txt /opt/requirements/requirements-dev.txt
COPY deployment /opt/requirements/deployment
RUN pip install --disable-pip-version-check -r /opt/requirements/requirements-dev.txt
COPY --from=restic /usr/bin/restic /usr/local/bin/restic
WORKDIR /workspace

FROM tests AS preparation
COPY --from=docker-client /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-client /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx

FROM preparation AS live-model
COPY tests/containers/install-model-client.yml /opt/install-model-client.yml
RUN ansible-playbook -i localhost, -c local /opt/install-model-client.yml \
    && cp -L /root/.local/bin/claude /usr/local/bin/claude \
    && chmod 0755 /usr/local/bin/claude \
    && rm -rf /root/.local /root/.claude \
    && mkdir /artifacts \
    && chown 65534:65534 /artifacts
USER 65534:65534
ENV HOME=/tmp PYTHONPYCACHEPREFIX=/tmp/dast-pycache

# A disposable native x64 host for the actual Ansible roles, with its own systemd
# and Docker daemon. Never mount the outer host's Docker socket into this image.
FROM live-model AS deployment-host
USER root
ENV HOME=/root container=docker PATH="/opt/tests/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus docker.io docker-cli openssh-server openssh-client sudo rsync iproute2 nodejs npm \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --shell /bin/bash dast-test-runner \
    && printf 'dast-test-runner ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/deployment-test \
    && chmod 0440 /etc/sudoers.d/deployment-test \
    && truncate -s 0 /etc/machine-id
COPY --from=docker-client /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
