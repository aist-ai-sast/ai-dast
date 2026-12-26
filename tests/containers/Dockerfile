FROM restic/restic:0.19.1@sha256:136600b6ff6843d61d355f7f71f460a166429f35de6fd11b568fece3c9a4d510 AS restic

FROM docker:cli@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25 AS docker-client

FROM kalilinux/kali-rolling@sha256:69a9a33d98a584a537bd0f7144d20c3b6d23f3bafa9ffcf0cadf4c5f186d02ff AS tests

# nmap gives its file the raw-socket rights a provisioned host has only where setcap is there before it.
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libcap2-bin \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        python3 python3-venv firejail tmux git nmap openssh-client curl ca-certificates util-linux procps passwd \
        logrotate systemd-standalone-tmpfiles \
    && rm -rf /var/lib/apt/lists/*
# The session launcher starts nothing for an account without an entry of its own, nor for `nobody`.
# Its login shell runs nothing, so a command that reaches one fails here.
RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin tests
ENV SHELL=/bin/sh
# ssh checks who owns the files its configuration includes, so there has to be one.
RUN install -D -m 0644 /dev/null /etc/ssh/ssh_config.d/10-tests.conf
RUN python3 -m venv /opt/tests
ENV PATH="/opt/tests/bin:/usr/local/bin:/usr/bin:/bin"
COPY requirements-dev.txt /opt/requirements/requirements-dev.txt
COPY deployment /opt/requirements/deployment
RUN pip install --no-cache-dir --disable-pip-version-check -r /opt/requirements/requirements-dev.txt
# The limits a provisioned host gives the session launcher, from the role that sets them there.
RUN python -c "import yaml; limits = yaml.safe_load(open('/opt/requirements/deployment/roles/base/vars/main.yml')); \
[print(name, value) for name, value in limits['base_session_launcher_limits'].items()]" >> /etc/firejail/firejail.config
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
    && chown tests:tests /artifacts
USER tests
# A session has a /tmp of its own, so the client's state cannot live there.
ENV HOME=/home/tests PYTHONPYCACHEPREFIX=/tmp/dast-pycache
