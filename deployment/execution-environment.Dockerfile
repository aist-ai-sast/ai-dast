FROM python:3.12.4-slim-bookworm@sha256:a3e58f9399353be051735f09be0316bfdeab571a5c6a24fd78b92df85bcb2d85

ENV ANSIBLE_COLLECTIONS_PATH=/usr/share/ansible/collections \
    ANSIBLE_LOCAL_TEMP=/tmp/ansible-local \
    ANSIBLE_REMOTE_TEMP=/tmp/ansible-remote \
    HOME=/tmp \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

# The controller runs Ansible over SSH to the target host, so it needs an SSH client. The
# slim base image ships without one — without this the play dies at "Gathering Facts" with
# "Unable to execute ssh command line on a controller: No such file or directory: b'ssh'".
#
# `rsync` for the same reason: the application tree is installed with `ansible.posix.synchronize`,
# which wraps rsync and needs the binary on the controller as well as the target. Without it the
# play stops at the tree install with 'Failed to find required executable "rsync"'.
#
# `git` because `requirements.yml` names the collections by their source repositories.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends openssh-client rsync curl git \
    && rm -rf /var/lib/apt/lists/*

COPY deployment/requirements.lock /build/requirements.lock
COPY deployment/requirements.yml /build/requirements.yml

RUN pip install --requirement /build/requirements.lock \
    && ansible-galaxy collection install \
        --requirements-file /build/requirements.yml \
        --collections-path /usr/share/ansible/collections \
    && groupadd --gid 10001 ansible \
    && useradd --uid 10001 --gid ansible --no-create-home --shell /usr/sbin/nologin ansible

USER ansible:ansible
WORKDIR /workspace
