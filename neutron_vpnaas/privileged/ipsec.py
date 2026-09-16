# Copyright (c) 2026 OpenStack Foundation
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

import os
import subprocess

from neutron_lib.utils import helpers
from oslo_log import log as logging

from neutron_vpnaas._i18n import _
from neutron_vpnaas import privileged
from neutron_vpnaas.privileged import utils as priv_utils

LOG = logging.getLogger(__name__)


def _run_command(cmd):
    cmd = list(map(str, cmd))
    LOG.debug("Running command: %s", cmd)
    with subprocess.Popen(cmd,
                          stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,
                          close_fds=True) as obj:
        stdout, stderr = obj.communicate()
        stdout = helpers.safe_decode_utf8(stdout)
        stderr = helpers.safe_decode_utf8(stderr)
        LOG.debug(
            'Command: %(cmd)s Exit code: %(returncode)s '
            'Stdout: %(stdout)s Stderr: %(stderr)s',
            {'cmd': cmd,
             'returncode': obj.returncode,
             'stdout': stdout,
             'stderr': stderr})
        return stdout, stderr, obj.returncode


def _bind_mounts(mount_paths):
    for path, new_path in mount_paths.items():
        if not os.path.isdir(new_path):
            LOG.debug('%s is not directory', new_path)
            continue
        if os.path.isdir(path) and os.path.isabs(path):
            return_code = _run_command(['mount', '--bind', new_path, path])[2]
            if return_code == 0:
                LOG.info('%(new_path)s has been bind-mounted in %(path)s',
                         {'new_path': new_path, 'path': path})
            else:
                LOG.error('Failed to bind-mount %(new_path)s in %(path)s',
                          {'new_path': new_path, 'path': path})


def _execute_in_namespace(namespace, mount_paths, cmd):
    with priv_utils.in_namespace(namespace):
        with priv_utils.in_private_mount_namespace():
            _bind_mounts(mount_paths)
            return _run_command(cmd)


@privileged.default.entrypoint
def get_piddir():
    stdout, _stderr, returncode = _run_command(['ipsec', '--piddir'])
    if returncode != 0:
        raise RuntimeError(
            _('Failed to get strongswan piddir, exit code %s') % returncode)
    return stdout.strip()


@privileged.default.entrypoint
def execute_in_namespace(namespace, mount_paths, cmd):
    """Execute a command inside a network namespace with bind mounts.

    :param namespace: network namespace name
    :param mount_paths: dict of target path -> source path to bind-mount
    :param cmd: command to execute as a list of arguments
    :returns: tuple of (stdout, stderr, returncode)
    """
    return _execute_in_namespace(namespace, mount_paths, list(cmd))
