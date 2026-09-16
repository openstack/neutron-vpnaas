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

from oslo_log import log as logging

from neutron_vpnaas.privileged import ipsec as priv_ipsec

LOG = logging.getLogger(__name__)


def format_command_output(cmd, returncode, stdout, stderr):
    return ('Command: %(cmd)s Exit code: %(returncode)s '
            'Stdout: %(stdout)s Stderr: %(stderr)s' %
            {'cmd': cmd,
             'returncode': returncode,
             'stdout': stdout,
             'stderr': stderr})


def get_piddir():
    return priv_ipsec.get_piddir()


def execute(namespace, mount_paths, cmd, check_exit_code=True,
            extra_ok_codes=None):
    try:
        stdout, stderr, returncode = priv_ipsec.execute_in_namespace(
            namespace, mount_paths, cmd)
    except FileNotFoundError:
        # The router namespace is gone; that is a valid state when a
        # process is checked after the router has been deleted.
        LOG.warning('Namespace %s is gone, cannot execute command %s',
                    namespace, cmd)
        stdout = stderr = ''
        returncode = 1
    output = format_command_output(cmd, returncode, stdout, stderr)
    if check_exit_code and returncode != 0:
        if not extra_ok_codes or returncode not in extra_ok_codes:
            raise RuntimeError(output)
    return output
