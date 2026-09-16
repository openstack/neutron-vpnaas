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

from unittest import mock

from neutron_vpnaas import privileged
from neutron_vpnaas.privileged import ipsec as priv_ipsec
from neutron_vpnaas.services.vpn.common import ipsec_utils
from neutron_vpnaas.tests import base


class PrivilegedIpsecTest(base.BaseTestCase):

    def setUp(self):
        super().setUp()
        # The entrypoint-decorated functions must be executed in-process,
        # without starting the privsep daemon.
        self.addCleanup(privileged.default.set_client_mode, True)
        privileged.default.set_client_mode(False)

    def test_get_piddir(self):
        with mock.patch.object(priv_ipsec, '_run_command',
                               return_value=('/var/run/strongswan\n', '', 0)):
            self.assertEqual('/var/run/strongswan',
                             priv_ipsec.get_piddir())

    def test_get_piddir_failure(self):
        with mock.patch.object(priv_ipsec, '_run_command',
                               return_value=('', 'error', 1)):
            self.assertRaises(RuntimeError, priv_ipsec.get_piddir)

    def test_execute_in_namespace(self):
        namespace = 'qrouter-foo'
        mount_paths = {'/etc': '/tmp/foo/etc'}
        cmd = ['ipsec', 'status']
        with mock.patch.object(
                priv_ipsec, '_execute_in_namespace',
                return_value=('status', '', 0)) as execute_mock:
            result = priv_ipsec.execute_in_namespace(
                namespace, mount_paths, cmd)

        execute_mock.assert_called_once_with(namespace, mount_paths, cmd)
        self.assertEqual(('status', '', 0), result)

    def test_ipsec_utils_execute_success(self):
        with mock.patch.object(
                priv_ipsec, 'execute_in_namespace',
                return_value=('ok', '', 0)):
            output = ipsec_utils.execute(
                'qrouter-foo', {'/etc': '/tmp/etc'}, ['ipsec', 'status'])
        self.assertIn('Exit code: 0', output)
        self.assertIn('Stdout: ok', output)

    def test_ipsec_utils_execute_failure(self):
        with mock.patch.object(
                priv_ipsec, 'execute_in_namespace',
                return_value=('', 'failed', 1)):
            self.assertRaises(
                RuntimeError,
                ipsec_utils.execute,
                'qrouter-foo', {'/etc': '/tmp/etc'}, ['ipsec', 'status'])

    def test_ipsec_utils_execute_extra_ok_codes(self):
        with mock.patch.object(
                priv_ipsec, 'execute_in_namespace',
                return_value=('', 'not running', 3)):
            output = ipsec_utils.execute(
                'qrouter-foo', {'/etc': '/tmp/etc'}, ['ipsec', 'status'],
                extra_ok_codes=[3])
        self.assertIn('Exit code: 3', output)

    def test_ipsec_utils_execute_namespace_gone(self):
        with mock.patch.object(
                priv_ipsec, 'execute_in_namespace',
                side_effect=FileNotFoundError):
            self.assertRaises(
                RuntimeError,
                ipsec_utils.execute,
                'qrouter-foo', {'/etc': '/tmp/etc'}, ['ipsec', 'status'])
