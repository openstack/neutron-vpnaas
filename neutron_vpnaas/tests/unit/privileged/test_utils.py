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

import os
import shutil
import tempfile

import testtools

from neutron_vpnaas.privileged import utils
from neutron_vpnaas.tests import base


class InNamespaceTest(base.BaseTestCase):
    ORG_NETNS_FD = 124
    ORG_NETNS_INO = 4026531840
    NEW_NETNS = 'newns'
    NEW_NETNS_INO = 4026532901

    def setUp(self):
        super().setUp()

        open_patch = mock.patch('os.open', return_value=self.ORG_NETNS_FD)
        self.open_mock = open_patch.start()
        self.addCleanup(open_patch.stop)

        close_patch = mock.patch('os.close')
        self.close_mock = close_patch.start()
        self.addCleanup(close_patch.stop)

        fstat_patch = mock.patch(
            'os.fstat',
            return_value=mock.Mock(st_ino=self.ORG_NETNS_INO))
        self.fstat_mock = fstat_patch.start()
        self.addCleanup(fstat_patch.stop)

        stat_patch = mock.patch(
            'os.stat',
            return_value=mock.Mock(st_ino=self.NEW_NETNS_INO))
        self.stat_mock = stat_patch.start()
        self.addCleanup(stat_patch.stop)

        self.setns_mock = mock.patch('pyroute2.netns.setns').start()

    def test_in_namespace(self):
        with utils.in_namespace(self.NEW_NETNS):
            self.setns_mock.assert_called_once_with(self.NEW_NETNS)

        setns_calls = [mock.call(self.NEW_NETNS),
                       mock.call(self.ORG_NETNS_FD)]
        self.setns_mock.assert_has_calls(setns_calls)

    def test_in_no_namespace(self):
        for namespace in ('', None):
            with utils.in_namespace(namespace):
                pass
        self.setns_mock.assert_not_called()
        self.close_mock.assert_not_called()

    def test_in_namespace_without_netns_change(self):
        # The target namespace is the initial network namespace: the
        # thread did not change its network namespace.
        self.stat_mock.return_value = mock.Mock(st_ino=self.ORG_NETNS_INO)
        with testtools.ExpectedException(RuntimeError):
            with utils.in_namespace(self.NEW_NETNS):
                self.fail('It should fail before we reach this code')

        self.setns_mock.assert_called_once_with(self.NEW_NETNS)
        self.close_mock.assert_called_once_with(self.ORG_NETNS_FD)

    def test_in_namespace_failed(self):
        with testtools.ExpectedException(ValueError):
            with utils.in_namespace(self.NEW_NETNS):
                self.setns_mock.assert_called_once_with(self.NEW_NETNS)
                raise ValueError

        setns_calls = [mock.call(self.NEW_NETNS),
                       mock.call(self.ORG_NETNS_FD)]
        self.setns_mock.assert_has_calls(setns_calls)

    def test_in_namespace_enter_failed(self):
        self.setns_mock.side_effect = ValueError
        with testtools.ExpectedException(ValueError):
            with utils.in_namespace(self.NEW_NETNS):
                self.fail('It should fail before we reach this code')

        self.setns_mock.assert_called_once_with(self.NEW_NETNS)

    def test_in_namespace_exit_failed(self):
        self.setns_mock.side_effect = [self.NEW_NETNS, ValueError]
        with testtools.ExpectedException(utils.BackInNamespaceExit):
            with utils.in_namespace(self.NEW_NETNS):
                pass


class InPrivateMountNamespaceTest(base.BaseTestCase):
    ORG_MNTNS_FD = 125

    def setUp(self):
        super().setUp()

        open_patch = mock.patch('os.open', return_value=self.ORG_MNTNS_FD)
        self.open_mock = open_patch.start()
        self.addCleanup(open_patch.stop)

        close_patch = mock.patch('os.close')
        self.close_mock = close_patch.start()
        self.addCleanup(close_patch.stop)

        self.libc_mock = mock.patch.object(utils, '_libc').start()
        self.libc_mock.unshare.return_value = 0
        self.libc_mock.mount.return_value = 0
        self.addCleanup(mock.patch.stopall)

        self.setns_mock = mock.patch.object(utils, '_setns').start()

    def test_in_private_mount_namespace(self):
        with utils.in_private_mount_namespace():
            self.libc_mock.unshare.assert_called_once_with(utils.CLONE_NEWNS)
            self.libc_mock.mount.assert_called_once_with(
                None, b'/', None, utils.MS_REC | utils.MS_PRIVATE, None)
            self.setns_mock.assert_not_called()

        self.setns_mock.assert_called_once_with(
            self.ORG_MNTNS_FD, utils.CLONE_NEWNS)
        self.close_mock.assert_called_once_with(self.ORG_MNTNS_FD)

    def test_in_private_mount_namespace_unshare_failed(self):
        self.libc_mock.unshare.return_value = -1
        with testtools.ExpectedException(OSError):
            with utils.in_private_mount_namespace():
                self.fail('It should fail before we reach this code')

        self.libc_mock.mount.assert_not_called()
        self.setns_mock.assert_not_called()
        self.close_mock.assert_called_once_with(self.ORG_MNTNS_FD)

    def test_in_private_mount_namespace_make_private_failed(self):
        self.libc_mock.mount.return_value = -1
        with utils.in_private_mount_namespace():
            pass

        self.setns_mock.assert_called_once_with(
            self.ORG_MNTNS_FD, utils.CLONE_NEWNS)

    def test_in_private_mount_namespace_body_failed(self):
        with testtools.ExpectedException(ValueError):
            with utils.in_private_mount_namespace():
                raise ValueError

        self.setns_mock.assert_called_once_with(
            self.ORG_MNTNS_FD, utils.CLONE_NEWNS)
        self.close_mock.assert_called_once_with(self.ORG_MNTNS_FD)

    def test_in_private_mount_namespace_exit_failed(self):
        self.setns_mock.side_effect = OSError(
            mock.sentinel.errno, mock.sentinel.strerror)
        with testtools.ExpectedException(utils.BackInNamespaceExit):
            with utils.in_private_mount_namespace():
                pass


class FileOperationsTest(base.BaseTestCase):
    """Test the privileged file operations without a privsep daemon.

    The entrypoint-decorated functions are executed in-process, with
    the context in server mode.
    """

    def setUp(self):
        super().setUp()
        from neutron_vpnaas import privileged
        self.addCleanup(privileged.default.set_client_mode, True)
        privileged.default.set_client_mode(False)
        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)

    def _create_tree(self, name):
        path = os.path.join(self.tmpdir, name)
        os.makedirs(os.path.join(path, 'subdir'))
        with open(os.path.join(path, 'subdir', 'file.conf'), 'w') as f:
            f.write('content')
        os.symlink('subdir/file.conf', os.path.join(path, 'symlink.conf'))
        return path

    def test_remove_tree(self):
        path = self._create_tree('to-remove')
        utils.remove_tree(path)
        self.assertFalse(os.path.exists(path))

    def test_remove_tree_missing(self):
        utils.remove_tree(os.path.join(self.tmpdir, 'missing'))
        self.assertFalse(os.path.exists(os.path.join(self.tmpdir, 'missing')))

    def test_copy_tree_and_overwrite(self):
        src_path = self._create_tree('src')
        dst_path = os.path.join(self.tmpdir, 'dst')
        utils.copy_tree_and_overwrite(src_path, dst_path)
        self.assertTrue(
            os.path.exists(os.path.join(dst_path, 'subdir', 'file.conf')))
        self.assertTrue(os.path.islink(os.path.join(dst_path, 'symlink.conf')))

    def test_copy_tree_and_overwrite_existing_dst(self):
        src_path = self._create_tree('src')
        dst_path = self._create_tree('dst')
        with open(os.path.join(dst_path, 'stale.conf'), 'w') as f:
            f.write('stale')
        utils.copy_tree_and_overwrite(src_path, dst_path)
        self.assertFalse(os.path.exists(os.path.join(dst_path, 'stale.conf')))
        self.assertTrue(
            os.path.exists(os.path.join(dst_path, 'subdir', 'file.conf')))
