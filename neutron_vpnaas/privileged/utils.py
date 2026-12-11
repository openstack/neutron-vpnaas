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

import contextlib
import ctypes
import os
import shutil

from oslo_log import log as logging
from pyroute2 import netns as pynetns

from neutron_vpnaas._i18n import _
from neutron_vpnaas import privileged

# NOTE(ralonsoh): the privsep daemon runs the entrypoint functions in
# worker threads and "setns" only affects the calling thread. That is
# why the network namespace file of the thread must be used instead of
# the process one, which refers to the main thread namespace.
THREAD_NETNS = '/proc/thread-self/ns/net'
THREAD_MNTNS = '/proc/thread-self/ns/mnt'

CLONE_NEWNS = 0x00020000
MS_REC = 16384
MS_PRIVATE = 1 << 18

LOG = logging.getLogger(__name__)

_libc = ctypes.CDLL(None, use_errno=True)


def _setns(fd, nstype):
    """Wrapper of the "setns" syscall not provided by pyroute2.

    pyroute2 only implements the network namespace version, that
    requires the file descriptor to refer to a network namespace; this
    one works with any namespace type (``CLONE_NEWNS`` for mount
    namespaces in particular).
    """
    if _libc.setns(ctypes.c_int(fd), ctypes.c_int(nstype)) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno), 'setns')


class BackInNamespaceExit(SystemExit):
    """Raised if we fail to move back process in its original namespace."""


@contextlib.contextmanager
def in_namespace(namespace):
    """Move current thread in a specific namespace.

    This contextmanager moves the current thread in a specific namespace
    and ensures to move it back in its original namespace or kills the
    process if we fail to move it back to the original namespace.
    """
    if not namespace:
        yield
        return

    org_netns_fd = os.open(THREAD_NETNS, os.O_RDONLY)
    org_netns_ino = os.fstat(org_netns_fd).st_ino
    pynetns.setns(namespace)
    if org_netns_ino == os.stat(THREAD_NETNS).st_ino:
        # The network namespace was not changed. That means the caller
        # is the main thread and "pynetns.setns" was executed in the
        # initial network namespace; the target namespace is the
        # initial one, which is not a valid router namespace.
        os.close(org_netns_fd)
        raise RuntimeError(_('Cannot run without netns'))
    try:
        yield
    finally:
        try:
            pynetns.setns(org_netns_fd)
        except Exception as exc:
            msg = _('Failed to move back in original netns: %s') % exc
            LOG.critical(msg)
            raise BackInNamespaceExit(msg)
        finally:
            os.close(org_netns_fd)


@contextlib.contextmanager
def in_private_mount_namespace():
    """Move the calling thread into a private mount namespace.

    A new mount namespace is created, a copy of the current one, and
    marked as private: any mount done inside the context manager is
    visible only to the calling thread and the processes started from
    it, and is never propagated to other mount namespaces.

    This reproduces what "ip netns exec" does before running a command
    in a network namespace. The privsep daemon runs the entrypoint
    functions in worker threads of a multithreaded process that keeps
    a single mount namespace; without this context manager, any mount
    done in an entrypoint would be visible to (and would interfere
    with) any other entrypoint executed by the daemon.

    The bind mounts done inside the private mount namespace are
    deliberately not undone before leaving the context manager: the
    processes started inside (e.g. the strongswan/charon daemon) keep
    a reference to this mount namespace and its mounts, that are
    cleaned up by the kernel when the last process referencing it
    exits.
    """
    org_mntns_fd = os.open(THREAD_MNTNS, os.O_RDONLY)
    if _libc.unshare(CLONE_NEWNS) != 0:
        os.close(org_mntns_fd)
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno), 'unshare')
    try:
        # Any mount event must not be propagated to the parent mount
        # namespace; the error is not fatal, the mount namespace is
        # already private and the mounts done inside it can only be
        # propagated to child namespaces cloned from this one.
        ret = _libc.mount(None, b'/', None, MS_REC | MS_PRIVATE, None)
        if ret != 0:
            LOG.warning('Failed to mark the private mount namespace of '
                        'the thread as private: %s',
                        os.strerror(ctypes.get_errno()))
        yield
    finally:
        try:
            _setns(org_mntns_fd, CLONE_NEWNS)
        except OSError as exc:
            msg = _('Failed to move back to the original mount '
                    'namespace: %s') % exc
            LOG.critical(msg)
            raise BackInNamespaceExit(msg)
        finally:
            os.close(org_mntns_fd)


@privileged.default.entrypoint
def remove_tree(path):
    """Recursively delete a directory tree, if it exists.

    The VPN agent may run as a non-root user, while the per-router
    configuration directories are written by the privileged IPsec
    daemons; the removal must be done with root privileges.
    """
    shutil.rmtree(path, ignore_errors=True)


@privileged.default.entrypoint
def copy_tree_and_overwrite(src_path, dst_path):
    """Recursively copy a directory tree, replacing the destination.

    The VPN agent may run as a non-root user, while the per-router
    configuration directories are written by the privileged IPsec
    daemons; the copy must be done with root privileges.
    """
    if os.path.exists(dst_path):
        shutil.rmtree(dst_path)
    shutil.copytree(src_path, dst_path, symlinks=True)
