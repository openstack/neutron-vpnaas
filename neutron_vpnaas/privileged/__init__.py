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

from oslo_privsep import capabilities as c
from oslo_privsep import priv_context

# It is expected that most (if not all) neutron-vpnaas operations can be
# executed with these privileges. CAP_SYS_CHROOT is needed to jump back
# to the original mount namespace after entering a private one (the
# "setns" syscall for mount namespaces requires it), and grants no
# additional privileges over CAP_SYS_ADMIN, already present.
default = priv_context.PrivContext(
    __name__,
    cfg_section='privsep',
    pypath=__name__ + '.default',
    capabilities=[c.CAP_SYS_ADMIN,
                  c.CAP_SYS_CHROOT,
                  c.CAP_NET_ADMIN,
                  c.CAP_DAC_OVERRIDE,
                  c.CAP_DAC_READ_SEARCH],
)
