# Copyright 2026 Red Hat, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

from unittest import mock

from neutron.plugins.ml2.drivers.ovn.agent import neutron_agent

from neutron_vpnaas.services.vpn.common import constants
from neutron_vpnaas.services.vpn.ovn import agent_monitor
from neutron_vpnaas.tests import base


class TestOVNVPNAgent(base.BaseTestCase):

    def test_chassis_private_keys(self):
        self.assertEqual(constants.OVN_AGENT_VPN_KEYS,
                         agent_monitor.OVNVPNAgent.chassis_private_keys)
        self.assertIs(agent_monitor.OVNVPNAgent,
                      neutron_agent.NeutronAgent.types[
                          constants.AGENT_TYPE_VPN])

    def test_id_from_chassis_private(self):
        ch_private = mock.Mock(
            external_ids={constants.OVN_AGENT_VPN_ID_KEY: 'vpn-agent-1'})
        self.assertEqual(
            'vpn-agent-1',
            agent_monitor.OVNVPNAgent.id_from_chassis_private(ch_private))
