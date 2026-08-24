# Copyright 2026 Openinfra Foundation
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

from neutron.tests.unit.objects import test_base as obj_test_base
from neutron.tests.unit import testlib_api

from neutron_vpnaas.objects import vpn_ext_gw as ext_gw_objects


class VPNExtGWIfaceObjectTestCase(obj_test_base.BaseObjectIfaceTestCase):

    _test_class = ext_gw_objects.VPNExtGW


class VPNExtGWDbObjectTestCase(obj_test_base.BaseDbObjectTestCase,
                               testlib_api.SqlTestCase):

    _test_class = ext_gw_objects.VPNExtGW

    def setUp(self):
        super().setUp()
        _network_id = self._create_test_network_id()
        self.update_obj_fields(
            {'router_id': lambda: self._create_test_router_id(),
             'gw_port_id':
                lambda: self._create_test_port_id(network_id=_network_id),
             'transit_port_id':
                lambda: self._create_test_port_id(network_id=_network_id),
             'transit_network_id': lambda: self._create_test_network_id(),
             'transit_subnet_id': lambda: self._create_test_subnet_id()})
