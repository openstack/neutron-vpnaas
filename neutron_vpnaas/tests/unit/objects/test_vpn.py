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

from neutron_vpnaas.objects import vpn as vpn_objects


class VPNDependenciesMixin:
    """Helpers creating the parent objects an object under test needs."""

    def _create_test_vpnservice_id(self):
        obj = vpn_objects.VPNService(
            self.context,
            name='test-vpnservice',
            status='ACTIVE',
            admin_state_up=True,
            router_id=self._create_test_router_id(),
            project_id=self.db_objs[0].get('project_id', 'test-project'),
        )
        obj.create()
        return obj.id

    def _create_test_ipsecpolicy_id(self):
        obj = vpn_objects.IPsecPolicy(
            self.context,
            name='test-ipsecpolicy',
            transform_protocol='esp',
            auth_algorithm='sha256',
            encryption_algorithm='aes-128',
            encapsulation_mode='tunnel',
            lifetime_units='seconds',
            lifetime_value=3600,
            pfs='group14',
            project_id=self.db_objs[0].get('project_id', 'test-project'),
        )
        obj.create()
        return obj.id

    def _create_test_ikepolicy_id(self):
        obj = vpn_objects.IKEPolicy(
            self.context,
            name='test-ikepolicy',
            auth_algorithm='sha256',
            encryption_algorithm='aes-128',
            phase1_negotiation_mode='main',
            lifetime_units='seconds',
            lifetime_value=3600,
            ike_version='v2',
            pfs='group14',
            project_id=self.db_objs[0].get('project_id', 'test-project'),
        )
        obj.create()
        return obj.id


class IPsecPolicyIfaceObjectTestCase(obj_test_base.BaseObjectIfaceTestCase):

    _test_class = vpn_objects.IPsecPolicy


class IPsecPolicyDbObjectTestCase(obj_test_base.BaseDbObjectTestCase,
                                  testlib_api.SqlTestCase):

    _test_class = vpn_objects.IPsecPolicy

    def setUp(self):
        super().setUp()
        self.update_obj_fields(
            {'transform_protocol': lambda: 'esp',
             'auth_algorithm': lambda: 'sha256',
             'encryption_algorithm': lambda: 'aes-128',
             'encapsulation_mode': lambda: 'tunnel',
             'lifetime_units': lambda: 'seconds',
             'pfs': lambda: 'group14'})


class IKEPolicyIfaceObjectTestCase(obj_test_base.BaseObjectIfaceTestCase):

    _test_class = vpn_objects.IKEPolicy


class IKEPolicyDbObjectTestCase(obj_test_base.BaseDbObjectTestCase,
                                testlib_api.SqlTestCase):

    _test_class = vpn_objects.IKEPolicy

    def setUp(self):
        super().setUp()
        self.update_obj_fields(
            {'auth_algorithm': lambda: 'sha256',
             'encryption_algorithm': lambda: 'aes-128',
             'phase1_negotiation_mode': lambda: 'main',
             'lifetime_units': lambda: 'seconds',
             'ike_version': lambda: 'v2',
             'pfs': lambda: 'group14'})


class IPsecPeerCidrIfaceObjectTestCase(
        obj_test_base.BaseObjectIfaceTestCase):

    _test_class = vpn_objects.IPsecPeerCidr


class IPsecPeerCidrDbObjectTestCase(obj_test_base.BaseDbObjectTestCase,
                                    testlib_api.SqlTestCase,
                                    VPNDependenciesMixin):

    _test_class = vpn_objects.IPsecPeerCidr

    def setUp(self):
        super().setUp()
        self.update_obj_fields(
            {'ipsec_site_connection_id':
                lambda: self._create_test_ipsec_site_connection_id()})

    def _create_test_ipsec_site_connection_id(self):
        vpnservice_id = self._create_test_vpnservice_id()
        ipsecpolicy_id = self._create_test_ipsecpolicy_id()
        ikepolicy_id = self._create_test_ikepolicy_id()
        obj = vpn_objects.IPsecSiteConnection(
            self.context,
            name='test-ipsec-conn',
            peer_address='192.168.1.1',
            peer_id='192.168.1.1',
            route_mode='static',
            mtu=1500,
            initiator='bi-directional',
            auth_mode='psk',
            psk='secret',
            dpd_action='hold',
            dpd_interval=30,
            dpd_timeout=120,
            status='ACTIVE',
            admin_state_up=True,
            vpnservice_id=vpnservice_id,
            ipsecpolicy_id=ipsecpolicy_id,
            ikepolicy_id=ikepolicy_id,
            project_id=self.db_objs[0].get('project_id', 'test-project'),
        )
        obj.create()
        return obj.id


class IPsecSiteConnectionIfaceObjectTestCase(
        obj_test_base.BaseObjectIfaceTestCase):

    _test_class = vpn_objects.IPsecSiteConnection


class IPsecSiteConnectionDbObjectTestCase(obj_test_base.BaseDbObjectTestCase,
                                          testlib_api.SqlTestCase,
                                          VPNDependenciesMixin):

    _test_class = vpn_objects.IPsecSiteConnection

    def setUp(self):
        super().setUp()
        self.update_obj_fields(
            {'vpnservice_id': lambda: self._create_test_vpnservice_id(),
             'ipsecpolicy_id': lambda: self._create_test_ipsecpolicy_id(),
             'ikepolicy_id': lambda: self._create_test_ikepolicy_id(),
             'initiator': lambda: 'bi-directional',
             'dpd_action': lambda: 'hold'})


class VPNServiceIfaceObjectTestCase(obj_test_base.BaseObjectIfaceTestCase):

    _test_class = vpn_objects.VPNService


class VPNServiceDbObjectTestCase(obj_test_base.BaseDbObjectTestCase,
                                 testlib_api.SqlTestCase):

    _test_class = vpn_objects.VPNService

    def setUp(self):
        super().setUp()
        self.update_obj_fields(
            {'subnet_id': lambda: self._create_test_subnet_id(),
             'router_id': lambda: self._create_test_router_id(),
             'flavor_id': lambda: self._create_test_flavor_id()})


class VPNEndpointIfaceObjectTestCase(obj_test_base.BaseObjectIfaceTestCase):

    _test_class = vpn_objects.VPNEndpoint


class VPNEndpointDbObjectTestCase(obj_test_base.BaseDbObjectTestCase,
                                  testlib_api.SqlTestCase):

    _test_class = vpn_objects.VPNEndpoint

    def setUp(self):
        super().setUp()
        self.update_obj_fields(
            {'endpoint_group_id':
                lambda: self._create_test_endpoint_group_id()})

    def _create_test_endpoint_group_id(self):
        obj = vpn_objects.VPNEndpointGroup(
            self.context,
            name='test-endpoint-group',
            endpoint_type='cidr',
            project_id=self.db_objs[0].get('project_id', 'test-project'),
        )
        obj.create()
        return obj.id


class VPNEndpointGroupIfaceObjectTestCase(
        obj_test_base.BaseObjectIfaceTestCase):

    _test_class = vpn_objects.VPNEndpointGroup


class VPNEndpointGroupDbObjectTestCase(obj_test_base.BaseDbObjectTestCase,
                                       testlib_api.SqlTestCase):

    _test_class = vpn_objects.VPNEndpointGroup

    def setUp(self):
        super().setUp()
        self.update_obj_fields(
            {'endpoint_type': lambda: 'cidr'})
