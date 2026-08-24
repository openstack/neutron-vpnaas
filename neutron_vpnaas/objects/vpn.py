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

from oslo_versionedobjects import fields as obj_fields

from neutron.objects import base
from neutron_lib.objects import common_types

from neutron_vpnaas.db.models import vpn as vpn_model


@base.NeutronObjectRegistry.register
class IPsecPolicy(base.NeutronDbObject):
    # Version 1.0: Initial version
    VERSION = '1.0'

    db_model = vpn_model.IPsecPolicy

    fields = {
        'id': common_types.UUIDField(),
        'project_id': obj_fields.StringField(nullable=True),
        'name': obj_fields.StringField(nullable=True),
        'description': obj_fields.StringField(nullable=True),
        'transform_protocol': obj_fields.StringField(nullable=False),
        'auth_algorithm': obj_fields.StringField(nullable=False),
        'encryption_algorithm': obj_fields.StringField(nullable=False),
        'encapsulation_mode': obj_fields.StringField(nullable=False),
        'lifetime_units': obj_fields.StringField(nullable=False),
        'lifetime_value': obj_fields.IntegerField(nullable=False),
        'pfs': obj_fields.StringField(nullable=False),
    }


@base.NeutronObjectRegistry.register
class IKEPolicy(base.NeutronDbObject):
    # Version 1.0: Initial version
    VERSION = '1.0'

    db_model = vpn_model.IKEPolicy

    fields = {
        'id': common_types.UUIDField(),
        'project_id': obj_fields.StringField(nullable=True),
        'name': obj_fields.StringField(nullable=True),
        'description': obj_fields.StringField(nullable=True),
        'auth_algorithm': obj_fields.StringField(nullable=False),
        'encryption_algorithm': obj_fields.StringField(nullable=False),
        'phase1_negotiation_mode': obj_fields.StringField(nullable=False),
        'lifetime_units': obj_fields.StringField(nullable=False),
        'lifetime_value': obj_fields.IntegerField(nullable=False),
        'ike_version': obj_fields.StringField(nullable=False),
        'pfs': obj_fields.StringField(nullable=False),
    }


@base.NeutronObjectRegistry.register
class IPsecPeerCidr(base.NeutronDbObject):
    # Version 1.0: Initial version
    VERSION = '1.0'

    db_model = vpn_model.IPsecPeerCidr

    primary_keys = ['cidr', 'ipsec_site_connection_id']

    foreign_keys = {'IPsecSiteConnection': {
        'ipsec_site_connection_id': 'id'}}

    fields = {
        'cidr': obj_fields.StringField(nullable=False),
        'ipsec_site_connection_id': common_types.UUIDField(nullable=False),
    }


@base.NeutronObjectRegistry.register
class IPsecSiteConnection(base.NeutronDbObject):
    # Version 1.0: Initial version
    VERSION = '1.0'

    db_model = vpn_model.IPsecSiteConnection

    fields = {
        'id': common_types.UUIDField(),
        'project_id': obj_fields.StringField(nullable=True),
        'name': obj_fields.StringField(nullable=True),
        'description': obj_fields.StringField(nullable=True),
        'peer_address': obj_fields.StringField(nullable=False),
        'peer_id': obj_fields.StringField(nullable=False),
        'local_id': obj_fields.StringField(nullable=True),
        'route_mode': obj_fields.StringField(nullable=False),
        'mtu': obj_fields.IntegerField(nullable=False),
        'initiator': obj_fields.StringField(nullable=False),
        'auth_mode': obj_fields.StringField(nullable=False),
        'psk': obj_fields.StringField(nullable=False),
        'dpd_action': obj_fields.StringField(nullable=False),
        'dpd_interval': obj_fields.IntegerField(nullable=False),
        'dpd_timeout': obj_fields.IntegerField(nullable=False),
        'status': obj_fields.StringField(nullable=False),
        'admin_state_up': obj_fields.BooleanField(nullable=False),
        'vpnservice_id': common_types.UUIDField(nullable=False),
        'ipsecpolicy_id': common_types.UUIDField(nullable=False),
        'ikepolicy_id': common_types.UUIDField(nullable=False),
        'local_ep_group_id': common_types.UUIDField(nullable=True),
        'peer_ep_group_id': common_types.UUIDField(nullable=True),
        'peer_cidrs': obj_fields.ListOfObjectsField(
            'IPsecPeerCidr', nullable=True),
    }

    synthetic_fields = ['peer_cidrs']

    foreign_keys = {
        'VPNService': {'vpnservice_id': 'id'},
        'IPsecPolicy': {'ipsecpolicy_id': 'id'},
        'IKEPolicy': {'ikepolicy_id': 'id'},
        'VPNEndpointGroup': {'local_ep_group_id': 'id',
                             'peer_ep_group_id': 'id'},
    }


@base.NeutronObjectRegistry.register
class VPNService(base.NeutronDbObject):
    # Version 1.0: Initial version
    VERSION = '1.0'

    db_model = vpn_model.VPNService

    fields = {
        'id': common_types.UUIDField(),
        'project_id': obj_fields.StringField(nullable=True),
        'name': obj_fields.StringField(nullable=True),
        'description': obj_fields.StringField(nullable=True),
        'status': obj_fields.StringField(nullable=False),
        'admin_state_up': obj_fields.BooleanField(nullable=False),
        'external_v4_ip': obj_fields.StringField(nullable=True),
        'external_v6_ip': obj_fields.StringField(nullable=True),
        'subnet_id': common_types.UUIDField(nullable=True),
        'router_id': common_types.UUIDField(nullable=False),
        'flavor_id': common_types.UUIDField(nullable=True),
    }


@base.NeutronObjectRegistry.register
class VPNEndpoint(base.NeutronDbObject):
    # Version 1.0: Initial version
    VERSION = '1.0'

    db_model = vpn_model.VPNEndpoint

    primary_keys = ['endpoint', 'endpoint_group_id']

    foreign_keys = {'VPNEndpointGroup': {'endpoint_group_id': 'id'}}

    fields = {
        'endpoint': obj_fields.StringField(nullable=False),
        'endpoint_group_id': common_types.UUIDField(nullable=False),
    }


@base.NeutronObjectRegistry.register
class VPNEndpointGroup(base.NeutronDbObject):
    # Version 1.0: Initial version
    VERSION = '1.0'

    db_model = vpn_model.VPNEndpointGroup

    fields = {
        'id': common_types.UUIDField(),
        'project_id': obj_fields.StringField(nullable=True),
        'name': obj_fields.StringField(nullable=True),
        'description': obj_fields.StringField(nullable=True),
        'endpoint_type': obj_fields.StringField(nullable=False),
        'endpoints': obj_fields.ListOfObjectsField(
            'VPNEndpoint', nullable=True),
    }

    synthetic_fields = ['endpoints']
