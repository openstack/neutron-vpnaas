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

from neutron_vpnaas.db.models import vpn_ext_gw as ext_gw_model


@base.NeutronObjectRegistry.register
class VPNExtGW(base.NeutronDbObject):
    # Version 1.0: Initial version
    VERSION = '1.0'

    db_model = ext_gw_model.VPNExtGW

    fields = {
        'id': common_types.UUIDField(),
        'project_id': obj_fields.StringField(nullable=True),
        'router_id': common_types.UUIDField(nullable=False),
        'status': obj_fields.StringField(nullable=False),
        'gw_port_id': common_types.UUIDField(nullable=True),
        'transit_port_id': common_types.UUIDField(nullable=True),
        'transit_network_id': common_types.UUIDField(nullable=True),
        'transit_subnet_id': common_types.UUIDField(nullable=True),
    }
