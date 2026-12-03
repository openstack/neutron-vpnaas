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


from neutron.objects import base
from neutron_lib.objects import common_types

from neutron_vpnaas.db.models import vpn_agentscheduler as agent_sch_model


@base.NeutronObjectRegistry.register
class RouterVPNAgentBinding(base.NeutronDbObject):
    # Version 1.0: Initial version
    VERSION = '1.0'

    db_model = agent_sch_model.RouterVPNAgentBinding

    primary_keys = ['router_id', 'vpn_agent_id']

    fields = {
        'router_id': common_types.UUIDField(nullable=False),
        'vpn_agent_id': common_types.UUIDField(nullable=False),
    }
