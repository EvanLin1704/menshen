UPDATE notification_channels SET routing = json_set(routing, '$.host_down', 'immediate', '$.host_recovered', 'immediate');
