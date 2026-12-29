UPDATE settings
SET value = json_set(value, '$.ipsRules', json('true')),
    updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE key = 'updates.auto_apply' AND json_type(value, '$.ipsRules') IS NULL;
