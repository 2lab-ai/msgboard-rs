
    SELECT c.id FROM channels c WHERE
        (c.kind = 'public' AND :role IN ('member', 'viewer'))
        OR c.id IN (SELECT channel_id FROM channel_members WHERE principal_id = :pid)
        OR (c.kind = 'dm' AND c.id IN (SELECT cm.channel_id FROM channel_members cm
                                       JOIN principals a ON a.id = cm.principal_id WHERE a.owner_id = :pid))
        OR (c.kind = 'dm' AND c.id IN (SELECT da.channel_id FROM dm_agents da
                                       JOIN principals a ON a.id = da.agent_id
                                       JOIN channel_members cm ON cm.channel_id = da.channel_id AND cm.principal_id = a.owner_id
                                       JOIN principals o ON o.id = cm.principal_id
                                       WHERE da.agent_id = :pid AND a.identity_type != 'user' AND o.identity_type = 'user'
                                         AND NOT EXISTS (
                                             SELECT 1 FROM channel_members cm2 JOIN principals p2 ON p2.id = cm2.principal_id
                                             WHERE cm2.channel_id = da.channel_id AND p2.identity_type != 'user'
                                         )))
