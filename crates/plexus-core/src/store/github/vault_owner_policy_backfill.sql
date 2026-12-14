WITH missing_owner_policies AS (
    SELECT DISTINCT h.connection_principal AS principal, h.connection_id, ca.name AS action
    FROM github_app_handle h
    JOIN policy_applied p ON p.service='github' AND p.agent=h.agent_id
    JOIN json_each(p.grant_ids) id
    JOIN grants g ON g.principal=h.connection_principal AND g.connection_id=h.connection_id
                 AND g.grant_id=id.value AND g.agent_id=h.agent_id
                 AND g.authority_kind='invoke' AND g.risk_ceiling='write' AND g.expires_at IS NULL
    JOIN json_each(g.action_selectors) selector
    JOIN catalog_actions ca ON ca.principal=h.connection_principal AND ca.connection_id=h.connection_id
                           AND ca.name=selector.value AND ca.risk='write'
    -- Operator inventories cannot mint the vault importer's poll grant ID.
    WHERE EXISTS (SELECT 1 FROM grants marker
                  WHERE marker.principal=h.connection_principal AND marker.connection_id=h.connection_id
                    AND marker.grant_id='github-import:' || h.app_handle_id || ':poll'
                    AND marker.authority_kind='poll' AND marker.agent_id IS NULL)
      AND selector.type='text' AND instr(selector.value, '*')=0
      -- Leave a handle alone if it has anything but signed-reconciler agent allows.
      AND NOT EXISTS (
          SELECT 1 FROM policies existing WHERE existing.connection_id=h.connection_id
            AND NOT (existing.principal=h.agent_id AND existing.effect='allow' AND existing.expires_at IS NULL
                     AND existing.policy_id='policy:github:' || h.agent_id || ':' || h.connection_id || ':' || existing.action_selector)
      )
)
