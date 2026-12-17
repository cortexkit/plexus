-- A grant keeps its identity so revocation journal replay can still remove it
-- when a backup predates the carrier move.
UPDATE grants
SET grantee_principal = 'reserved:basal'
WHERE principal = 'direct'
  AND grantee_principal = 'reserved:prefrontal'
  AND connection_id IN (SELECT connection_id FROM catalog_plugin_installs);
