-- New kind of alert: the running version has a known vulnerability. (The release file itself is kept in instance_state.)
UPDATE alert_channels SET categories = array_append(categories, 'updates') WHERE NOT ('updates' = ANY(categories));
