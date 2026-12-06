-- Merge suggestions the user turned down ("not the same device"), so they
-- are not made again. The pair is stored in the order it was turned down.
CREATE TABLE merge_dismissals (
    device_id INTEGER NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    target_id INTEGER NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    PRIMARY KEY (device_id, target_id)
);
