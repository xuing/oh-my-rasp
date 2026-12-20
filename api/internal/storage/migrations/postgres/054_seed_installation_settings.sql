-- The installation's settings exist from the start, at revision 1, like every
-- resource the console edits: the first edit is prepared against revision 1
-- as every later one is against the revision it read. A row nobody has edited
-- holds no values and no editor, which reads as never edited.
INSERT INTO installation_settings (id) VALUES (TRUE) ON CONFLICT (id) DO NOTHING;
