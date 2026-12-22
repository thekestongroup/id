-- Things inside one of Keston's own apps that have their own place in the app
-- launcher, such as an app someone has made in Keston Builder. The app's
-- server says what they are and who has them (PUT /v1/app/launcher/{id}).
CREATE TABLE launcher_entries (
    client_id  TEXT NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    id         TEXT NOT NULL,
    label      TEXT NOT NULL,
    href       TEXT NOT NULL,
    logo_url   TEXT NOT NULL,
    PRIMARY KEY (client_id, id)
);
CREATE TABLE launcher_entry_people (
    client_id  TEXT NOT NULL,
    entry_id   TEXT NOT NULL,
    user_id    UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, client_id, entry_id),
    FOREIGN KEY (client_id, entry_id) REFERENCES launcher_entries (client_id, id) ON DELETE CASCADE
);
CREATE INDEX launcher_entry_people_entry ON launcher_entry_people (client_id, entry_id);
