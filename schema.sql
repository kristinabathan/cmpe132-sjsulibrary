CREATE TABLE users (
    userID INTEGER PRIMARY KEY AUTOINCREMENT,
    firstName TEXT,
    lastName TEXT,
    birthdate TEXT,
    email TEXT UNIQUE,
    passwordHash TEXT,
    salt TEXT,
    status TEXT DEFAULT 'pending'
);

CREATE TABLE roles (
    roleID INTEGER PRIMARY KEY AUTOINCREMENT,
    roleName TEXT UNIQUE
);

CREATE TABLE objects (
    objectID INTEGER PRIMARY KEY AUTOINCREMENT,
    objectName TEXT UNIQUE
);

CREATE TABLE permissions (
    permissionID INTEGER PRIMARY KEY AUTOINCREMENT,
    permissionName TEXT,
    objectID INTEGER,
    FOREIGN KEY (objectID) REFERENCES objects(objectID)
);

CREATE TABLE role_perms (
    roleID INTEGER,
    permissionID INTEGER,
    FOREIGN KEY (roleID) REFERENCES roles(roleID),
    FOREIGN KEY (permissionID) REFERENCES permissions(permissionID)
);

CREATE TABLE user_roles (
    userID INTEGER,
    roleID INTEGER,
    FOREIGN KEY (userID) REFERENCES users(userID),
    FOREIGN KEY (roleID) REFERENCES roles(roleID)
);