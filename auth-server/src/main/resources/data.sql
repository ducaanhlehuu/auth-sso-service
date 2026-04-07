-- Demo user: demo / demo (BCrypt). Loaded after JPA creates tables.
INSERT INTO app_user (username, password, email, enabled) VALUES
    ('demo', '{bcrypt}$2b$10$gqaLQnjVCB3vh0jc/r9PhuMTyPX35s31IrEs4Vl1dPqcK5LO5hrHe', 'demo@example.com', true);

INSERT INTO app_user_roles (user_id, role)
SELECT id, 'ROLE_USER' FROM app_user WHERE username = 'demo';

INSERT INTO app_user_roles (user_id, role)
SELECT id, 'ROLE_BLOG_READER' FROM app_user WHERE username = 'demo';
