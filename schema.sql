CREATE TABLE users (
	id INTEGER NOT NULL, 
	email VARCHAR NOT NULL, 
	password_hash VARCHAR NOT NULL, 
	created_at DATETIME, 
	PRIMARY KEY (id)
);
CREATE UNIQUE INDEX ix_users_email ON users (email);
CREATE INDEX ix_users_id ON users (id);
CREATE TABLE prompt_analyses (
	id INTEGER NOT NULL, 
	user_id INTEGER NOT NULL, 
	prompt_text TEXT NOT NULL, 
	verdict VARCHAR NOT NULL, 
	threat_category VARCHAR NOT NULL, 
	risk_score FLOAT NOT NULL, 
	threat_level VARCHAR NOT NULL, 
	explanation TEXT NOT NULL, 
	created_at DATETIME, 
	PRIMARY KEY (id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);
CREATE INDEX ix_prompt_analyses_id ON prompt_analyses (id);