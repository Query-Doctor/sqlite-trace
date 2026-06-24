#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sqlite3.h>

static void die(sqlite3 *db, const char *msg)
{
	fprintf(stderr, "%s: %s\n", msg, db ? sqlite3_errmsg(db) : "n/a");
	if (db)
		sqlite3_close(db);
	exit(1);
}

int main(int argc, char **argv)
{
	const char *path = argc > 1 ? argv[1] : "demo.db";
	sqlite3 *db;
	char *err = NULL;

	if (sqlite3_open(path, &db) != SQLITE_OK)
		die(db, "open");

	const char *ddl =
		"DROP TABLE IF EXISTS users;"
		"CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, age INTEGER);"
		"INSERT INTO users (name, age) VALUES ('alice', 30);"
		"INSERT INTO users (name, age) VALUES ('bob', 25);"
		"INSERT INTO users (name, age) VALUES ('carol', 41);";

	if (sqlite3_exec(db, ddl, NULL, NULL, &err) != SQLITE_OK) {
		fprintf(stderr, "ddl: %s\n", err);
		sqlite3_free(err);
		sqlite3_close(db);
		return 1;
	}

	const char *sql = "SELECT id, name, age FROM users WHERE age > ? ORDER BY age;";
	int loop = getenv("SQLITE_DEMO_LOOP") != NULL;

	do {
		sqlite3_stmt *stmt;

		if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
			die(db, "prepare");

		sqlite3_bind_int(stmt, 1, 26);

		printf("users older than 26:\n");
		while (sqlite3_step(stmt) == SQLITE_ROW) {
			printf("  id=%-3d name=%-8s age=%d\n",
			       sqlite3_column_int(stmt, 0),
			       sqlite3_column_text(stmt, 1),
			       sqlite3_column_int(stmt, 2));
		}

		sqlite3_finalize(stmt);
		if (loop) {
			fflush(stdout);
			sleep(1);
		}
	} while (loop);

	sqlite3_close(db);
	return 0;
}
