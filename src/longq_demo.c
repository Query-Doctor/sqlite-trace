#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sqlite3.h>

/* Test fixture: steps a SQL statement over 256 bytes (the old MAX_SQL cap),
 * ending in "a=999 ORDER BY a" which the test asserts is captured untruncated. */
int main(void)
{
	sqlite3 *db;
	if (sqlite3_open(":memory:", &db) != SQLITE_OK)
		return 1;
	sqlite3_exec(db, "CREATE TABLE t(a,b,c)", 0, 0, 0);

	char sql[2000];
	int n = sprintf(sql, "SELECT a,b,c FROM t WHERE ");
	for (int i = 0; i < 40; i++)
		n += sprintf(sql + n, "a=%d OR ", i);
	sprintf(sql + n, "a=999 ORDER BY a");

	for (;;) {
		sqlite3_stmt *s;
		if (sqlite3_prepare_v2(db, sql, -1, &s, 0) == SQLITE_OK) {
			while (sqlite3_step(s) == SQLITE_ROW) {}
			sqlite3_finalize(s);
		}
		fflush(stdout);
		sleep(1);
	}
}
