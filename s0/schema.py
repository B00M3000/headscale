"""Print the schema, or the rows of the named tables, of a SQLite file, read-only."""
import sqlite3
import sys

db = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
if len(sys.argv) == 2:
    for row in db.execute(
        "SELECT type, name, sql FROM sqlite_master ORDER BY type, name"
    ):
        print(*row, sep=" | ")
for table in sys.argv[2:]:
    for row in db.execute(f"SELECT * FROM {table}"):
        print(table, *row, sep=" | ")
