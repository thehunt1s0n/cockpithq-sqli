# SQL Injection via Tower Console Endpoint

Research notes on an SQL injection in Cockpit's `system:fix-mongolite-collection-json` command.

## Summary

The /system/tower/exec endpoint, reachable only to authenticated superadmin accounts, passes a client-supplied command string into Cockpit's internal console (Tower) kernel. One of the dispatched commands, system:fix-mongolite-collection-json <database> <collection>, concatenates the <collection> argument directly into a raw SQL query executed against the SQLite file backing Cockpit's MongoLite data layer, with no parameterization or sanitization. This allows classic UNION-based SQL injection (CWE-89), which was used in testing to enumerate all tables in system.sqlite and extract full JSON documents from the users collection, including bcrypt password hashes.

## Affected Components

	• Endpoint: POST /system/tower/exec
	• Access control: superadmin role required (confirmed by application access rules)
	• Underlying command: tower system:fix-mongolite-collection-json <database> <collection>
	• Injection point: the <collection> argument


## Root Cause

The <collection> argument receives no equivalent validation. It is passed into a SQL statement unescaped, allowing an attacker to break out of the intended collection-name context and inject arbitrary SQL via UNION SELECT, SQL comments (--), and inline comment tokens (/**/) used to avoid whitespace-based filtering.

See [Walkthrough](docs/walkthrough.md).

