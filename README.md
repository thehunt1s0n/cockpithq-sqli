# SQL Injection via Tower Console Endpoint

Research notes on an SQL injection in Cockpit's `system:fix-mongolite-collection-json` command.

## Summary

The /system/tower/exec endpoint, reachable only to authenticated superadmin accounts, passes a client-supplied command string into Cockpit's internal console (Tower) kernel. One of the dispatched commands, system:fix-mongolite-collection-json <database> <collection>, concatenates the <collection> argument directly into a raw SQL query executed against the SQLite file backing Cockpit's MongoLite data layer, with no parameterization or sanitization. This allows classic UNION-based SQL injection (CWE-89), which was used in testing to enumerate all tables in system.sqlite and extract full JSON documents from the users collection, including bcrypt password hashes.


Evidence:

![Evidence](evidence/image8.png)

### Disclosure & Acknowledgment

An email reporting this vulnerability was sent to the Cockpit developers on October 30, 2026, following the project's [Security Policy](https://github.com/Cockpit-HQ/Cockpit/security).

The issue was subsequently remediated by the developer. However, I was not credited or acknowledged as the vulnerability finder.

Proof:

![Evidence2](evidence/image9.png)


## Affected Components

Affected version: [v2.14.1](https://github.com/Cockpit-HQ/Cockpit)


	• Endpoint: POST /system/tower/exec
	• Access control: superadmin role required (confirmed by application access rules)
	• Underlying command: tower system:fix-mongolite-collection-json <database> <collection>
	• Injection point: the <collection> argument


## Recommended Fix

	• Parameterize the <collection> (and <database>) arguments in system:fix-mongolite-collection-json, and any other Tower console command that builds SQL from user-supplied input, using prepared statements rather than string concatenation
	• Apply strict allowlisting of known/expected collection and database names rather than accepting arbitrary strings

See [Walkthrough](docs/walkthrough.md).

